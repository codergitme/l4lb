#include "l4lb/admin_server.hpp"
#include "l4lb/logger.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <sstream>
#include <string>

namespace l4lb {

namespace {

constexpr std::size_t kMaxRequestHeaderLen = 16384;
constexpr int kClientIoTimeoutMs = 2000;

bool set_nonblocking(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool set_cloexec(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFD, 0);
    if (flags < 0) {
        return false;
    }
    return ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

std::string format_http_response(int status_code, const char* reason,
                                 const char* content_type,
                                 const std::string& body,
                                 bool include_body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status_code << ' ' << reason << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n"
        << "\r\n";
    if (include_body) {
        oss << body;
    }
    return oss.str();
}

int remaining_ms(SteadyClock::time_point deadline) noexcept {
    const auto now = SteadyClock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::max<int64_t>(1, ms));
}

bool write_all_until(int fd, const char* data, std::size_t len,
                     SteadyClock::time_point deadline) {
    std::size_t written = 0;
    while (written < len) {
        const ssize_t n = ::send(fd, data + written, len - written, MSG_NOSIGNAL);
        if (n > 0) {
            written += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const int timeout_ms = remaining_ms(deadline);
            if (timeout_ms <= 0) {
                return false;
            }
            pollfd pfd{fd, POLLOUT, 0};
            const int rc = ::poll(&pfd, 1, timeout_ms);
            if (rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
            if (rc == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

// Synchronizes live backend health states from UpstreamRegistry into MetricsRegistry
// so /stats and /metrics always match /upstreams.
void sync_backend_states(MetricsRegistry* metrics, const UpstreamRegistry* upstreams) {
    if (!metrics || !upstreams) {
        return;
    }
    const auto now = SteadyClock::now();
    for (const auto& pool : upstreams->all_pools()) {
        if (!pool) {
            continue;
        }
        for (const auto& backend : pool->backends()) {
            if (!backend) {
                continue;
            }
            auto bm = metrics->get_or_create_backend(pool->name(), backend->address_string());
            const BackendHealth h = backend->health();
            int code = 0;  // DOWN
            if (h == BackendHealth::Draining) {
                code = 2;  // DRAINING
            } else if (!backend->administratively_down &&
                       backend->active_healthy.load(std::memory_order_acquire) &&
                       h == BackendHealth::Up) {
                if (backend->is_available(now)) {
                    code = 1;  // UP
                } else if (backend->max_conns > 0 &&
                           backend->active_conns.load(std::memory_order_relaxed) >=
                               static_cast<int64_t>(backend->max_conns)) {
                    // At max_conns capacity, but still healthy/UP.
                    code = 1;
                }
            }
            bm->healthy.store(code, std::memory_order_release);
        }
    }
}

}  // namespace

AdminServer::AdminServer(Endpoint listen_ep,
                         std::shared_ptr<MetricsRegistry> metrics,
                         std::shared_ptr<UpstreamRegistry> upstreams)
    : listen_ep_(std::move(listen_ep)),
      metrics_(std::move(metrics)),
      upstreams_(std::move(upstreams)) {}

AdminServer::~AdminServer() {
    stop();
}

Result<void> AdminServer::start() {
    if (running_.load(std::memory_order_acquire)) {
        return {};
    }

    auto resolved = Endpoint::resolve(listen_ep_, SOCK_STREAM);
    if (!resolved) {
        return Error("admin server resolve failed for " + listen_ep_.to_string() + ": " +
                     resolved.error().message);
    }

    const auto& [addr, addr_len] = resolved.value();
    const int fd = ::socket(addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        return Error("admin server socket() failed: " + std::string(std::strerror(errno)), errno);
    }
    set_cloexec(fd);
    set_nonblocking(fd);

    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), addr_len) < 0) {
        const int err = errno;
        ::close(fd);
        return Error("admin server bind(" + listen_ep_.to_string() + ") failed: " +
                     std::string(std::strerror(err)), err);
    }

    if (::listen(fd, 64) < 0) {
        const int err = errno;
        ::close(fd);
        return Error("admin server listen() failed: " + std::string(std::strerror(err)), err);
    }

    // Record the actual bound port (supports ephemeral port 0).
    sockaddr_storage local{};
    socklen_t local_len = sizeof(local);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &local_len) == 0) {
        uint16_t port = 0;
        if (local.ss_family == AF_INET) {
            port = ntohs(reinterpret_cast<const sockaddr_in*>(&local)->sin_port);
        } else if (local.ss_family == AF_INET6) {
            port = ntohs(reinterpret_cast<const sockaddr_in6*>(&local)->sin6_port);
        }
        bound_port_.store(port, std::memory_order_release);
    } else {
        bound_port_.store(listen_ep_.port, std::memory_order_release);
    }

    listen_fd_.store(fd, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&AdminServer::serve_loop, this);

    log_info("admin", "listening on " + listen_ep_.host + ":" +
                          std::to_string(bound_port_.load(std::memory_order_relaxed)));
    return {};
}

void AdminServer::stop() {
    running_.store(false, std::memory_order_release);
    if (thread_.joinable()) {
        thread_.join();
    }
    const int fd = listen_fd_.exchange(-1, std::memory_order_acq_rel);
    if (fd >= 0) {
        ::close(fd);
    }
    bound_port_.store(0, std::memory_order_release);
}

void AdminServer::update_upstreams(std::shared_ptr<UpstreamRegistry> upstreams) {
    std::lock_guard<std::mutex> lock(upstreams_mu_);
    upstreams_ = std::move(upstreams);
}

void AdminServer::serve_loop() {
    while (running_.load(std::memory_order_acquire)) {
        const int lfd = listen_fd_.load(std::memory_order_acquire);
        if (lfd < 0) {
            break;
        }

        pollfd pfd{lfd, POLLIN, 0};
        const int rc = ::poll(&pfd, 1, 50);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_error("admin", "poll() failed: " + std::string(std::strerror(errno)));
            break;
        }
        if (rc == 0 || (pfd.revents & POLLIN) == 0) {
            continue;
        }

        while (running_.load(std::memory_order_acquire)) {
            sockaddr_storage cli{};
            socklen_t cli_len = sizeof(cli);
            const int cfd = ::accept(lfd, reinterpret_cast<sockaddr*>(&cli), &cli_len);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            set_cloexec(cfd);
            set_nonblocking(cfd);
            handle_client(cfd);
            ::close(cfd);
        }
    }
}

void AdminServer::handle_client(int client_fd) {
    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(kClientIoTimeoutMs);

    std::string req;
    req.reserve(512);
    char buf[1024];
    bool headers_complete = false;
    bool headers_too_large = false;

    while (true) {
        const std::size_t remaining = kMaxRequestHeaderLen - req.size();
        if (remaining == 0) {
            headers_too_large = true;
            break;
        }
        const std::size_t to_read = remaining < sizeof(buf) ? remaining : sizeof(buf);
        const ssize_t n = ::recv(client_fd, buf, to_read, 0);
        if (n > 0) {
            req.append(buf, static_cast<std::size_t>(n));
            if (req.find("\r\n\r\n") != std::string::npos ||
                req.find("\n\n") != std::string::npos) {
                headers_complete = true;
                break;
            }
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const int timeout_ms = remaining_ms(deadline);
            if (timeout_ms <= 0) {
                break;
            }
            pollfd pfd{client_fd, POLLIN, 0};
            const int rc = ::poll(&pfd, 1, timeout_ms);
            if (rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (rc == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                break;
            }
            continue;
        }
        break;
    }

    if (headers_too_large) {
        const std::string resp = format_http_response(
            431, "Request Header Fields Too Large", "text/plain; charset=utf-8",
            "request header fields too large\n", true);
        write_all_until(client_fd, resp.data(), resp.size(), deadline);
        return;
    }

    if (req.empty() || !headers_complete) {
        if (!req.empty()) {
            const std::string resp = format_http_response(
                408, "Request Timeout", "text/plain; charset=utf-8",
                "request timeout\n", true);
            write_all_until(client_fd, resp.data(), resp.size(), deadline);
        }
        return;
    }

    const std::size_t line_end = req.find("\r\n");
    const std::size_t alt_end = req.find('\n');
    const std::size_t end_pos =
        (line_end != std::string::npos) ? line_end : alt_end;
    const std::string request_line =
        (end_pos != std::string::npos) ? req.substr(0, end_pos) : req;

    std::istringstream iss(request_line);
    std::string method;
    std::string target;
    if (!(iss >> method >> target) || target.empty() || target[0] != '/') {
        const std::string resp = format_http_response(
            400, "Bad Request", "text/plain; charset=utf-8", "bad request\n", true);
        write_all_until(client_fd, resp.data(), resp.size(), deadline);
        return;
    }

    // Strip query string if present.
    std::string path = target;
    const std::size_t qpos = path.find('?');
    if (qpos != std::string::npos) {
        path.resize(qpos);
    }

    const std::string resp = build_response(method, path);
    write_all_until(client_fd, resp.data(), resp.size(), deadline);
}

std::string AdminServer::build_response(const std::string& method, const std::string& path) {
    const bool is_get = (method == "GET");
    const bool is_head = (method == "HEAD");
    if (!is_get && !is_head) {
        return format_http_response(405, "Method Not Allowed",
                                    "text/plain; charset=utf-8",
                                    "method not allowed\n", true);
    }

    if (path == "/healthz") {
        return format_http_response(200, "OK", "text/plain; charset=utf-8",
                                    "ok\n", is_get);
    }
    if (path == "/stats") {
        std::shared_ptr<UpstreamRegistry> reg;
        {
            std::lock_guard<std::mutex> lock(upstreams_mu_);
            reg = upstreams_;
        }
        sync_backend_states(metrics_.get(), reg.get());
        const std::string body = metrics_ ? metrics_->to_json() : "{}\n";
        return format_http_response(200, "OK", "application/json",
                                    body, is_get);
    }
    if (path == "/metrics") {
        std::shared_ptr<UpstreamRegistry> reg;
        {
            std::lock_guard<std::mutex> lock(upstreams_mu_);
            reg = upstreams_;
        }
        sync_backend_states(metrics_.get(), reg.get());
        const std::string body = metrics_ ? metrics_->to_prometheus() : "";
        return format_http_response(200, "OK", "text/plain; version=0.0.4; charset=utf-8",
                                    body, is_get);
    }
    if (path == "/upstreams") {
        std::shared_ptr<UpstreamRegistry> reg;
        {
            std::lock_guard<std::mutex> lock(upstreams_mu_);
            reg = upstreams_;
        }
        const std::string body = reg ? reg->to_json() : "[]\n";
        return format_http_response(200, "OK", "application/json",
                                    body, is_get);
    }

    return format_http_response(404, "Not Found", "text/plain; charset=utf-8",
                                "not found\n", is_get);
}

}  // namespace l4lb
