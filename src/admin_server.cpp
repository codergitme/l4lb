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
#include <vector>

namespace l4lb {

namespace {

constexpr std::size_t kMaxConcurrentClients = 32;
constexpr std::size_t kMaxRequestHeaderLen = 16384;
constexpr int kClientIoTimeoutMs = 2000;
constexpr int kPollIdleMs = 50;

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
        << "X-Content-Type-Options: nosniff\r\n"
        << "Cache-Control: no-store\r\n"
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

// Synchronizes live backend health states from UpstreamRegistry into MetricsRegistry
// using read-only availability checks so /stats and /metrics scraping never consumes
// passive recovery probe slots.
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
                if (backend->is_available_readonly(now)) {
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

bool parse_request_target(const std::string& req, std::string& method, std::string& path) {
    const std::size_t line_end = req.find("\r\n");
    const std::size_t alt_end = req.find('\n');
    const std::size_t end_pos =
        (line_end != std::string::npos) ? line_end : alt_end;
    const std::string request_line =
        (end_pos != std::string::npos) ? req.substr(0, end_pos) : req;

    std::istringstream iss(request_line);
    std::string target;
    std::string version;
    std::string extra;
    if (!(iss >> method >> target >> version) || (iss >> extra)) {
        return false;
    }
    if (target.empty() || target[0] != '/') {
        return false;
    }
    for (unsigned char c : target) {
        if (c < 0x21 || c == 0x7f) {
            return false;
        }
    }
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return false;
    }
    path = std::move(target);
    const std::size_t qpos = path.find('?');
    if (qpos != std::string::npos) {
        path.resize(qpos);
    }
    return true;
}

bool has_complete_headers(const std::string& req) noexcept {
    return req.find("\r\n\r\n") != std::string::npos ||
           req.find("\n\n") != std::string::npos;
}

struct AdminClientConn {
    int fd = -1;
    SteadyClock::time_point deadline;
    std::string req;
    std::string resp;
    std::size_t resp_offset = 0;
    bool writing = false;
};

void close_conn(AdminClientConn& c) noexcept {
    if (c.fd >= 0) {
        ::close(c.fd);
        c.fd = -1;
    }
}

// Attempts to drain conn.resp non-blockingly. Returns true when connection should be closed.
bool try_write_conn(AdminClientConn& c) {
    while (c.resp_offset < c.resp.size()) {
        const ssize_t n = ::send(c.fd,
                                 c.resp.data() + c.resp_offset,
                                 c.resp.size() - c.resp_offset,
                                 MSG_NOSIGNAL);
        if (n > 0) {
            c.resp_offset += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return false;
        }
        return true;  // fatal write error
    }
    return true;  // finished sending full response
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
    std::vector<AdminClientConn> clients;
    clients.reserve(kMaxConcurrentClients);
    std::vector<pollfd> pfds;
    pfds.reserve(1 + kMaxConcurrentClients);

    auto process_readable = [&](AdminClientConn& c) -> bool {
        char buf[1024];
        while (true) {
            const std::size_t remaining = kMaxRequestHeaderLen - c.req.size();
            if (remaining == 0) {
                c.resp = format_http_response(
                    431, "Request Header Fields Too Large", "text/plain; charset=utf-8",
                    "request header fields too large\n", true);
                c.resp_offset = 0;
                c.writing = true;
                return try_write_conn(c);
            }

            const std::size_t to_read = remaining < sizeof(buf) ? remaining : sizeof(buf);
            const ssize_t n = ::recv(c.fd, buf, to_read, 0);
            if (n > 0) {
                c.req.append(buf, static_cast<std::size_t>(n));
                if (has_complete_headers(c.req)) {
                    std::string method;
                    std::string path;
                    if (!parse_request_target(c.req, method, path)) {
                        c.resp = format_http_response(
                            400, "Bad Request", "text/plain; charset=utf-8",
                            "bad request\n", true);
                    } else {
                        c.resp = build_response(method, path);
                    }
                    c.resp_offset = 0;
                    c.writing = true;
                    return try_write_conn(c);
                }
                continue;
            }
            if (n == 0) {
                return true;  // client closed before sending complete headers
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return false;
            }
            return true;  // fatal recv error
        }
    };

    while (running_.load(std::memory_order_acquire)) {
        const int lfd = listen_fd_.load(std::memory_order_acquire);
        if (lfd < 0) {
            break;
        }

        int timeout_ms = kPollIdleMs;

        pfds.clear();
        const bool accept_enabled = (clients.size() < kMaxConcurrentClients);
        if (accept_enabled) {
            pfds.push_back(pollfd{lfd, POLLIN, 0});
        }
        const std::size_t client_start = pfds.size();

        for (const auto& c : clients) {
            const short events = c.writing ? POLLOUT : POLLIN;
            pfds.push_back(pollfd{c.fd, events, 0});
            const int rem = remaining_ms(c.deadline);
            if (rem < timeout_ms) {
                timeout_ms = rem;
            }
        }

        const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_error("admin", "poll() failed: " + std::string(std::strerror(errno)));
            break;
        }

        const auto after_poll = SteadyClock::now();

        // Service active client connections.
        for (std::size_t i = 0; i < clients.size(); ++i) {
            auto& c = clients[i];
            const short revents = pfds[client_start + i].revents;

            bool close_it = false;
            if (after_poll >= c.deadline) {
                close_it = true;
            } else if ((revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                       (c.writing || (revents & POLLIN) == 0)) {
                close_it = true;
            } else if (!c.writing && (revents & POLLIN) != 0) {
                close_it = process_readable(c);
            } else if (c.writing && (revents & POLLOUT) != 0) {
                close_it = try_write_conn(c);
            }

            if (close_it) {
                close_conn(c);
            }
        }

        // Remove closed connections.
        std::erase_if(clients, [](const AdminClientConn& c) { return c.fd < 0; });

        // Accept new connections up to kMaxConcurrentClients.
        if (accept_enabled && (pfds[0].revents & POLLIN) != 0) {
            while (running_.load(std::memory_order_acquire) &&
                   clients.size() < kMaxConcurrentClients) {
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

                AdminClientConn conn;
                conn.fd = cfd;
                conn.deadline = SteadyClock::now() + std::chrono::milliseconds(kClientIoTimeoutMs);
                conn.req.reserve(512);

                // Opportunistic immediate read/write saves a poll round-trip for fast clients.
                if (process_readable(conn)) {
                    close_conn(conn);
                } else {
                    clients.push_back(std::move(conn));
                }
            }
        }
    }

    for (auto& c : clients) {
        close_conn(c);
    }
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
