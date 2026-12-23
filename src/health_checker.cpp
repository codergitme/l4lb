#include "l4lb/health_checker.hpp"

#include "l4lb/logger.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <limits>
#include <string>
#include <vector>

namespace l4lb {
namespace {

class FdGuard {
public:
    explicit FdGuard(int fd) noexcept : fd_(fd) {}
    ~FdGuard() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

private:
    int fd_ = -1;
};

int remaining_ms(TimePoint deadline) noexcept {
    const auto now = SteadyClock::now();
    if (now >= deadline) {
        return 0;
    }
    const int64_t rem =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (rem <= 0) {
        return 1;
    }
    if (rem > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(rem);
}

bool wait_fd(int fd, short events, TimePoint deadline) noexcept {
    while (true) {
        const int timeout = remaining_ms(deadline);
        if (timeout <= 0) {
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = ::poll(&pfd, 1, timeout);
        if (rc > 0) {
            if ((pfd.revents & POLLNVAL) != 0) {
                return false;
            }
            return true;
        }
        if (rc == 0) {
            return false;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

}  // namespace

HealthChecker::~HealthChecker() {
    stop();
}

void HealthChecker::add_pool(std::shared_ptr<UpstreamPool> pool) {
    if (!pool || !pool->health_check_config().enabled) {
        return;
    }
    std::lock_guard<std::mutex> lock(mu_);
    pools_.push_back(std::move(pool));
}

void HealthChecker::start() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (running_.load(std::memory_order_acquire)) {
            return;
        }
        running_.store(true, std::memory_order_release);
        thread_ = std::thread([this] { run_loop(); });
    }
    log_info("health", "active health checker started");
}

void HealthChecker::stop() {
    bool was_running = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        was_running = running_.exchange(false, std::memory_order_acq_rel);
    }
    cv_.notify_all();
    if (thread_.joinable()) {
        thread_.join();
    }
    if (was_running) {
        log_info("health", "active health checker stopped");
    }
}

bool HealthChecker::probe_tcp(const Backend& backend, const HealthCheckConfig& cfg) {
    sockaddr_storage storage{};
    const sockaddr* addr = nullptr;
    socklen_t addr_len = 0;

    if (backend.has_resolved_addr) {
        addr = reinterpret_cast<const sockaddr*>(&backend.resolved_addr);
        addr_len = backend.resolved_len;
    } else {
        auto resolved = Endpoint::resolve(backend.endpoint, SOCK_STREAM);
        if (!resolved.ok()) {
            return false;
        }
        storage = resolved.value().first;
        addr_len = resolved.value().second;
        addr = reinterpret_cast<const sockaddr*>(&storage);
    }

    const Milliseconds timeout = cfg.timeout.count() > 0 ? cfg.timeout : Milliseconds{2000};
    const TimePoint deadline = SteadyClock::now() + timeout;

    FdGuard fd(::socket(addr->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return false;
    }

    const int conn_rc = ::connect(fd.get(), addr, addr_len);
    if (conn_rc < 0) {
        if (errno != EINPROGRESS) {
            return false;
        }
        if (!wait_fd(fd.get(), POLLOUT, deadline)) {
            return false;
        }
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            return false;
        }
    }

    if (!cfg.send.empty()) {
        std::size_t sent = 0;
        while (sent < cfg.send.size()) {
            const ssize_t n =
                ::send(fd.get(), cfg.send.data() + sent, cfg.send.size() - sent, MSG_NOSIGNAL);
            if (n > 0) {
                sent += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!wait_fd(fd.get(), POLLOUT, deadline)) {
                    return false;
                }
                continue;
            }
            return false;
        }
    }

    if (!cfg.expect.empty()) {
        static constexpr std::size_t kMaxResponseBytes = 64 * 1024;
        std::string resp;
        resp.reserve(std::min<std::size_t>(cfg.expect.size() + 256, 4096));
        char buf[1024];

        while (resp.size() < kMaxResponseBytes) {
            const ssize_t n = ::recv(fd.get(), buf, sizeof(buf), 0);
            if (n > 0) {
                resp.append(buf, static_cast<std::size_t>(n));
                if (resp.find(cfg.expect) != std::string::npos) {
                    return true;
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
                if (!wait_fd(fd.get(), POLLIN, deadline)) {
                    break;
                }
                continue;
            }
            break;
        }

        return resp.find(cfg.expect) != std::string::npos;
    }

    return true;
}

void HealthChecker::run_loop() {
    std::vector<std::shared_ptr<UpstreamPool>> pools;
    {
        std::lock_guard<std::mutex> lock(mu_);
        pools = pools_;
    }

    if (pools.empty()) {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [this] { return !running_.load(std::memory_order_acquire); });
        return;
    }

    const TimePoint start_time = SteadyClock::now();
    std::vector<TimePoint> next_due(pools.size(), start_time);

    while (running_.load(std::memory_order_acquire)) {
        const TimePoint now = SteadyClock::now();
        TimePoint earliest = now + Milliseconds{1000};

        for (std::size_t i = 0; i < pools.size(); ++i) {
            if (!running_.load(std::memory_order_acquire)) {
                return;
            }
            if (now >= next_due[i]) {
                const auto& pool = pools[i];
                const auto& cfg = pool->health_check_config();
                const Milliseconds interval =
                    cfg.interval.count() >= 10 ? cfg.interval : Milliseconds{10};

                for (const auto& backend : pool->backends()) {
                    if (!running_.load(std::memory_order_acquire)) {
                        return;
                    }
                    if (backend->administratively_down) {
                        continue;
                    }
                    const bool ok = probe_tcp(*backend, cfg);
                    backend->apply_active_check_result(ok, cfg.rise, cfg.fall);
                }

                next_due[i] = SteadyClock::now() + interval;
            }

            if (next_due[i] < earliest) {
                earliest = next_due[i];
            }
        }

        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait_until(lock, earliest, [this] { return !running_.load(std::memory_order_acquire); });
    }
}

}  // namespace l4lb
