#include "l4lb/proxy.hpp"

#include "l4lb/logger.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <list>
#include <thread>

namespace l4lb {

namespace {

volatile sig_atomic_t g_shutdown_requested = 0;
volatile sig_atomic_t g_reload_requested = 0;

void handle_termination_signal(int /*signum*/) {
    g_shutdown_requested = 1;
}

void handle_reload_signal(int /*signum*/) {
    g_reload_requested = 1;
}

constexpr std::size_t kMaxSniPeekBytes = 16384;
constexpr std::size_t kUdpDatagramBufSize = 65536;
constexpr int kMaxConnectAttemptsCap = 16;
constexpr int kListenBacklog = 4096;

std::atomic<int64_t> g_last_emfile_log_ns{0};

struct WorkerExtra {
    std::list<std::string> udp_lru;
    std::unordered_map<std::string, std::list<std::string>::iterator> udp_lru_pos;
    std::atomic<bool> accept_retry_needed{false};

    void lru_touch(const std::string& key) {
        auto it = udp_lru_pos.find(key);
        if (it != udp_lru_pos.end()) {
            udp_lru.splice(udp_lru.end(), udp_lru, it->second);
        } else {
            udp_lru.push_back(key);
            udp_lru_pos[key] = std::prev(udp_lru.end());
        }
    }

    void lru_erase(const std::string& key) {
        auto it = udp_lru_pos.find(key);
        if (it != udp_lru_pos.end()) {
            udp_lru.erase(it->second);
            udp_lru_pos.erase(it);
        }
    }

    void lru_clear() {
        udp_lru.clear();
        udp_lru_pos.clear();
    }
};

std::mutex g_worker_extra_mu;
std::unordered_map<const Worker*, std::unique_ptr<WorkerExtra>> g_worker_extra;

WorkerExtra& get_worker_extra(const Worker* w) {
    std::lock_guard<std::mutex> lock(g_worker_extra_mu);
    auto& ptr = g_worker_extra[w];
    if (!ptr) {
        ptr = std::make_unique<WorkerExtra>();
    }
    return *ptr;
}

void erase_worker_extra(const Worker* w) {
    std::lock_guard<std::mutex> lock(g_worker_extra_mu);
    g_worker_extra.erase(w);
}

void log_emfile_throttled(int err) {
    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        SteadyClock::now().time_since_epoch()).count();
    int64_t prev = g_last_emfile_log_ns.load(std::memory_order_relaxed);
    constexpr int64_t kFiveSecNs = 5LL * 1000 * 1000 * 1000;
    if (now_ns - prev > kFiveSecNs &&
        g_last_emfile_log_ns.compare_exchange_strong(prev, now_ns, std::memory_order_relaxed)) {
        log_warn("proxy", "accept4 hit fd limit (" + std::string(std::strerror(err)) +
                              "); backing off briefly");
    }
}

void sync_backend_health_metric(const std::shared_ptr<Backend>& backend,
                                const std::shared_ptr<BackendMetrics>& bm) {
    if (!backend || !bm) {
        return;
    }
    switch (backend->health()) {
        case BackendHealth::Up:
            bm->healthy.store(1, std::memory_order_relaxed);
            break;
        case BackendHealth::Down:
            bm->healthy.store(0, std::memory_order_relaxed);
            break;
        case BackendHealth::Draining:
            bm->healthy.store(2, std::memory_order_relaxed);
            break;
    }
}

void update_epoll_for_tcp(EventLoop& loop,
                          int client_fd, uint32_t client_events,
                          int upstream_fd, uint32_t upstream_events) {
    if (client_fd >= 0) {
        auto r = loop.mod_fd(client_fd, client_events);
        (void)r;
    }
    if (upstream_fd >= 0) {
        auto r = loop.mod_fd(upstream_fd, upstream_events);
        (void)r;
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// ListenerRuntime
// ---------------------------------------------------------------------------
ListenerRuntime::ListenerRuntime(const ListenerConfig& cfg)
    : config(cfg),
      acl(cfg.acl_rules),
      limiter(cfg.limits.max_conns_per_ip) {}

ListenerRuntime::~ListenerRuntime() {
    if (listen_fd >= 0) {
        ::close(listen_fd);
        listen_fd = -1;
    }
}

// ---------------------------------------------------------------------------
// Worker internal session types
// ---------------------------------------------------------------------------
struct Worker::TcpConn {
    ListenerRuntime* lr = nullptr;
    int client_fd = -1;
    int upstream_fd = -1;
    bool client_registered = false;
    bool upstream_registered = false;

    Endpoint client_ep;
    Endpoint local_ep;
    IpAddress client_ip;
    ConnectionLimiter::Guard limit_guard;

    std::string target_upstream;
    std::string sni_hostname;
    std::shared_ptr<UpstreamPool> pool;
    std::shared_ptr<Backend> backend;
    std::shared_ptr<BackendMetrics> backend_metrics;
    std::vector<const Backend*> tried_backends;

    std::vector<uint8_t> c2u_buf;
    std::size_t c2u_off = 0;
    std::vector<uint8_t> u2c_buf;
    std::size_t u2c_off = 0;

    bool client_read_paused = false;
    bool upstream_read_paused = false;
    bool client_write_blocked = false;
    bool upstream_write_blocked = false;
    bool client_eof = false;
    bool upstream_eof = false;
    bool client_shut_wr = false;
    bool upstream_shut_wr = false;

    bool sni_peeking = false;
    bool connecting = false;
    bool proxy_proto_sent = false;
    bool closed = false;
    int connect_attempts = 0;

    TimePoint created_at{};
    TimePoint connect_started_at{};
    TimePoint last_activity{};
};

struct Worker::UdpSession {
    ListenerRuntime* lr = nullptr;
    std::string key;
    sockaddr_storage client_addr{};
    socklen_t client_addr_len = 0;
    IpAddress client_ip;
    Endpoint client_ep;
    int upstream_fd = -1;

    std::shared_ptr<UpstreamPool> pool;
    std::shared_ptr<Backend> backend;
    std::shared_ptr<BackendMetrics> backend_metrics;

    TimePoint last_activity{};
};

// ---------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------
Worker::Worker(uint32_t worker_id,
               const Config& config,
               std::shared_ptr<UpstreamRegistry> upstreams,
               std::shared_ptr<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>> balancers,
               std::shared_ptr<MetricsRegistry> metrics)
    : worker_id_(worker_id),
      config_(config),
      upstreams_(std::move(upstreams)),
      balancers_(std::move(balancers)),
      metrics_(std::move(metrics)) {}

Worker::~Worker() {
    stop();
}

Result<int> Worker::bind_listener_socket(const ListenerConfig& cfg) {
    int socktype = (cfg.protocol == Protocol::TCP) ? SOCK_STREAM : SOCK_DGRAM;
    auto resolved = Endpoint::resolve(cfg.listen, socktype);
    if (!resolved) {
        return resolved.error();
    }
    const auto& [addr, addr_len] = resolved.value();

    int fd = ::socket(addr.ss_family, socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return Error("socket() failed for " + cfg.listen.to_string() + ": " +
                         std::strerror(errno),
                     errno);
    }

    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    if (cfg.reuseport) {
        if (::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
            int err = errno;
            ::close(fd);
            return Error("setsockopt(SO_REUSEPORT) failed: " + std::string(std::strerror(err)), err);
        }
    }

    if (cfg.protocol == Protocol::TCP) {
        if (cfg.tcp_nodelay) {
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
        ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), addr_len) < 0) {
        int err = errno;
        ::close(fd);
        return Error("bind() failed for " + cfg.listen.to_string() + ": " + std::strerror(err),
                     err);
    }

    if (cfg.protocol == Protocol::TCP) {
        if (::listen(fd, kListenBacklog) < 0) {
            int err = errno;
            ::close(fd);
            return Error("listen() failed for " + cfg.listen.to_string() + ": " +
                             std::strerror(err),
                         err);
        }
    }

    return fd;
}

Result<void> Worker::start() {
    if (started_.load(std::memory_order_acquire)) {
        return {};
    }

    auto init_res = loop_.init();
    if (!init_res) {
        return init_res.error();
    }

    for (const auto& lcfg : config_.listeners) {
        auto lr = std::make_unique<ListenerRuntime>(lcfg);
        std::string lname = lcfg.name.empty() ? lcfg.listen.to_string() : lcfg.name;
        lr->metrics = metrics_->get_or_create_listener(lname, lcfg.protocol);

        auto bind_res = bind_listener_socket(lcfg);
        if (!bind_res) {
            return bind_res.error();
        }
        lr->listen_fd = bind_res.value();

        ListenerRuntime* lr_ptr = lr.get();
        auto add_res = loop_.add_fd(
            lr->listen_fd,
            IoEvent::Read | IoEvent::Edge,
            [this, lr_ptr](int /*fd*/, uint32_t /*events*/) {
                if (lr_ptr->config.protocol == Protocol::TCP) {
                    on_tcp_accept(lr_ptr);
                } else {
                    on_udp_client_readable(lr_ptr);
                }
            });
        if (!add_res) {
            return add_res.error();
        }

        listeners_.push_back(std::move(lr));
    }

    housekeeping_timer_id_ = loop_.add_periodic_timer(
        Milliseconds(500), [this]() { on_housekeeping(); });

    started_.store(true, std::memory_order_release);
    thread_ = std::thread([this]() { loop_.run(); });
    return {};
}

void Worker::stop() {
    if (!started_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }

    loop_.stop();
    if (thread_.joinable()) {
        thread_.join();
    }

    if (housekeeping_timer_id_ != 0) {
        loop_.cancel_timer(housekeeping_timer_id_);
        housekeeping_timer_id_ = 0;
    }

    // Drain any active TCP connections cleanly after worker thread has exited.
    auto conns_copy = tcp_conns_;
    for (auto& [fd, conn] : conns_copy) {
        (void)fd;
        if (conn && !conn->closed) {
            close_tcp_conn(conn);
        }
    }
    tcp_conns_.clear();

    // Drain any active UDP sessions.
    for (auto& [key, sess] : udp_sessions_) {
        (void)key;
        if (!sess) {
            continue;
        }
        if (sess->upstream_fd >= 0) {
            loop_.remove_fd(sess->upstream_fd);
            ::close(sess->upstream_fd);
            sess->upstream_fd = -1;
        }
        if (sess->lr && sess->lr->metrics) {
            sess->lr->metrics->udp_active_sessions.fetch_sub(1, std::memory_order_relaxed);
        }
        if (sess->backend) {
            sess->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
        }
        if (sess->backend_metrics) {
            sess->backend_metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
        }
    }
    udp_sessions_.clear();
    udp_by_upstream_fd_.clear();
    erase_worker_extra(this);

    for (auto& lr : listeners_) {
        if (lr && lr->listen_fd >= 0) {
            loop_.remove_fd(lr->listen_fd);
        }
    }
}

std::vector<uint16_t> Worker::bound_ports() const {
    std::vector<uint16_t> ports;
    ports.reserve(listeners_.size());
    for (const auto& lr : listeners_) {
        if (!lr || lr->listen_fd < 0) {
            ports.push_back(0);
            continue;
        }
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (::getsockname(lr->listen_fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
            if (ss.ss_family == AF_INET) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
                ports.push_back(ntohs(sin->sin_port));
            } else if (ss.ss_family == AF_INET6) {
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
                ports.push_back(ntohs(sin6->sin6_port));
            } else {
                ports.push_back(0);
            }
        } else {
            ports.push_back(0);
        }
    }
    return ports;
}

void Worker::on_tcp_accept(ListenerRuntime* lr) {
    while (true) {
        sockaddr_storage client_ss{};
        socklen_t client_len = sizeof(client_ss);
        int client_fd = ::accept4(lr->listen_fd,
                                  reinterpret_cast<sockaddr*>(&client_ss),
                                  &client_len,
                                  SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client_fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EMFILE || errno == ENFILE) {
                log_emfile_throttled(errno);
                get_worker_extra(this).accept_retry_needed.store(true, std::memory_order_release);
                std::this_thread::yield();
                break;
            }
            log_warn("proxy", "accept4 failed: " + std::string(std::strerror(errno)));
            break;
        }

        if (config_.global.max_connections > 0 &&
            tcp_conns_.size() >= config_.global.max_connections) {
            ::close(client_fd);
            metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
            continue;
        }

        int one = 1;
        ::setsockopt(client_fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        if (lr->config.tcp_nodelay) {
            ::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }

        Endpoint client_ep = Endpoint::from_sockaddr(
            reinterpret_cast<const sockaddr*>(&client_ss), client_len);

        sockaddr_storage local_ss{};
        socklen_t local_len = sizeof(local_ss);
        Endpoint local_ep = lr->config.listen;
        if (::getsockname(client_fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) == 0) {
            local_ep = Endpoint::from_sockaddr(
                reinterpret_cast<const sockaddr*>(&local_ss), local_len);
        }

        start_tcp_session(lr, client_fd, client_ep, local_ep);
    }
}

void Worker::start_tcp_session(ListenerRuntime* lr, int client_fd,
                               const Endpoint& client_ep, const Endpoint& local_ep) {
    IpAddress client_ip = IpAddress::parse(client_ep.host).value_or(IpAddress{});

    // ACL enforcement (fail closed on invalid client IP)
    if (!lr->acl.empty() && (!client_ip.valid() || !lr->acl.is_allowed(client_ip))) {
        lr->metrics->acl_denied.fetch_add(1, std::memory_order_relaxed);
        metrics_->acl_denied_total.fetch_add(1, std::memory_order_relaxed);
        log_debug("proxy", "ACL denied connection from " + client_ep.to_string());
        ::close(client_fd);
        return;
    }

    // Per-IP concurrent connection limit (limit_conn)
    if (!lr->limiter.try_acquire(client_ip)) {
        lr->metrics->rate_limited.fetch_add(1, std::memory_order_relaxed);
        metrics_->limit_conn_rejected_total.fetch_add(1, std::memory_order_relaxed);
        log_debug("proxy", "limit_conn rejected connection from " + client_ep.to_string());
        ::close(client_fd);
        return;
    }

    auto conn = std::make_shared<TcpConn>();
    conn->lr = lr;
    conn->client_fd = client_fd;
    conn->client_ep = client_ep;
    conn->local_ep = local_ep;
    conn->client_ip = client_ip;
    conn->limit_guard = ConnectionLimiter::Guard(&lr->limiter, client_ip);
    conn->target_upstream = lr->config.proxy_pass;
    conn->created_at = SteadyClock::now();
    conn->last_activity = conn->created_at;

    tcp_conns_[client_fd] = conn;
    lr->metrics->connections_total.fetch_add(1, std::memory_order_relaxed);
    lr->metrics->active_connections.fetch_add(1, std::memory_order_relaxed);
    metrics_->connections_total.fetch_add(1, std::memory_order_relaxed);
    metrics_->active_connections.fetch_add(1, std::memory_order_relaxed);

    auto add_res = loop_.add_fd(
        client_fd,
        IoEvent::Read | IoEvent::Edge | IoEvent::RdHup,
        [this, conn](int /*fd*/, uint32_t events) {
            on_tcp_client_event(conn, events);
        });
    if (!add_res) {
        log_warn("proxy", "Failed to register client fd: " + add_res.error().message);
        close_tcp_conn(conn);
        return;
    }
    conn->client_registered = true;

    if (lr->config.ssl_preread) {
        conn->sni_peeking = true;
        handle_sni_peek(conn);
    } else {
        connect_upstream(conn, conn->target_upstream);
    }
}

void Worker::handle_sni_peek(std::shared_ptr<TcpConn> conn) {
    if (!conn || conn->closed || !conn->sni_peeking) {
        return;
    }

    const std::size_t max_peek = std::min<std::size_t>(
        kMaxSniPeekBytes, std::max<std::size_t>(conn->lr->config.buffer_size, 4096));

    uint8_t tmp[4096];
    while (conn->c2u_buf.size() < max_peek) {
        std::size_t space = std::min(sizeof(tmp), max_peek - conn->c2u_buf.size());
        ssize_t n = ::recv(conn->client_fd, tmp, space, 0);
        if (n > 0) {
            conn->c2u_buf.insert(conn->c2u_buf.end(), tmp, tmp + n);
            conn->last_activity = SteadyClock::now();
            conn->lr->metrics->bytes_in.fetch_add(static_cast<uint64_t>(n),
                                                  std::memory_order_relaxed);
            metrics_->bytes_in.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
        } else if (n == 0) {
            conn->client_eof = true;
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            close_tcp_conn(conn);
            return;
        }
    }

    if (conn->c2u_buf.empty()) {
        if (conn->client_eof) {
            close_tcp_conn(conn);
        }
        return;
    }

    SniParseResult sni = parse_tls_client_hello_sni(conn->c2u_buf.data(), conn->c2u_buf.size());
    if (sni.status == SniParseStatus::NeedMoreData &&
        !conn->client_eof &&
        conn->c2u_buf.size() < max_peek) {
        return;
    }

    conn->sni_peeking = false;
    conn->target_upstream = conn->lr->config.proxy_pass;

    if (sni.status == SniParseStatus::Ok && !sni.server_name.empty()) {
        conn->sni_hostname = sni.server_name;
        for (const auto& route : conn->lr->config.sni_routes) {
            if (match_sni_pattern(route.pattern, sni.server_name)) {
                conn->target_upstream = route.upstream;
                conn->lr->metrics->sni_routed.fetch_add(1, std::memory_order_relaxed);
                log_debug("proxy", "SNI routed " + sni.server_name + " -> " + route.upstream);
                break;
            }
        }
    }

    connect_upstream(conn, conn->target_upstream);
}

void Worker::connect_upstream(std::shared_ptr<TcpConn> conn, const std::string& upstream_name) {
    if (!conn || conn->closed) {
        return;
    }

    auto pool = upstreams_ ? upstreams_->get_pool(upstream_name) : nullptr;
    if (!pool || !balancers_) {
        log_warn("proxy", "Upstream pool not found: " + upstream_name);
        conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
        metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
        close_tcp_conn(conn);
        return;
    }
    auto lb_it = balancers_->find(upstream_name);
    if (lb_it == balancers_->end() || !lb_it->second) {
        log_warn("proxy", "Upstream pool not found: " + upstream_name);
        conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
        metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
        close_tcp_conn(conn);
        return;
    }

    const int max_attempts = std::clamp<int>(
        static_cast<int>(pool->backends().size()), 1, kMaxConnectAttemptsCap);

    while (conn->connect_attempts < max_attempts) {
        conn->connect_attempts++;

        SelectContext ctx;
        ctx.client_ip = conn->client_ip;
        ctx.client_port = conn->client_ep.port;
        ctx.hash_key = conn->sni_hostname;
        ctx.now = SteadyClock::now();

        auto backend = lb_it->second->select(*pool, ctx);
        if (backend &&
            std::find(conn->tried_backends.begin(), conn->tried_backends.end(), backend.get()) !=
                conn->tried_backends.end()) {
            // Try to pick a different available backend on failover.
            auto avail = pool->available_backends(ctx.now);
            std::shared_ptr<Backend> alt;
            for (const auto& candidate : avail) {
                if (std::find(conn->tried_backends.begin(), conn->tried_backends.end(),
                              candidate.get()) == conn->tried_backends.end()) {
                    alt = candidate;
                    break;
                }
            }
            if (alt) {
                backend = alt;
            }
        }
        if (!backend) {
            log_warn("proxy", "No available backend in upstream: " + upstream_name);
            conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
            metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
            close_tcp_conn(conn);
            return;
        }
        conn->tried_backends.push_back(backend.get());

        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (backend->has_resolved_addr) {
            ss = backend->resolved_addr;
            slen = backend->resolved_len;
        } else {
            auto r = Endpoint::resolve(backend->endpoint, SOCK_STREAM);
            if (!r) {
                backend->record_failure(ctx.now);
                auto bm = metrics_->get_or_create_backend(pool->name(), backend->address_string());
                bm->failures_total.fetch_add(1, std::memory_order_relaxed);
                bm->connect_errors.fetch_add(1, std::memory_order_relaxed);
                sync_backend_health_metric(backend, bm);
                continue;
            }
            ss = r.value().first;
            slen = r.value().second;
        }

        int ufd = ::socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (ufd < 0) {
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS) {
                log_emfile_throttled(errno);
                conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                close_tcp_conn(conn);
                return;
            }
            backend->record_failure(ctx.now);
            continue;
        }

        int one = 1;
        ::setsockopt(ufd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        if (conn->lr->config.tcp_nodelay) {
            ::setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }

        auto bm = metrics_->get_or_create_backend(pool->name(), backend->address_string());
        conn->pool = pool;
        conn->backend = backend;
        conn->backend_metrics = bm;
        conn->upstream_fd = ufd;
        conn->connect_started_at = SteadyClock::now();
        conn->last_activity = conn->connect_started_at;

        backend->active_conns.fetch_add(1, std::memory_order_relaxed);
        backend->total_conns.fetch_add(1, std::memory_order_relaxed);
        bm->active_connections.fetch_add(1, std::memory_order_relaxed);
        bm->connections_total.fetch_add(1, std::memory_order_relaxed);

        int rc = ::connect(ufd, reinterpret_cast<const sockaddr*>(&ss), slen);
        if (rc == 0) {
            // Immediate connect success.
            backend->record_success();
            sync_backend_health_metric(backend, bm);
            auto latency_us = std::chrono::duration_cast<std::chrono::microseconds>(
                SteadyClock::now() - conn->connect_started_at).count();
            bm->connect_latency_us_sum.fetch_add(
                static_cast<uint64_t>(std::max<int64_t>(0, latency_us)), std::memory_order_relaxed);
            bm->connect_latency_count.fetch_add(1, std::memory_order_relaxed);

            if (conn->lr->config.proxy_protocol && !conn->proxy_proto_sent) {
                std::string hdr = ProxyProtocolV1::build_from_endpoints(
                    conn->client_ep, conn->local_ep);
                conn->c2u_buf.insert(conn->c2u_buf.begin(), hdr.begin(), hdr.end());
                conn->proxy_proto_sent = true;
            }

            conn->connecting = false;
            auto add_res = loop_.add_fd(
                ufd,
                IoEvent::Read | IoEvent::Edge | IoEvent::RdHup,
                [this, conn](int /*fd*/, uint32_t events) {
                    on_tcp_upstream_event(conn, events);
                });
            if (!add_res) {
                close_tcp_conn(conn);
                return;
            }
            conn->upstream_registered = true;

            // Flush any bytes already buffered (e.g. PROXY header or SNI peek data).
            if (conn->c2u_off < conn->c2u_buf.size()) {
                bool close_after = conn->client_eof;
                uint64_t sent_counter = 0;
                flush_buffer(conn->upstream_fd, conn->c2u_buf, conn->c2u_off,
                             sent_counter, conn->upstream_write_blocked, close_after);
                if (conn->backend) {
                    conn->backend->bytes_in.fetch_add(sent_counter, std::memory_order_relaxed);
                }
                if (conn->backend_metrics) {
                    conn->backend_metrics->bytes_in.fetch_add(sent_counter, std::memory_order_relaxed);
                }
                if (conn->client_eof && conn->c2u_off >= conn->c2u_buf.size() &&
                    !conn->upstream_shut_wr) {
                    ::shutdown(conn->upstream_fd, SHUT_WR);
                    conn->upstream_shut_wr = true;
                }
            }

            uint32_t cev = IoEvent::Edge | IoEvent::RdHup;
            if (!conn->client_eof && !conn->client_read_paused) {
                cev |= IoEvent::Read;
            }
            if (conn->u2c_off < conn->u2c_buf.size()) {
                cev |= IoEvent::Write;
            }
            uint32_t uev = IoEvent::Edge | IoEvent::RdHup;
            if (!conn->upstream_eof && !conn->upstream_read_paused) {
                uev |= IoEvent::Read;
            }
            if (conn->c2u_off < conn->c2u_buf.size()) {
                uev |= IoEvent::Write;
            }
            update_epoll_for_tcp(loop_, conn->client_fd, cev, conn->upstream_fd, uev);
            return;
        }

        if (errno == EINPROGRESS) {
            conn->connecting = true;
            auto add_res = loop_.add_fd(
                ufd,
                IoEvent::Write | IoEvent::Read | IoEvent::Edge | IoEvent::RdHup,
                [this, conn](int /*fd*/, uint32_t events) {
                    on_tcp_upstream_event(conn, events);
                });
            if (!add_res) {
                close_tcp_conn(conn);
                return;
            }
            conn->upstream_registered = true;
            return;
        }

        // Immediate connect failure — clean up and try another backend.
        ::close(ufd);
        conn->upstream_fd = -1;
        backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
        bm->active_connections.fetch_sub(1, std::memory_order_relaxed);
        backend->record_failure(SteadyClock::now());
        bm->failures_total.fetch_add(1, std::memory_order_relaxed);
        bm->connect_errors.fetch_add(1, std::memory_order_relaxed);
        sync_backend_health_metric(backend, bm);
        conn->backend.reset();
        conn->backend_metrics.reset();
    }

    conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
    metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
    close_tcp_conn(conn);
}

void Worker::flush_buffer(int dst_fd, std::vector<uint8_t>& buf, std::size_t& offset,
                          uint64_t& bytes_counter, bool& write_blocked, bool& close_after_flush) {
    write_blocked = false;
    while (offset < buf.size()) {
        ssize_t n = ::send(dst_fd, buf.data() + offset, buf.size() - offset, MSG_NOSIGNAL);
        if (n > 0) {
            offset += static_cast<std::size_t>(n);
            bytes_counter += static_cast<uint64_t>(n);
        } else if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                write_blocked = true;
                break;
            }
            close_after_flush = true;
            return;
        } else {
            break;
        }
    }

    if (offset >= buf.size()) {
        buf.clear();
        offset = 0;
    } else if (offset > buf.size() / 2) {
        buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(offset));
        offset = 0;
    }
}

void Worker::on_tcp_client_event(std::shared_ptr<TcpConn> conn, uint32_t events) {
    if (!conn || conn->closed) {
        return;
    }

    const bool has_error = (events & IoEvent::Error) != 0;

    if (conn->sni_peeking) {
        if (events & (IoEvent::Read | IoEvent::RdHup | IoEvent::HangUp | IoEvent::Error)) {
            handle_sni_peek(conn);
        }
        if (!conn->closed && has_error && conn->sni_peeking) {
            close_tcp_conn(conn);
        }
        return;
    }

    if (conn->connecting && has_error) {
        close_tcp_conn(conn);
        return;
    }

    const std::size_t max_buf = std::max<std::size_t>(conn->lr->config.buffer_size, 4096);

    // Flush pending upstream->client data if client is writable.
    if ((events & IoEvent::Write) && conn->u2c_off < conn->u2c_buf.size()) {
        uint64_t sent = 0;
        bool hard_err = false;
        flush_buffer(conn->client_fd, conn->u2c_buf, conn->u2c_off,
                     sent, conn->client_write_blocked, hard_err);
        if (sent > 0) {
            conn->last_activity = SteadyClock::now();
            conn->lr->metrics->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            metrics_->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            if (conn->backend) {
                conn->backend->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            }
        }
        if (hard_err) {
            close_tcp_conn(conn);
            return;
        }
        if (conn->upstream_read_paused && (conn->u2c_buf.size() - conn->u2c_off) < max_buf / 2) {
            conn->upstream_read_paused = false;
        }
        if (conn->upstream_eof && conn->u2c_off >= conn->u2c_buf.size() && !conn->client_shut_wr) {
            ::shutdown(conn->client_fd, SHUT_WR);
            conn->client_shut_wr = true;
        }
    }

    // Read from client -> c2u_buf (unless paused for backpressure or EOF already seen).
    if ((events & (IoEvent::Read | IoEvent::RdHup | IoEvent::HangUp | IoEvent::Error)) &&
        !conn->client_eof) {
        uint8_t tmp[16384];
        while (!conn->client_eof) {
            std::size_t pending = conn->c2u_buf.size() - conn->c2u_off;
            if (pending >= max_buf) {
                conn->client_read_paused = true;
                break;
            }
            std::size_t space = std::min(sizeof(tmp), max_buf - pending);
            ssize_t n = ::recv(conn->client_fd, tmp, space, 0);
            if (n > 0) {
                conn->c2u_buf.insert(conn->c2u_buf.end(), tmp, tmp + n);
                conn->last_activity = SteadyClock::now();
                conn->lr->metrics->bytes_in.fetch_add(static_cast<uint64_t>(n),
                                                      std::memory_order_relaxed);
                metrics_->bytes_in.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
            } else if (n == 0) {
                conn->client_eof = true;
                break;
            } else {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                close_tcp_conn(conn);
                return;
            }
        }
    }

    // Try forwarding c2u_buf immediately if upstream is connected.
    if (!conn->connecting && conn->upstream_fd >= 0 && conn->c2u_off < conn->c2u_buf.size()) {
        uint64_t sent = 0;
        bool hard_err = false;
        flush_buffer(conn->upstream_fd, conn->c2u_buf, conn->c2u_off,
                     sent, conn->upstream_write_blocked, hard_err);
        if (sent > 0) {
            conn->last_activity = SteadyClock::now();
            if (conn->backend) {
                conn->backend->bytes_in.fetch_add(sent, std::memory_order_relaxed);
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->bytes_in.fetch_add(sent, std::memory_order_relaxed);
            }
        }
        if (hard_err) {
            close_tcp_conn(conn);
            return;
        }
        if (conn->client_read_paused && (conn->c2u_buf.size() - conn->c2u_off) < max_buf / 2) {
            conn->client_read_paused = false;
        }
    }

    // Propagate half-close client -> upstream once c2u_buf is drained.
    if (!conn->connecting && conn->upstream_fd >= 0 &&
        conn->client_eof && conn->c2u_off >= conn->c2u_buf.size() &&
        !conn->upstream_shut_wr) {
        ::shutdown(conn->upstream_fd, SHUT_WR);
        conn->upstream_shut_wr = true;
    }

    if (has_error || (conn->client_shut_wr && conn->upstream_shut_wr)) {
        close_tcp_conn(conn);
        return;
    }

    // Update epoll masks for both sides.
    uint32_t cev = IoEvent::Edge | IoEvent::RdHup;
    if (!conn->client_eof && !conn->client_read_paused) {
        cev |= IoEvent::Read;
    }
    if (conn->u2c_off < conn->u2c_buf.size()) {
        cev |= IoEvent::Write;
    }
    uint32_t uev = IoEvent::Edge | IoEvent::RdHup;
    if (conn->connecting) {
        uev |= IoEvent::Write | IoEvent::Read;
    } else {
        if (!conn->upstream_eof && !conn->upstream_read_paused) {
            uev |= IoEvent::Read;
        }
        if (conn->c2u_off < conn->c2u_buf.size()) {
            uev |= IoEvent::Write;
        }
    }
    update_epoll_for_tcp(loop_, conn->client_fd, cev, conn->upstream_fd, uev);
}

void Worker::on_tcp_upstream_event(std::shared_ptr<TcpConn> conn, uint32_t events) {
    if (!conn || conn->closed) {
        return;
    }

    if (conn->connecting) {
        int err = 0;
        socklen_t len = sizeof(err);
        if (::getsockopt(conn->upstream_fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
            err = errno;
        }
        if (err != 0 || (events & IoEvent::Error)) {
            // Failed non-blocking connect — record passive failure and failover.
            loop_.remove_fd(conn->upstream_fd);
            conn->upstream_registered = false;
            ::close(conn->upstream_fd);
            conn->upstream_fd = -1;
            conn->connecting = false;

            if (conn->backend) {
                conn->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
                conn->backend->record_failure(SteadyClock::now());
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
                conn->backend_metrics->failures_total.fetch_add(1, std::memory_order_relaxed);
                conn->backend_metrics->connect_errors.fetch_add(1, std::memory_order_relaxed);
                sync_backend_health_metric(conn->backend, conn->backend_metrics);
            }
            const int max_attempts = conn->pool
                ? std::clamp<int>(static_cast<int>(conn->pool->backends().size()), 1, kMaxConnectAttemptsCap)
                : 1;
            conn->backend.reset();
            conn->backend_metrics.reset();

            if (conn->connect_attempts < max_attempts) {
                connect_upstream(conn, conn->target_upstream);
            } else {
                conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                close_tcp_conn(conn);
            }
            return;
        }

        // Connect succeeded!
        conn->connecting = false;
        conn->last_activity = SteadyClock::now();
        if (conn->backend) {
            conn->backend->record_success();
        }
        if (conn->backend_metrics) {
            auto latency_us = std::chrono::duration_cast<std::chrono::microseconds>(
                conn->last_activity - conn->connect_started_at).count();
            conn->backend_metrics->connect_latency_us_sum.fetch_add(
                static_cast<uint64_t>(std::max<int64_t>(0, latency_us)), std::memory_order_relaxed);
            conn->backend_metrics->connect_latency_count.fetch_add(1, std::memory_order_relaxed);
            sync_backend_health_metric(conn->backend, conn->backend_metrics);
        }

        if (conn->lr->config.proxy_protocol && !conn->proxy_proto_sent) {
            std::string hdr = ProxyProtocolV1::build_from_endpoints(
                conn->client_ep, conn->local_ep);
            conn->c2u_buf.insert(conn->c2u_buf.begin(), hdr.begin(), hdr.end());
            conn->proxy_proto_sent = true;
        }
    }

    const bool has_error = (events & IoEvent::Error) != 0;

    const std::size_t max_buf = std::max<std::size_t>(conn->lr->config.buffer_size, 4096);

    // Flush pending client->upstream data.
    if (!has_error && conn->c2u_off < conn->c2u_buf.size()) {
        uint64_t sent = 0;
        bool hard_err = false;
        flush_buffer(conn->upstream_fd, conn->c2u_buf, conn->c2u_off,
                     sent, conn->upstream_write_blocked, hard_err);
        if (sent > 0) {
            conn->last_activity = SteadyClock::now();
            if (conn->backend) {
                conn->backend->bytes_in.fetch_add(sent, std::memory_order_relaxed);
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->bytes_in.fetch_add(sent, std::memory_order_relaxed);
            }
        }
        if (hard_err) {
            close_tcp_conn(conn);
            return;
        }
        if (conn->client_read_paused && (conn->c2u_buf.size() - conn->c2u_off) < max_buf / 2) {
            conn->client_read_paused = false;
        }
        if (conn->client_eof && conn->c2u_off >= conn->c2u_buf.size() && !conn->upstream_shut_wr) {
            ::shutdown(conn->upstream_fd, SHUT_WR);
            conn->upstream_shut_wr = true;
        }
    }

    // Read from upstream -> u2c_buf.
    if ((events & (IoEvent::Read | IoEvent::RdHup | IoEvent::HangUp | IoEvent::Error)) &&
        !conn->upstream_eof) {
        uint8_t tmp[16384];
        while (!conn->upstream_eof) {
            std::size_t pending = conn->u2c_buf.size() - conn->u2c_off;
            if (pending >= max_buf) {
                conn->upstream_read_paused = true;
                break;
            }
            std::size_t space = std::min(sizeof(tmp), max_buf - pending);
            ssize_t n = ::recv(conn->upstream_fd, tmp, space, 0);
            if (n > 0) {
                conn->u2c_buf.insert(conn->u2c_buf.end(), tmp, tmp + n);
                conn->last_activity = SteadyClock::now();
            } else if (n == 0) {
                conn->upstream_eof = true;
                break;
            } else {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                conn->upstream_eof = true;
                break;
            }
        }
    }

    // Try forwarding u2c_buf immediately to client.
    if (conn->client_fd >= 0 && conn->u2c_off < conn->u2c_buf.size()) {
        uint64_t sent = 0;
        bool hard_err = false;
        flush_buffer(conn->client_fd, conn->u2c_buf, conn->u2c_off,
                     sent, conn->client_write_blocked, hard_err);
        if (sent > 0) {
            conn->last_activity = SteadyClock::now();
            conn->lr->metrics->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            metrics_->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            if (conn->backend) {
                conn->backend->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->bytes_out.fetch_add(sent, std::memory_order_relaxed);
            }
        }
        if (hard_err) {
            close_tcp_conn(conn);
            return;
        }
        if (conn->upstream_read_paused && (conn->u2c_buf.size() - conn->u2c_off) < max_buf / 2) {
            conn->upstream_read_paused = false;
        }
    }

    // Propagate half-close upstream -> client once u2c_buf is drained.
    if (conn->client_fd >= 0 && conn->upstream_eof &&
        conn->u2c_off >= conn->u2c_buf.size() && !conn->client_shut_wr) {
        ::shutdown(conn->client_fd, SHUT_WR);
        conn->client_shut_wr = true;
    }

    if (has_error || (conn->client_shut_wr && conn->upstream_shut_wr)) {
        close_tcp_conn(conn);
        return;
    }

    // Update epoll masks.
    uint32_t cev = IoEvent::Edge | IoEvent::RdHup;
    if (!conn->client_eof && !conn->client_read_paused) {
        cev |= IoEvent::Read;
    }
    if (conn->u2c_off < conn->u2c_buf.size()) {
        cev |= IoEvent::Write;
    }
    uint32_t uev = IoEvent::Edge | IoEvent::RdHup;
    if (!conn->upstream_eof && !conn->upstream_read_paused) {
        uev |= IoEvent::Read;
    }
    if (conn->c2u_off < conn->c2u_buf.size()) {
        uev |= IoEvent::Write;
    }
    update_epoll_for_tcp(loop_, conn->client_fd, cev, conn->upstream_fd, uev);
}

void Worker::close_tcp_conn(std::shared_ptr<TcpConn> conn) {
    if (!conn || conn->closed) {
        return;
    }
    conn->closed = true;

    if (conn->client_fd >= 0) {
        tcp_conns_.erase(conn->client_fd);
        if (conn->client_registered) {
            loop_.remove_fd(conn->client_fd);
            conn->client_registered = false;
        }
        ::close(conn->client_fd);
        conn->client_fd = -1;
    }

    if (conn->upstream_fd >= 0) {
        if (conn->upstream_registered) {
            loop_.remove_fd(conn->upstream_fd);
            conn->upstream_registered = false;
        }
        ::close(conn->upstream_fd);
        conn->upstream_fd = -1;
    }

    if (conn->backend) {
        conn->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
    }
    if (conn->backend_metrics) {
        conn->backend_metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
    }

    if (conn->lr && conn->lr->metrics) {
        conn->lr->metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
    }
    metrics_->active_connections.fetch_sub(1, std::memory_order_relaxed);
    conn->limit_guard.release();
}

// ---------------------------------------------------------------------------
// UDP proxy
// ---------------------------------------------------------------------------
void Worker::on_udp_client_readable(ListenerRuntime* lr) {
    thread_local std::vector<uint8_t> buf(kUdpDatagramBufSize);
    auto& extra = get_worker_extra(this);

    while (true) {
        sockaddr_storage client_ss{};
        socklen_t client_len = sizeof(client_ss);
        ssize_t n = ::recvfrom(lr->listen_fd, buf.data(), buf.size(), 0,
                               reinterpret_cast<sockaddr*>(&client_ss), &client_len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            log_warn("proxy", "UDP recvfrom failed: " + std::string(std::strerror(errno)));
            break;
        }

        Endpoint client_ep = Endpoint::from_sockaddr(
            reinterpret_cast<const sockaddr*>(&client_ss), client_len);
        IpAddress client_ip = IpAddress::parse(client_ep.host).value_or(IpAddress{});

        if (!lr->acl.empty() && (!client_ip.valid() || !lr->acl.is_allowed(client_ip))) {
            lr->metrics->acl_denied.fetch_add(1, std::memory_order_relaxed);
            metrics_->acl_denied_total.fetch_add(1, std::memory_order_relaxed);
            continue;
        }

        std::string key = lr->metrics->name + "|" + client_ep.to_string();
        std::shared_ptr<UdpSession> sess;

        auto it = udp_sessions_.find(key);
        if (it != udp_sessions_.end()) {
            sess = it->second;
            extra.lru_touch(key);
        } else {
            const std::size_t max_udp_sessions =
                lr->config.limits.udp_session_limit > 0
                    ? static_cast<std::size_t>(lr->config.limits.udp_session_limit)
                    : std::max<std::size_t>(config_.global.max_connections, 4096);
            while (udp_sessions_.size() >= max_udp_sessions && !extra.udp_lru.empty()) {
                // O(1) eviction of the oldest idle UDP session to bound memory under floods.
                std::string victim_key = std::move(extra.udp_lru.front());
                extra.udp_lru.pop_front();
                extra.udp_lru_pos.erase(victim_key);

                auto vit = udp_sessions_.find(victim_key);
                if (vit == udp_sessions_.end()) {
                    continue;
                }
                auto victim = vit->second;
                udp_sessions_.erase(vit);
                if (victim) {
                    if (victim->upstream_fd >= 0) {
                        udp_by_upstream_fd_.erase(victim->upstream_fd);
                        loop_.remove_fd(victim->upstream_fd);
                        ::close(victim->upstream_fd);
                        victim->upstream_fd = -1;
                    }
                    if (victim->lr && victim->lr->metrics) {
                        victim->lr->metrics->udp_active_sessions.fetch_sub(
                            1, std::memory_order_relaxed);
                    }
                    if (victim->backend) {
                        victim->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
                    }
                    if (victim->backend_metrics) {
                        victim->backend_metrics->active_connections.fetch_sub(
                            1, std::memory_order_relaxed);
                    }
                }
            }

            auto pool = upstreams_ ? upstreams_->get_pool(lr->config.proxy_pass) : nullptr;
            if (!pool || !balancers_) {
                lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            auto lb_it = balancers_->find(lr->config.proxy_pass);
            if (lb_it == balancers_->end() || !lb_it->second) {
                lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            SelectContext ctx;
            ctx.client_ip = client_ip;
            ctx.client_port = client_ep.port;
            ctx.now = SteadyClock::now();

            auto backend = lb_it->second->select(*pool, ctx);
            if (!backend) {
                lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            sockaddr_storage dst_ss{};
            socklen_t dst_len = 0;
            if (backend->has_resolved_addr) {
                dst_ss = backend->resolved_addr;
                dst_len = backend->resolved_len;
            } else {
                auto resolved = Endpoint::resolve(backend->endpoint, SOCK_DGRAM);
                if (!resolved) {
                    backend->record_failure(ctx.now);
                    continue;
                }
                dst_ss = resolved.value().first;
                dst_len = resolved.value().second;
            }

            int ufd = ::socket(dst_ss.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (ufd < 0) {
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS) {
                    log_emfile_throttled(errno);
                } else {
                    backend->record_failure(ctx.now);
                }
                lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
                metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (::connect(ufd, reinterpret_cast<const sockaddr*>(&dst_ss), dst_len) < 0) {
                ::close(ufd);
                backend->record_failure(ctx.now);
                continue;
            }

            auto bm = metrics_->get_or_create_backend(pool->name(), backend->address_string());
            sess = std::make_shared<UdpSession>();
            sess->lr = lr;
            sess->key = key;
            sess->client_addr = client_ss;
            sess->client_addr_len = client_len;
            sess->client_ip = client_ip;
            sess->client_ep = client_ep;
            sess->upstream_fd = ufd;
            sess->pool = pool;
            sess->backend = backend;
            sess->backend_metrics = bm;
            sess->last_activity = ctx.now;

            auto add_res = loop_.add_fd(
                ufd,
                IoEvent::Read | IoEvent::Edge,
                [this, sess](int /*fd*/, uint32_t /*events*/) {
                    on_udp_upstream_readable(sess);
                });
            if (!add_res) {
                ::close(ufd);
                continue;
            }

            udp_sessions_[key] = sess;
            udp_by_upstream_fd_[ufd] = sess;
            extra.lru_touch(key);

            lr->metrics->udp_active_sessions.fetch_add(1, std::memory_order_relaxed);
            lr->metrics->connections_total.fetch_add(1, std::memory_order_relaxed);
            metrics_->connections_total.fetch_add(1, std::memory_order_relaxed);
            backend->active_conns.fetch_add(1, std::memory_order_relaxed);
            backend->total_conns.fetch_add(1, std::memory_order_relaxed);
            bm->active_connections.fetch_add(1, std::memory_order_relaxed);
            bm->connections_total.fetch_add(1, std::memory_order_relaxed);
        }

        sess->last_activity = SteadyClock::now();
        ssize_t sent = ::send(sess->upstream_fd, buf.data(), static_cast<std::size_t>(n),
                              MSG_NOSIGNAL);
        if (sent > 0) {
            auto bytes = static_cast<uint64_t>(sent);
            lr->metrics->udp_packets_in.fetch_add(1, std::memory_order_relaxed);
            lr->metrics->bytes_in.fetch_add(bytes, std::memory_order_relaxed);
            metrics_->bytes_in.fetch_add(bytes, std::memory_order_relaxed);
            if (sess->backend) {
                sess->backend->bytes_in.fetch_add(bytes, std::memory_order_relaxed);
            }
            if (sess->backend_metrics) {
                sess->backend_metrics->bytes_in.fetch_add(bytes, std::memory_order_relaxed);
            }
        }
    }
}

void Worker::on_udp_upstream_readable(std::shared_ptr<UdpSession> sess) {
    if (!sess || sess->upstream_fd < 0) {
        return;
    }

    thread_local std::vector<uint8_t> buf(kUdpDatagramBufSize);
    auto& extra = get_worker_extra(this);

    while (true) {
        ssize_t n = ::recv(sess->upstream_fd, buf.data(), buf.size(), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            break;
        }
        sess->last_activity = SteadyClock::now();
        extra.lru_touch(sess->key);
        ssize_t sent = ::sendto(sess->lr->listen_fd,
                                buf.data(),
                                static_cast<std::size_t>(n),
                                MSG_NOSIGNAL,
                                reinterpret_cast<const sockaddr*>(&sess->client_addr),
                                sess->client_addr_len);
        if (sent > 0) {
            auto bytes = static_cast<uint64_t>(sent);
            sess->lr->metrics->udp_packets_out.fetch_add(1, std::memory_order_relaxed);
            sess->lr->metrics->bytes_out.fetch_add(bytes, std::memory_order_relaxed);
            metrics_->bytes_out.fetch_add(bytes, std::memory_order_relaxed);
            if (sess->backend) {
                sess->backend->bytes_out.fetch_add(bytes, std::memory_order_relaxed);
            }
            if (sess->backend_metrics) {
                sess->backend_metrics->bytes_out.fetch_add(bytes, std::memory_order_relaxed);
            }
        }
    }
}

void Worker::expire_sessions() {
    const TimePoint now = SteadyClock::now();
    auto& extra = get_worker_extra(this);

    std::vector<std::shared_ptr<TcpConn>> expired_tcp;
    for (const auto& [fd, conn] : tcp_conns_) {
        (void)fd;
        if (!conn || conn->closed || !conn->lr) {
            continue;
        }
        if (conn->sni_peeking) {
            if (now - conn->created_at > conn->lr->config.proxy_connect_timeout) {
                expired_tcp.push_back(conn);
            }
        } else if (conn->connecting) {
            if (now - conn->connect_started_at > conn->lr->config.proxy_connect_timeout) {
                expired_tcp.push_back(conn);
            }
        } else {
            if (now - conn->last_activity > conn->lr->config.proxy_timeout) {
                expired_tcp.push_back(conn);
            }
        }
    }
    for (auto& conn : expired_tcp) {
        if (!conn || conn->closed) {
            continue;
        }
        if (conn->connecting) {
            if (conn->upstream_fd >= 0) {
                if (conn->upstream_registered) {
                    loop_.remove_fd(conn->upstream_fd);
                    conn->upstream_registered = false;
                }
                ::close(conn->upstream_fd);
                conn->upstream_fd = -1;
            }
            conn->connecting = false;

            if (conn->backend) {
                conn->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
                conn->backend->record_failure(now);
            }
            if (conn->backend_metrics) {
                conn->backend_metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
                conn->backend_metrics->failures_total.fetch_add(1, std::memory_order_relaxed);
                conn->backend_metrics->connect_errors.fetch_add(1, std::memory_order_relaxed);
                sync_backend_health_metric(conn->backend, conn->backend_metrics);
            }
            const int max_attempts = conn->pool
                ? std::clamp<int>(static_cast<int>(conn->pool->backends().size()), 1,
                                    kMaxConnectAttemptsCap)
                : 1;
            conn->backend.reset();
            conn->backend_metrics.reset();

            if (conn->connect_attempts < max_attempts) {
                connect_upstream(conn, conn->target_upstream);
                continue;
            }
            conn->lr->metrics->upstream_errors.fetch_add(1, std::memory_order_relaxed);
            metrics_->errors_total.fetch_add(1, std::memory_order_relaxed);
        }
        close_tcp_conn(conn);
    }

    std::vector<std::shared_ptr<UdpSession>> expired_udp;
    for (const auto& [key, sess] : udp_sessions_) {
        (void)key;
        if (!sess || !sess->lr) {
            continue;
        }
        if (now - sess->last_activity > sess->lr->config.proxy_timeout) {
            expired_udp.push_back(sess);
        }
    }
    for (auto& sess : expired_udp) {
        udp_sessions_.erase(sess->key);
        extra.lru_erase(sess->key);
        if (sess->upstream_fd >= 0) {
            udp_by_upstream_fd_.erase(sess->upstream_fd);
            loop_.remove_fd(sess->upstream_fd);
            ::close(sess->upstream_fd);
            sess->upstream_fd = -1;
        }
        if (sess->lr && sess->lr->metrics) {
            sess->lr->metrics->udp_active_sessions.fetch_sub(1, std::memory_order_relaxed);
        }
        if (sess->backend) {
            sess->backend->active_conns.fetch_sub(1, std::memory_order_relaxed);
        }
        if (sess->backend_metrics) {
            sess->backend_metrics->active_connections.fetch_sub(1, std::memory_order_relaxed);
        }
    }
}

void Worker::on_housekeeping() {
    auto& extra = get_worker_extra(this);
    if (extra.accept_retry_needed.exchange(false, std::memory_order_acq_rel)) {
        for (auto& lr : listeners_) {
            if (lr && lr->listen_fd >= 0 && lr->config.protocol == Protocol::TCP) {
                on_tcp_accept(lr.get());
            }
        }
    }
    expire_sessions();
}

// ---------------------------------------------------------------------------
// LoadBalancerServer
// ---------------------------------------------------------------------------
LoadBalancerServer::LoadBalancerServer(Config config, std::string config_path)
    : config_(std::move(config)),
      config_path_(std::move(config_path)),
      metrics_(std::make_shared<MetricsRegistry>()) {}

LoadBalancerServer::~LoadBalancerServer() {
    stop();
}

void LoadBalancerServer::install_signal_handlers() {
    std::signal(SIGPIPE, SIG_IGN);

    struct sigaction sa_term{};
    sa_term.sa_handler = handle_termination_signal;
    sigemptyset(&sa_term.sa_mask);
    sa_term.sa_flags = 0;
    ::sigaction(SIGINT, &sa_term, nullptr);
    ::sigaction(SIGTERM, &sa_term, nullptr);

    struct sigaction sa_hup{};
    sa_hup.sa_handler = handle_reload_signal;
    sigemptyset(&sa_hup.sa_mask);
    sa_hup.sa_flags = 0;
    ::sigaction(SIGHUP, &sa_hup, nullptr);
}

Result<void> LoadBalancerServer::start_locked(const Config& cfg) {
    upstreams_ = std::make_shared<UpstreamRegistry>();
    balancers_ = std::make_shared<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>>();
    health_checker_ = std::make_unique<HealthChecker>();

    for (const auto& ucfg : cfg.upstreams) {
        auto pool = std::make_shared<UpstreamPool>(ucfg);
        upstreams_->add_pool(pool);
        auto lb = create_load_balancer(*pool);
        (*balancers_)[ucfg.name] = std::shared_ptr<LoadBalancer>(std::move(lb));
        if (ucfg.health_check.enabled) {
            health_checker_->add_pool(pool);
        }
        for (const auto& b : pool->backends()) {
            auto bm = metrics_->get_or_create_backend(pool->name(), b->address_string());
            sync_backend_health_metric(b, bm);
        }
    }

    health_checker_->start();

    uint32_t num_workers = cfg.global.worker_processes;
    if (num_workers == 0) {
        unsigned hw = std::thread::hardware_concurrency();
        num_workers = hw > 0 ? static_cast<uint32_t>(hw) : 1;
    }

    workers_.clear();
    workers_.reserve(num_workers);
    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(i, cfg, upstreams_, balancers_, metrics_);
        auto res = w->start();
        if (!res) {
            stop_locked();
            return res.error();
        }
        workers_.push_back(std::move(w));
    }

    if (cfg.global.admin_listen.has_value()) {
        admin_server_ = std::make_unique<AdminServer>(
            *cfg.global.admin_listen, metrics_, upstreams_);
        auto res = admin_server_->start();
        if (!res) {
            stop_locked();
            return res.error();
        }
    }

    running_.store(true, std::memory_order_release);
    return {};
}

void LoadBalancerServer::stop_locked() {
    if (admin_server_) {
        admin_server_->stop();
        admin_server_.reset();
    }
    if (health_checker_) {
        health_checker_->stop();
        health_checker_.reset();
    }
    for (auto& w : workers_) {
        if (w) {
            w->stop();
        }
    }
    workers_.clear();
    running_.store(false, std::memory_order_release);
}

Result<void> LoadBalancerServer::start() {
    std::lock_guard<std::mutex> lock(mu_);
    if (running_.load(std::memory_order_acquire)) {
        return {};
    }
    stop_requested_.store(false, std::memory_order_release);
    g_shutdown_requested = 0;
    g_reload_requested = 0;
    return start_locked(config_);
}

void LoadBalancerServer::run_until_stopped() {
    while (!stop_requested_.load(std::memory_order_acquire) && !g_shutdown_requested) {
        if (g_reload_requested) {
            g_reload_requested = 0;
            log_info("server", "SIGHUP received, reloading configuration");
            auto res = reload();
            if (!res) {
                log_error("server", "Config reload failed: " + res.error().message);
            } else {
                log_info("server", "Configuration reloaded successfully");
            }
        }
        std::this_thread::sleep_for(Milliseconds(50));
    }
    stop();
}

void LoadBalancerServer::stop() {
    stop_requested_.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(mu_);
    stop_locked();
}

Result<void> LoadBalancerServer::reload() {
    if (config_path_.empty()) {
        return Error("No config_path set for reload");
    }
    auto parsed = ConfigParser::parse_file(config_path_);
    if (!parsed) {
        return parsed.error();
    }
    auto valid = ConfigParser::validate(parsed.value());
    if (!valid) {
        return valid.error();
    }
    return reload(std::move(parsed.value()));
}

Result<void> LoadBalancerServer::reload(Config new_config) {
    auto valid = ConfigParser::validate(new_config);
    if (!valid) {
        return valid.error();
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (!running_.load(std::memory_order_acquire)) {
        config_ = std::move(new_config);
        return {};
    }

    // Build and start new subsystems BEFORE stopping old ones so SO_REUSEPORT
    // listeners overlap with zero downtime and failures leave old workers alive.
    auto new_upstreams = std::make_shared<UpstreamRegistry>();
    auto new_balancers =
        std::make_shared<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>>();
    auto new_hc = std::make_unique<HealthChecker>();

    for (const auto& ucfg : new_config.upstreams) {
        auto pool = std::make_shared<UpstreamPool>(ucfg);
        new_upstreams->add_pool(pool);
        auto lb = create_load_balancer(*pool);
        (*new_balancers)[ucfg.name] = std::shared_ptr<LoadBalancer>(std::move(lb));
        if (ucfg.health_check.enabled) {
            new_hc->add_pool(pool);
        }
        for (const auto& b : pool->backends()) {
            auto bm = metrics_->get_or_create_backend(pool->name(), b->address_string());
            sync_backend_health_metric(b, bm);
        }
    }

    uint32_t num_workers = new_config.global.worker_processes;
    if (num_workers == 0) {
        unsigned hw = std::thread::hardware_concurrency();
        num_workers = hw > 0 ? static_cast<uint32_t>(hw) : 1;
    }

    std::vector<std::unique_ptr<Worker>> new_workers;
    new_workers.reserve(num_workers);
    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(i, new_config, new_upstreams, new_balancers, metrics_);
        auto res = w->start();
        if (!res) {
            // Roll back only the failed new workers; old server stays up!
            for (auto& nw : new_workers) {
                if (nw) {
                    nw->stop();
                }
            }
            return res.error();
        }
        new_workers.push_back(std::move(w));
    }

    // Handle admin server: reuse existing listener when address is unchanged.
    std::unique_ptr<AdminServer> old_admin;
    const bool same_admin = (config_.global.admin_listen == new_config.global.admin_listen);
    if (same_admin) {
        if (admin_server_) {
            admin_server_->update_upstreams(new_upstreams);
        }
    } else if (new_config.global.admin_listen.has_value()) {
        auto new_admin = std::make_unique<AdminServer>(
            *new_config.global.admin_listen, metrics_, new_upstreams);
        auto res = new_admin->start();
        if (!res) {
            for (auto& nw : new_workers) {
                if (nw) {
                    nw->stop();
                }
            }
            return res.error();
        }
        old_admin = std::move(admin_server_);
        admin_server_ = std::move(new_admin);
    } else {
        old_admin = std::move(admin_server_);
    }

    // Apply logger settings (including log_file).
    Logger::instance().set_level(new_config.global.log_level);
    Logger::instance().set_json(new_config.global.log_json);
    if (new_config.global.log_file != config_.global.log_file) {
        auto log_res = Logger::instance().set_output_file(new_config.global.log_file);
        if (!log_res) {
            log_warn("server", "Failed to reopen log file '" + new_config.global.log_file +
                                   "': " + log_res.error().message);
        }
    }

    new_hc->start();

    // Swap live state atomically under mu_, then stop old subsystems.
    auto old_hc = std::move(health_checker_);
    auto old_workers = std::move(workers_);

    config_ = std::move(new_config);
    upstreams_ = std::move(new_upstreams);
    balancers_ = std::move(new_balancers);
    health_checker_ = std::move(new_hc);
    workers_ = std::move(new_workers);

    metrics_->reloads_total.fetch_add(1, std::memory_order_relaxed);

    if (old_admin) {
        old_admin->stop();
    }
    if (old_hc) {
        old_hc->stop();
    }
    for (auto& ow : old_workers) {
        if (ow) {
            ow->stop();
        }
    }

    return {};
}

std::vector<uint16_t> LoadBalancerServer::bound_ports() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (workers_.empty() || !workers_.front()) {
        return {};
    }
    return workers_.front()->bound_ports();
}

uint16_t LoadBalancerServer::admin_port() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!admin_server_) {
        return 0;
    }
    return admin_server_->bound_port();
}

}  // namespace l4lb
