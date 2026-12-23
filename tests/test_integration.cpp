#include "test_harness.hpp"

#include "l4lb/config.hpp"
#include "l4lb/proxy.hpp"
#include "l4lb/types.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace l4lb;
using namespace l4lb_test;

namespace {

uint16_t pick_free_port(int socktype) {
    int fd = ::socket(AF_INET, socktype, 0);
    if (fd < 0) {
        throw TestFailure("Failed to create socket to pick free port");
    }
    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        throw TestFailure("Failed to bind ephemeral port");
    }

    socklen_t len = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) < 0) {
        ::close(fd);
        throw TestFailure("getsockname failed");
    }
    const uint16_t port = ntohs(addr.sin_port);
    ::close(fd);
    return port;
}

void set_socket_timeouts(int fd, int timeout_ms) {
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool send_all(int fd, const void* data, std::size_t len) {
    const auto* ptr = static_cast<const uint8_t*>(data);
    std::size_t sent = 0;
    while (sent < len) {
        const ssize_t n = ::send(fd, ptr + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

std::string recv_some(int fd, std::size_t max_bytes = 4096) {
    std::string buf(max_bytes, '\0');
    const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
    if (n <= 0) {
        return "";
    }
    buf.resize(static_cast<std::size_t>(n));
    return buf;
}

std::string recv_all(int fd, int timeout_ms = 1000) {
    set_socket_timeouts(fd, timeout_ms);
    std::string out;
    char tmp[1024];
    while (true) {
        const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) {
            break;
        }
        out.append(tmp, static_cast<std::size_t>(n));
    }
    return out;
}

int connect_loopback_tcp(uint16_t port, int timeout_ms = 1500) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    set_socket_timeouts(fd, timeout_ms);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::string tcp_exchange(uint16_t port, const std::string& payload, int timeout_ms = 1500) {
    int fd = connect_loopback_tcp(port, timeout_ms);
    if (fd < 0) {
        return "";
    }
    if (!payload.empty()) {
        send_all(fd, payload.data(), payload.size());
    }
    const std::string resp = recv_some(fd);
    ::close(fd);
    return resp;
}

std::string http_get(uint16_t port, const std::string& path, int timeout_ms = 1500) {
    int fd = connect_loopback_tcp(port, timeout_ms);
    if (fd < 0) {
        return "";
    }
    const std::string req = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    send_all(fd, req.data(), req.size());
    const std::string resp = recv_all(fd, timeout_ms);
    ::close(fd);
    return resp;
}

template <typename Predicate>
bool wait_until(Predicate&& pred, Milliseconds timeout = Milliseconds(3000)) {
    const auto deadline = SteadyClock::now() + timeout;
    while (SteadyClock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(Milliseconds(25));
    }
    return pred();
}

// ---------------------------------------------------------------------------
// Mock TCP server
// ---------------------------------------------------------------------------
class MockTcpServer {
public:
    using Handler = std::function<void(int client_fd)>;

    explicit MockTcpServer(std::string reply_tag, uint16_t port = 0)
        : reply_tag_(std::move(reply_tag)) {
        handler_ = [this](int cfd) {
            std::string received = recv_some(cfd);
            if (!received.empty()) {
                std::lock_guard<std::mutex> lock(mu_);
                last_received_ = received;
            }
            send_all(cfd, reply_tag_.data(), reply_tag_.size());
        };
        init(port);
    }

    MockTcpServer(Handler handler, uint16_t port = 0) : handler_(std::move(handler)) {
        init(port);
    }

    ~MockTcpServer() { stop(); }

    MockTcpServer(const MockTcpServer&) = delete;
    MockTcpServer& operator=(const MockTcpServer&) = delete;

    uint16_t port() const noexcept { return port_; }

    std::string last_received() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_received_;
    }

    void stop() {
        bool expected = true;
        if (!running_.compare_exchange_strong(expected, false)) {
            return;
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

private:
    void init(uint16_t port) {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            throw TestFailure("MockTcpServer socket() failed");
        }
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);

        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw TestFailure("MockTcpServer bind() failed");
        }
        if (::listen(listen_fd_, 64) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw TestFailure("MockTcpServer listen() failed");
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw TestFailure("MockTcpServer getsockname() failed");
        }
        port_ = ntohs(addr.sin_port);
        running_.store(true);
        thread_ = std::thread([this] { serve(); });
    }

    void serve() {
        while (running_.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = listen_fd_;
            pfd.events = POLLIN;
            const int rc = ::poll(&pfd, 1, 25);
            if (rc <= 0 || !(pfd.revents & POLLIN)) {
                continue;
            }
            sockaddr_in cli{};
            socklen_t cli_len = sizeof(cli);
            int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&cli), &cli_len);
            if (cfd < 0) {
                continue;
            }
            set_socket_timeouts(cfd, 500);
            if (handler_) {
                handler_(cfd);
            }
            ::close(cfd);
        }
    }

    std::string reply_tag_;
    Handler handler_;
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread thread_;
    mutable std::mutex mu_;
    std::string last_received_;
};

// ---------------------------------------------------------------------------
// Mock UDP server
// ---------------------------------------------------------------------------
class MockUdpServer {
public:
    explicit MockUdpServer(std::string prefix) : prefix_(std::move(prefix)) {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd_ < 0) {
            throw TestFailure("MockUdpServer socket() failed");
        }
        int opt = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(fd_);
            fd_ = -1;
            throw TestFailure("MockUdpServer bind() failed");
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) {
            ::close(fd_);
            fd_ = -1;
            throw TestFailure("MockUdpServer getsockname() failed");
        }
        port_ = ntohs(addr.sin_port);
        running_.store(true);
        thread_ = std::thread([this] { serve(); });
    }

    ~MockUdpServer() { stop(); }

    uint16_t port() const noexcept { return port_; }

    void stop() {
        bool expected = true;
        if (!running_.compare_exchange_strong(expected, false)) {
            return;
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    void serve() {
        char buf[2048];
        while (running_.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = fd_;
            pfd.events = POLLIN;
            const int rc = ::poll(&pfd, 1, 25);
            if (rc <= 0 || !(pfd.revents & POLLIN)) {
                continue;
            }
            sockaddr_in cli{};
            socklen_t cli_len = sizeof(cli);
            const ssize_t n = ::recvfrom(
                fd_, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&cli), &cli_len);
            if (n <= 0) {
                continue;
            }
            const std::string reply = prefix_ + std::string(buf, static_cast<std::size_t>(n));
            ::sendto(fd_, reply.data(), reply.size(), 0,
                     reinterpret_cast<sockaddr*>(&cli), cli_len);
        }
    }

    std::string prefix_;
    int fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

}  // namespace

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------
TEST(integration_tcp_weighted_round_robin) {
    MockTcpServer backend_a("A");
    MockTcpServer backend_b("B");

    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "wrr_pool";
    up.algorithm = LbAlgorithm::RoundRobin;
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend_a.port()}, 2});
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend_b.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "wrr_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "wrr_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    std::unordered_map<std::string, int> counts;
    for (int i = 0; i < 9; ++i) {
        const std::string resp = tcp_exchange(lb_port, "ping");
        counts[resp]++;
    }

    server.stop();

    ASSERT_EQ(counts["A"], 6);
    ASSERT_EQ(counts["B"], 3);
}

TEST(integration_tcp_failover_when_backend_down) {
    const uint16_t dead_port = pick_free_port(SOCK_STREAM);
    MockTcpServer live_backend("LIVE");

    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "failover_pool";
    up.algorithm = LbAlgorithm::RoundRobin;
    ServerEntry s_dead;
    s_dead.endpoint = Endpoint{"127.0.0.1", dead_port};
    s_dead.weight = 1;
    s_dead.max_fails = 1;
    s_dead.fail_timeout = Milliseconds(5000);
    up.servers.push_back(s_dead);

    ServerEntry s_live;
    s_live.endpoint = Endpoint{"127.0.0.1", live_backend.port()};
    s_live.weight = 1;
    up.servers.push_back(s_live);
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "failover_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "failover_pool";
    lc.proxy_connect_timeout = Milliseconds(1000);
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    for (int i = 0; i < 4; ++i) {
        const std::string resp = tcp_exchange(lb_port, "hello");
        ASSERT_EQ(resp, std::string("LIVE"));
    }

    server.stop();
}

TEST(integration_tcp_proxy_protocol_v1) {
    std::mutex mu;
    std::string captured;

    MockTcpServer backend([&](int cfd) {
        const std::string data = recv_some(cfd);
        {
            std::lock_guard<std::mutex> lock(mu);
            captured = data;
        }
        const std::string ok = "OK";
        send_all(cfd, ok.data(), ok.size());
    });

    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "pp_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "pp_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "pp_pool";
    lc.proxy_protocol = true;
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    const std::string resp = tcp_exchange(lb_port, "hello-pp");
    ASSERT_EQ(resp, std::string("OK"));

    ASSERT_TRUE(wait_until([&] {
        std::lock_guard<std::mutex> lock(mu);
        return captured.find("hello-pp") != std::string::npos;
    }));

    server.stop();

    std::string got;
    {
        std::lock_guard<std::mutex> lock(mu);
        got = captured;
    }

    ASSERT_CONTAINS(got, "PROXY TCP4 127.0.0.1 127.0.0.1 ");
    ASSERT_CONTAINS(got, " " + std::to_string(lb_port) + "\r\n");
    ASSERT_CONTAINS(got, "hello-pp");
}

TEST(integration_tls_sni_passthrough_routing) {
    auto make_sni_backend = [](const std::string& tag, std::vector<uint8_t>& out_buf,
                               std::mutex& out_mu) {
        return [&out_buf, &out_mu, tag](int cfd) {
            std::vector<uint8_t> buf(2048);
            const ssize_t n = ::recv(cfd, buf.data(), buf.size(), 0);
            if (n > 0) {
                buf.resize(static_cast<std::size_t>(n));
                std::lock_guard<std::mutex> lock(out_mu);
                out_buf = buf;
            }
            send_all(cfd, tag.data(), tag.size());
        };
    };

    std::mutex mu_api, mu_web, mu_def;
    std::vector<uint8_t> rec_api, rec_web, rec_def;

    MockTcpServer api_srv(make_sni_backend("API", rec_api, mu_api));
    MockTcpServer web_srv(make_sni_backend("WEB", rec_web, mu_web));
    MockTcpServer def_srv(make_sni_backend("DEF", rec_def, mu_def));

    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up_api;
    up_api.name = "api_pool";
    up_api.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", api_srv.port()}, 1});
    cfg.upstreams.push_back(up_api);

    UpstreamConfig up_web;
    up_web.name = "web_pool";
    up_web.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", web_srv.port()}, 1});
    cfg.upstreams.push_back(up_web);

    UpstreamConfig up_def;
    up_def.name = "def_pool";
    up_def.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", def_srv.port()}, 1});
    cfg.upstreams.push_back(up_def);

    ListenerConfig lc;
    lc.name = "tls_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.ssl_preread = true;
    lc.sni_routes.push_back(SniRoute{"api.example.com", "api_pool"});
    lc.sni_routes.push_back(SniRoute{"*.example.com", "web_pool"});
    lc.proxy_pass = "def_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    auto send_hello = [&](const std::string& sni) -> std::pair<std::string, std::vector<uint8_t>> {
        const auto ch = build_tls_client_hello(sni);
        int fd = connect_loopback_tcp(lb_port);
        ASSERT_GE(fd, 0);
        ASSERT_TRUE(send_all(fd, ch.data(), ch.size()));
        const std::string resp = recv_some(fd);
        ::close(fd);
        return {resp, ch};
    };

    const auto [r_api, ch_api] = send_hello("api.example.com");
    const auto [r_web, ch_web] = send_hello("www.example.com");
    const auto [r_def, ch_def] = send_hello("other.org");

    server.stop();

    ASSERT_EQ(r_api, std::string("API"));
    ASSERT_EQ(r_web, std::string("WEB"));
    ASSERT_EQ(r_def, std::string("DEF"));

    // Verify intact passthrough of ClientHello bytes
    ASSERT_EQ(rec_api.size(), ch_api.size());
    ASSERT_TRUE(rec_api == ch_api);
    ASSERT_EQ(rec_web.size(), ch_web.size());
    ASSERT_TRUE(rec_web == ch_web);
    ASSERT_EQ(rec_def.size(), ch_def.size());
    ASSERT_TRUE(rec_def == ch_def);
}

TEST(integration_acl_deny_blocks_client) {
    MockTcpServer backend("SHOULD_NOT_REACH");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "acl_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "acl_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "acl_pool";
    lc.acl_rules.push_back(parse_cidr(CidrRule::Action::Deny, "127.0.0.1/32").value());
    lc.acl_rules.push_back(parse_cidr(CidrRule::Action::Allow, "all").value());
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    const std::string resp = tcp_exchange(lb_port, "hello", 500);
    ASSERT_EQ(resp, std::string(""));
    ASSERT_GE(server.metrics()->acl_denied_total.load(), static_cast<uint64_t>(1));

    server.stop();
}

TEST(integration_udp_echo_forwarding) {
    MockUdpServer udp_backend("ECHO:");
    const uint16_t lb_port = pick_free_port(SOCK_DGRAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "udp_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", udp_backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "udp_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::UDP;
    lc.proxy_pass = "udp_pool";
    lc.proxy_timeout = Milliseconds(5000);
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    int cli = ::socket(AF_INET, SOCK_DGRAM, 0);
    ASSERT_GE(cli, 0);
    set_socket_timeouts(cli, 1500);

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(lb_port);

    const std::string msg = "dns-query-42";
    const ssize_t sent = ::sendto(cli, msg.data(), msg.size(), 0,
                                  reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    ASSERT_EQ(sent, static_cast<ssize_t>(msg.size()));

    char buf[1024];
    const ssize_t n = ::recvfrom(cli, buf, sizeof(buf), 0, nullptr, nullptr);
    ::close(cli);

    server.stop();

    ASSERT_GT(n, 0);
    const std::string reply(buf, static_cast<std::size_t>(n));
    ASSERT_EQ(reply, std::string("ECHO:dns-query-42"));
}

TEST(integration_admin_http_endpoints) {
    MockTcpServer backend("OK");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);
    const uint16_t admin_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;
    cfg.global.admin_listen = Endpoint{"127.0.0.1", admin_port};

    UpstreamConfig up;
    up.name = "admin_test_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "admin_test_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "admin_test_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    // Generate at least one proxied request so stats are populated
    ASSERT_EQ(tcp_exchange(lb_port, "hi"), std::string("OK"));

    const std::string healthz = http_get(admin_port, "/healthz");
    ASSERT_CONTAINS(healthz, "200 OK");
    ASSERT_CONTAINS(healthz, "ok");

    const std::string stats = http_get(admin_port, "/stats");
    ASSERT_CONTAINS(stats, "200 OK");
    ASSERT_CONTAINS(stats, "connections_total");
    ASSERT_CONTAINS(stats, "uptime_seconds");
    ASSERT_CONTAINS(stats, "admin_test_listener");

    const std::string metrics = http_get(admin_port, "/metrics");
    ASSERT_CONTAINS(metrics, "200 OK");
    ASSERT_CONTAINS(metrics, "l4lb_connections_total");
    ASSERT_CONTAINS(metrics, "# TYPE");

    const std::string upstreams = http_get(admin_port, "/upstreams");
    ASSERT_CONTAINS(upstreams, "200 OK");
    ASSERT_CONTAINS(upstreams, "admin_test_pool");

    server.stop();
}

TEST(integration_active_health_checker_down_and_recovery) {
    auto ping_pong_handler = [](int cfd) {
        const std::string req = recv_some(cfd);
        if (req.find("PING") != std::string::npos) {
            const std::string pong = "PONG\r\n";
            send_all(cfd, pong.data(), pong.size());
        } else {
            const std::string ok = "UP";
            send_all(cfd, ok.data(), ok.size());
        }
    };

    auto backend = std::make_unique<MockTcpServer>(ping_pong_handler);
    const uint16_t backend_port = backend->port();
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "hc_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend_port}, 1});
    up.health_check.enabled = true;
    up.health_check.interval = Milliseconds(100);
    up.health_check.timeout = Milliseconds(300);
    up.health_check.rise = 2;
    up.health_check.fall = 2;
    up.health_check.send = "PING\r\n";
    up.health_check.expect = "PONG";
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "hc_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "hc_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    auto pool = server.upstreams()->get_pool("hc_pool");
    ASSERT_TRUE(pool != nullptr);
    auto b = pool->backends()[0];
    ASSERT_TRUE(b != nullptr);
    ASSERT_TRUE(b->active_healthy.load());

    // Stop the backend and wait for active health checker to mark it DOWN
    backend->stop();
    backend.reset();

    ASSERT_TRUE(wait_until([&] {
        return !b->active_healthy.load() && b->health() == BackendHealth::Down;
    }, Milliseconds(3000)));

    // Restart backend on the exact same port and wait for it to return UP
    backend = std::make_unique<MockTcpServer>(ping_pong_handler, backend_port);

    ASSERT_TRUE(wait_until([&] {
        return b->active_healthy.load() && b->health() == BackendHealth::Up;
    }, Milliseconds(3000)));

    server.stop();
}

TEST(integration_graceful_shutdown) {
    MockTcpServer backend("ALIVE");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);
    const uint16_t admin_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 2;
    cfg.global.admin_listen = Endpoint{"127.0.0.1", admin_port};

    UpstreamConfig up;
    up.name = "shutdown_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    up.health_check.enabled = true;
    up.health_check.interval = Milliseconds(100);
    up.health_check.timeout = Milliseconds(200);
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "shutdown_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "shutdown_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());
    ASSERT_TRUE(server.running());

    ASSERT_EQ(tcp_exchange(lb_port, "check"), std::string("ALIVE"));

    const auto start = SteadyClock::now();
    server.stop();
    const auto elapsed_ms =
        std::chrono::duration_cast<Milliseconds>(SteadyClock::now() - start).count();

    ASSERT_FALSE(server.running());
    ASSERT_LT(elapsed_ms, 2000);
}

// ---------------------------------------------------------------------------
// Hardening, concurrency, and edge-case integration tests
// ---------------------------------------------------------------------------
TEST(integration_high_concurrency_tcp_burst) {
    MockTcpServer backend_a("A");
    MockTcpServer backend_b("B");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 2;

    UpstreamConfig up;
    up.name = "burst_pool";
    up.algorithm = LbAlgorithm::RoundRobin;
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend_a.port()}, 1});
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend_b.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "burst_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "burst_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    constexpr int kClients = 100;
    constexpr int kReqsPerClient = 3;
    std::atomic<int> count_a{0};
    std::atomic<int> count_b{0};
    std::atomic<int> errors{0};

    std::vector<std::thread> clients;
    clients.reserve(kClients);
    for (int i = 0; i < kClients; ++i) {
        clients.emplace_back([&] {
            for (int r = 0; r < kReqsPerClient; ++r) {
                const std::string resp = tcp_exchange(lb_port, "burst", 3000);
                if (resp == "A") {
                    count_a.fetch_add(1, std::memory_order_relaxed);
                } else if (resp == "B") {
                    count_b.fetch_add(1, std::memory_order_relaxed);
                } else {
                    errors.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : clients) {
        th.join();
    }

    server.stop();

    ASSERT_EQ(errors.load(), 0);
    ASSERT_EQ(count_a.load() + count_b.load(), kClients * kReqsPerClient);
    ASSERT_GT(count_a.load(), 0);
    ASSERT_GT(count_b.load(), 0);
}

TEST(integration_abrupt_client_disconnect_midflight) {
    MockTcpServer backend("STILL_OK");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "rst_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "rst_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "rst_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    for (int i = 0; i < 10; ++i) {
        int fd = connect_loopback_tcp(lb_port);
        if (fd >= 0) {
            const std::string partial = "partial-data";
            send_all(fd, partial.data(), partial.size());
            linger lg{};
            lg.l_onoff = 1;
            lg.l_linger = 0;
            ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
            ::close(fd);
        }
    }

    // Server must remain healthy and drain active_connections back to 0
    ASSERT_EQ(tcp_exchange(lb_port, "after-rst"), std::string("STILL_OK"));
    ASSERT_TRUE(wait_until([&] {
        return server.metrics()->active_connections.load() == 0;
    }, Milliseconds(2000)));

    server.stop();
}

TEST(integration_half_close_propagation) {
    MockTcpServer backend([](int cfd) {
        std::string acc;
        char tmp[256];
        while (true) {
            const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
            if (n <= 0) {
                break;
            }
            acc.append(tmp, static_cast<std::size_t>(n));
        }
        const std::string reply = "HALF_CLOSE_OK:" + acc;
        send_all(cfd, reply.data(), reply.size());
    });

    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "hc_close_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend.port()}, 1});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "hc_close_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "hc_close_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    int fd = connect_loopback_tcp(lb_port);
    ASSERT_GE(fd, 0);
    const std::string payload = "payload-123";
    ASSERT_TRUE(send_all(fd, payload.data(), payload.size()));
    ASSERT_EQ(::shutdown(fd, SHUT_WR), 0);

    const std::string resp = recv_all(fd, 1500);
    ::close(fd);
    server.stop();

    ASSERT_EQ(resp, std::string("HALF_CLOSE_OK:payload-123"));
}

TEST(integration_admin_stats_upstreams_state_consistency) {
    auto ping_pong = [](int cfd) {
        const std::string req = recv_some(cfd);
        if (req.find("PING") != std::string::npos) {
            const std::string pong = "PONG\r\n";
            send_all(cfd, pong.data(), pong.size());
        } else {
            const std::string ok = "OK";
            send_all(cfd, ok.data(), ok.size());
        }
    };

    auto backend = std::make_unique<MockTcpServer>(ping_pong);
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);
    const uint16_t admin_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;
    cfg.global.admin_listen = Endpoint{"127.0.0.1", admin_port};

    UpstreamConfig up;
    up.name = "state_sync_pool";
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", backend->port()}, 1});
    up.health_check.enabled = true;
    up.health_check.interval = Milliseconds(100);
    up.health_check.timeout = Milliseconds(300);
    up.health_check.rise = 1;
    up.health_check.fall = 2;
    up.health_check.send = "PING\r\n";
    up.health_check.expect = "PONG";
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "state_sync_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "state_sync_pool";
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    // Traffic registers backend in MetricsRegistry
    ASSERT_EQ(tcp_exchange(lb_port, "hi"), std::string("OK"));
    ASSERT_CONTAINS(http_get(admin_port, "/upstreams"), "\"UP\"");
    ASSERT_CONTAINS(http_get(admin_port, "/stats"), "\"UP\"");

    // Stop backend and wait until /upstreams reports DOWN
    backend->stop();
    backend.reset();

    ASSERT_TRUE(wait_until([&] {
        return http_get(admin_port, "/upstreams").find("\"DOWN\"") != std::string::npos;
    }, Milliseconds(3000)));

    // /stats must agree with /upstreams and report DOWN (not stale UP)
    const std::string stats = http_get(admin_port, "/stats");
    ASSERT_CONTAINS(stats, "\"DOWN\"");

    server.stop();
}

TEST(integration_failover_multiple_dead_backends) {
    const uint16_t dead1 = pick_free_port(SOCK_STREAM);
    const uint16_t dead2 = pick_free_port(SOCK_STREAM);
    MockTcpServer live("SURVIVOR");
    const uint16_t lb_port = pick_free_port(SOCK_STREAM);

    Config cfg;
    cfg.global.worker_processes = 1;

    UpstreamConfig up;
    up.name = "multi_fail_pool";
    up.algorithm = LbAlgorithm::RoundRobin;
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", dead1}, 1, 0, 1, Milliseconds(5000)});
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", dead2}, 1, 0, 1, Milliseconds(5000)});
    up.servers.push_back(ServerEntry{Endpoint{"127.0.0.1", live.port()}, 1, 0, 3, Milliseconds(5000)});
    cfg.upstreams.push_back(up);

    ListenerConfig lc;
    lc.name = "multi_fail_listener";
    lc.listen = Endpoint{"127.0.0.1", lb_port};
    lc.protocol = Protocol::TCP;
    lc.proxy_pass = "multi_fail_pool";
    lc.proxy_connect_timeout = Milliseconds(1000);
    cfg.listeners.push_back(lc);

    LoadBalancerServer server(cfg);
    ASSERT_TRUE(server.start().ok());

    for (int i = 0; i < 5; ++i) {
        ASSERT_EQ(tcp_exchange(lb_port, "req"), std::string("SURVIVOR"));
    }

    server.stop();
}
