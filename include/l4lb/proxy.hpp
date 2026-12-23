#pragma once

#include "l4lb/admin_server.hpp"
#include "l4lb/balancer.hpp"
#include "l4lb/cidr.hpp"
#include "l4lb/config.hpp"
#include "l4lb/event_loop.hpp"
#include "l4lb/health_checker.hpp"
#include "l4lb/metrics.hpp"
#include "l4lb/proxy_proto.hpp"
#include "l4lb/types.hpp"
#include "l4lb/upstream.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace l4lb {

// Runtime listener bundle shared within a worker.
struct ListenerRuntime {
    ListenerConfig config;
    AclEvaluator acl;
    ConnectionLimiter limiter;
    std::shared_ptr<ListenerMetrics> metrics;
    int listen_fd = -1;

    explicit ListenerRuntime(const ListenerConfig& cfg);
    ~ListenerRuntime();

    ListenerRuntime(const ListenerRuntime&) = delete;
    ListenerRuntime& operator=(const ListenerRuntime&) = delete;
};

// A single worker thread running its own epoll EventLoop.
// Uses SO_REUSEPORT so multiple workers accept connections directly from the kernel.
class Worker {
public:
    Worker(uint32_t worker_id,
           const Config& config,
           std::shared_ptr<UpstreamRegistry> upstreams,
           std::shared_ptr<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>> balancers,
           std::shared_ptr<MetricsRegistry> metrics);
    ~Worker();

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    // Bind sockets and start the worker thread.
    Result<void> start();

    // Signal the worker to stop and join its thread.
    void stop();

    [[nodiscard]] uint32_t id() const noexcept { return worker_id_; }

    // Effective bound ports (useful when tests bind to port 0).
    [[nodiscard]] std::vector<uint16_t> bound_ports() const;

private:
    struct TcpConn;
    struct UdpSession;

    Result<int> bind_listener_socket(const ListenerConfig& cfg);
    void on_tcp_accept(ListenerRuntime* lr);
    void on_udp_client_readable(ListenerRuntime* lr);

    // TCP session lifecycle
    void start_tcp_session(ListenerRuntime* lr, int client_fd,
                           const Endpoint& client_ep, const Endpoint& local_ep);
    void handle_sni_peek(std::shared_ptr<TcpConn> conn);
    void connect_upstream(std::shared_ptr<TcpConn> conn, const std::string& upstream_name);
    void on_tcp_client_event(std::shared_ptr<TcpConn> conn, uint32_t events);
    void on_tcp_upstream_event(std::shared_ptr<TcpConn> conn, uint32_t events);
    void flush_buffer(int dst_fd, std::vector<uint8_t>& buf, std::size_t& offset,
                      uint64_t& bytes_counter, bool& write_blocked, bool& close_after_flush);
    void close_tcp_conn(std::shared_ptr<TcpConn> conn);

    // UDP session lifecycle
    void on_udp_upstream_readable(std::shared_ptr<UdpSession> sess);
    void expire_sessions();

    // Periodic housekeeping timer callback
    void on_housekeeping();

    uint32_t worker_id_ = 0;
    Config config_;
    std::shared_ptr<UpstreamRegistry> upstreams_;
    std::shared_ptr<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>> balancers_;
    std::shared_ptr<MetricsRegistry> metrics_;

    EventLoop loop_;
    std::vector<std::unique_ptr<ListenerRuntime>> listeners_;
    std::unordered_map<int, std::shared_ptr<TcpConn>> tcp_conns_;

    // UDP NAT table keyed by "listener_name|client_ip:client_port"
    std::unordered_map<std::string, std::shared_ptr<UdpSession>> udp_sessions_;
    std::unordered_map<int, std::shared_ptr<UdpSession>> udp_by_upstream_fd_;

    uint64_t housekeeping_timer_id_ = 0;
    std::thread thread_;
    std::atomic<bool> started_{false};
};

// Top-level load balancer server orchestrator.
// Manages UpstreamRegistry, LoadBalancers, HealthChecker, Workers, AdminServer,
// graceful shutdown (SIGINT/SIGTERM), and hot reload (SIGHUP).
class LoadBalancerServer {
public:
    explicit LoadBalancerServer(Config config, std::string config_path = "");
    ~LoadBalancerServer();

    LoadBalancerServer(const LoadBalancerServer&) = delete;
    LoadBalancerServer& operator=(const LoadBalancerServer&) = delete;

    // Start all workers, health checker, and admin server (if configured).
    Result<void> start();

    // Block until stop() is requested or a termination signal is received.
    void run_until_stopped();

    // Stop all subsystems cleanly.
    void stop();

    // Reload configuration from config_path_ (or provided Config).
    Result<void> reload();
    Result<void> reload(Config new_config);

    // Install POSIX signal handlers (SIGINT, SIGTERM, SIGHUP, SIGPIPE=IGN).
    static void install_signal_handlers();

    [[nodiscard]] bool running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    [[nodiscard]] std::shared_ptr<UpstreamRegistry> upstreams() const {
        std::lock_guard<std::mutex> lock(mu_);
        return upstreams_;
    }

    [[nodiscard]] std::shared_ptr<MetricsRegistry> metrics() const { return metrics_; }

    // Effective bound ports of the first worker (useful in integration tests).
    [[nodiscard]] std::vector<uint16_t> bound_ports() const;
    [[nodiscard]] uint16_t admin_port() const;

private:
    Result<void> start_locked(const Config& cfg);
    void stop_locked();

    mutable std::mutex mu_;
    Config config_;
    std::string config_path_;
    std::shared_ptr<MetricsRegistry> metrics_;
    std::shared_ptr<UpstreamRegistry> upstreams_;
    std::shared_ptr<std::unordered_map<std::string, std::shared_ptr<LoadBalancer>>> balancers_;
    std::unique_ptr<HealthChecker> health_checker_;
    std::unique_ptr<AdminServer> admin_server_;
    std::vector<std::unique_ptr<Worker>> workers_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
};

}  // namespace l4lb
