#pragma once

#include "l4lb/metrics.hpp"
#include "l4lb/types.hpp"
#include "l4lb/upstream.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace l4lb {

// Lightweight embedded HTTP/1.1 admin and observability server.
// Endpoints:
//   GET /healthz    -> 200 OK ("ok\n")
//   GET /stats      -> 200 OK (application/json from MetricsRegistry)
//   GET /metrics    -> 200 OK (Prometheus text/plain; version=0.0.4)
//   GET /upstreams  -> 200 OK (application/json from UpstreamRegistry)
class AdminServer {
public:
    AdminServer(Endpoint listen_ep,
                std::shared_ptr<MetricsRegistry> metrics,
                std::shared_ptr<UpstreamRegistry> upstreams);
    ~AdminServer();

    AdminServer(const AdminServer&) = delete;
    AdminServer& operator=(const AdminServer&) = delete;

    Result<void> start();
    void stop();

    void update_upstreams(std::shared_ptr<UpstreamRegistry> upstreams);

    [[nodiscard]] bool running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    [[nodiscard]] uint16_t bound_port() const noexcept {
        return bound_port_.load(std::memory_order_acquire);
    }

private:
    void serve_loop();
    void handle_client(int client_fd);
    std::string build_response(const std::string& method, const std::string& path);

    Endpoint listen_ep_;
    std::shared_ptr<MetricsRegistry> metrics_;
    mutable std::mutex upstreams_mu_;
    std::shared_ptr<UpstreamRegistry> upstreams_;
    std::atomic<int> listen_fd_{-1};
    std::atomic<uint16_t> bound_port_{0};
    std::atomic<bool> running_{false};
    std::thread thread_;
};

}  // namespace l4lb
