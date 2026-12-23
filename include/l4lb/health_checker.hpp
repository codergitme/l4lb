#pragma once

#include "l4lb/config.hpp"
#include "l4lb/types.hpp"
#include "l4lb/upstream.hpp"

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace l4lb {

// Background active TCP health checker.
// Periodically probes backends in every UpstreamPool that has health_check.enabled == true.
// Supports TCP connect check plus optional `send` payload and `expect` substring match.
class HealthChecker {
public:
    HealthChecker() = default;
    ~HealthChecker();

    HealthChecker(const HealthChecker&) = delete;
    HealthChecker& operator=(const HealthChecker&) = delete;

    // Register a pool to be actively monitored (call before start()).
    void add_pool(std::shared_ptr<UpstreamPool> pool);

    // Start the background health-check thread.
    void start();

    // Stop the background thread and join it cleanly.
    void stop();

    [[nodiscard]] bool running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    // Perform a single synchronous probe against a backend (exposed for testing).
    static bool probe_tcp(const Backend& backend, const HealthCheckConfig& cfg);

private:
    void run_loop();

    std::vector<std::shared_ptr<UpstreamPool>> pools_;
    std::atomic<bool> running_{false};
    std::mutex mu_;
    std::condition_variable cv_;
    std::thread thread_;
};

}  // namespace l4lb
