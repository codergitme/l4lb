#pragma once

#include "l4lb/config.hpp"
#include "l4lb/types.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace l4lb {

// Runtime state of a single upstream backend server.
struct Backend {
    Endpoint endpoint;
    uint32_t weight = 1;
    uint32_t max_conns = 0;            // 0 = unlimited
    uint32_t max_fails = 3;            // 0 = disable passive health checks
    Milliseconds fail_timeout{10000};
    bool backup = false;
    bool administratively_down = false;

    // Live atomic runtime counters
    std::atomic<int64_t> active_conns{0};
    std::atomic<uint64_t> total_conns{0};
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint32_t> consecutive_fails{0};
    std::atomic<uint32_t> consecutive_ok{0};
    std::atomic<int> state{static_cast<int>(BackendHealth::Up)};

    // Passive failure timestamp (nanoseconds since SteadyClock epoch)
    std::atomic<int64_t> last_fail_ns{0};
    // Active health check status (true = healthy; updated by HealthChecker)
    std::atomic<bool> active_healthy{true};

    // Cached resolved socket address (filled at pool initialization)
    sockaddr_storage resolved_addr{};
    socklen_t resolved_len = 0;
    bool has_resolved_addr = false;

    explicit Backend(const ServerEntry& cfg);

    [[nodiscard]] BackendHealth health() const noexcept {
        return static_cast<BackendHealth>(state.load(std::memory_order_acquire));
    }

    void set_health(BackendHealth h) noexcept {
        state.store(static_cast<int>(h), std::memory_order_release);
    }

    // Returns true if this backend can accept a new connection right now,
    // considering administrative down, health state, passive fail_timeout window,
    // and max_conns.
    [[nodiscard]] bool is_available(TimePoint now = SteadyClock::now()) const noexcept;

    // Read-only variant of is_available() that never consumes the passive
    // recovery probe slot (safe for /stats and /metrics scraping).
    [[nodiscard]] bool is_available_readonly(TimePoint now = SteadyClock::now()) const noexcept;

    // Record a successful connection/health interaction (resets passive fail counter).
    void record_success() noexcept;

    // Record a failed connection attempt (increments passive fail counter and may
    // trip passive DOWN for fail_timeout).
    void record_failure(TimePoint now = SteadyClock::now()) noexcept;

    // Active health checker hooks.
    void apply_active_check_result(bool ok, uint32_t rise, uint32_t fall) noexcept;

    // Snapshot key string ("host:port").
    [[nodiscard]] std::string address_string() const { return endpoint.to_string(); }
};

// Collection of upstream backends with shared metadata and snapshot helpers.
class UpstreamPool {
public:
    explicit UpstreamPool(const UpstreamConfig& cfg);

    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] LbAlgorithm algorithm() const noexcept { return algorithm_; }
    [[nodiscard]] uint32_t virtual_nodes() const noexcept { return virtual_nodes_; }
    [[nodiscard]] const HealthCheckConfig& health_check_config() const noexcept {
        return health_check_;
    }

    [[nodiscard]] const std::vector<std::shared_ptr<Backend>>& backends() const noexcept {
        return backends_;
    }

    // Returns indices of eligible backends. Prefers primary (non-backup) backends;
    // falls back to backup backends only when no primary backend is available.
    [[nodiscard]] std::vector<std::shared_ptr<Backend>> available_backends(
        TimePoint now = SteadyClock::now()) const;

    // JSON representation for `/upstreams`.
    [[nodiscard]] std::string to_json() const;

private:
    std::string name_;
    LbAlgorithm algorithm_ = LbAlgorithm::RoundRobin;
    uint32_t virtual_nodes_ = 150;
    HealthCheckConfig health_check_;
    std::vector<std::shared_ptr<Backend>> backends_;
};

// Registry of all upstream pools in the running configuration.
class UpstreamRegistry {
public:
    UpstreamRegistry() = default;

    void add_pool(std::shared_ptr<UpstreamPool> pool);
    [[nodiscard]] std::shared_ptr<UpstreamPool> get_pool(std::string_view name) const;
    [[nodiscard]] std::vector<std::shared_ptr<UpstreamPool>> all_pools() const;
    [[nodiscard]] std::string to_json() const;

private:
    mutable std::mutex mu_;
    std::vector<std::shared_ptr<UpstreamPool>> pools_;
};

}  // namespace l4lb
