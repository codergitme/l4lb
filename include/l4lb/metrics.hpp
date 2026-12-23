#pragma once

#include "l4lb/types.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace l4lb {

struct ListenerMetrics {
    std::string name;
    Protocol protocol = Protocol::TCP;

    std::atomic<uint64_t> connections_total{0};
    std::atomic<int64_t> active_connections{0};
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint64_t> acl_denied{0};
    std::atomic<uint64_t> rate_limited{0};
    std::atomic<uint64_t> upstream_errors{0};
    std::atomic<uint64_t> sni_routed{0};
    std::atomic<uint64_t> udp_packets_in{0};
    std::atomic<uint64_t> udp_packets_out{0};
    std::atomic<int64_t> udp_active_sessions{0};
};

struct BackendMetrics {
    std::string upstream;
    std::string address;

    std::atomic<uint64_t> connections_total{0};
    std::atomic<int64_t> active_connections{0};
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint64_t> failures_total{0};
    std::atomic<uint64_t> connect_errors{0};
    std::atomic<uint64_t> connect_latency_us_sum{0};
    std::atomic<uint64_t> connect_latency_count{0};
    std::atomic<uint64_t> health_checks_passed{0};
    std::atomic<uint64_t> health_checks_failed{0};
    std::atomic<int> healthy{1};  // 1 = UP, 0 = DOWN, 2 = DRAINING
};

// Lock-free atomic metrics registry for global, per-listener, and per-backend telemetry.
// Lookup acquires a mutex only when registering a new metric entry; updates are pure atomics.
class MetricsRegistry {
public:
    MetricsRegistry();

    static MetricsRegistry& instance();

    // Global counters/gauges
    std::atomic<uint64_t> connections_total{0};
    std::atomic<int64_t> active_connections{0};
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint64_t> errors_total{0};
    std::atomic<uint64_t> acl_denied_total{0};
    std::atomic<uint64_t> limit_conn_rejected_total{0};
    std::atomic<uint64_t> reloads_total{0};

    // Get or register per-listener metrics.
    std::shared_ptr<ListenerMetrics> get_or_create_listener(
        const std::string& name, Protocol proto = Protocol::TCP);

    // Get or register per-backend metrics.
    std::shared_ptr<BackendMetrics> get_or_create_backend(
        const std::string& upstream, const std::string& address);

    // Reset all counters and clear registered listener/backend maps (useful in tests).
    void reset();

    [[nodiscard]] double uptime_seconds() const noexcept;

    // Render JSON payload for `/stats`.
    [[nodiscard]] std::string to_json() const;

    // Render Prometheus text exposition format (0.0.4) for `/metrics`.
    [[nodiscard]] std::string to_prometheus() const;

private:
    TimePoint start_time_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<ListenerMetrics>> listeners_;
    std::unordered_map<std::string, std::shared_ptr<BackendMetrics>> backends_;
};

}  // namespace l4lb
