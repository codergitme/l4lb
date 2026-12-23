#pragma once

#include "l4lb/types.hpp"
#include "l4lb/upstream.hpp"

#include <cstdint>
#include <memory>
#include <string_view>

namespace l4lb {

// Selection context passed to load balancers.
struct SelectContext {
    IpAddress client_ip{};
    uint16_t client_port = 0;
    std::string_view hash_key;  // optional explicit key (e.g. SNI hostname)
    TimePoint now = SteadyClock::now();
};

// Load balancing strategy interface.
// Implementations must be thread-safe for concurrent `select()` calls.
class LoadBalancer {
public:
    virtual ~LoadBalancer() = default;

    [[nodiscard]] virtual LbAlgorithm algorithm() const noexcept = 0;

    // Select an available backend from the pool, or return nullptr if none are eligible.
    // Implementations must respect backend health, `max_conns`, passive `max_fails`/
    // `fail_timeout`, and primary-before-backup preference.
    [[nodiscard]] virtual std::shared_ptr<Backend> select(
        const UpstreamPool& pool, const SelectContext& ctx) = 0;
};

// Factory function constructing the concrete strategy for `pool`.
std::unique_ptr<LoadBalancer> create_load_balancer(const UpstreamPool& pool);

}  // namespace l4lb
