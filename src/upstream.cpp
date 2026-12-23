#include "l4lb/upstream.hpp"

#include "l4lb/logger.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <sstream>

namespace l4lb {
namespace {

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out += kHex[(c >> 4) & 0x0f];
                    out += kHex[c & 0x0f];
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    return out;
}

int64_t to_ns(TimePoint tp) noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
}

int64_t to_ns(Milliseconds ms) noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(ms).count();
}

uint32_t sat_inc(std::atomic<uint32_t>& counter) noexcept {
    uint32_t cur = counter.load(std::memory_order_acquire);
    while (true) {
        const uint32_t next = (cur == std::numeric_limits<uint32_t>::max()) ? cur : (cur + 1);
        if (counter.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
            return next;
        }
    }
}

}  // namespace

Backend::Backend(const ServerEntry& cfg)
    : endpoint(cfg.endpoint),
      weight(cfg.weight > 0 ? cfg.weight : 1),
      max_conns(cfg.max_conns),
      max_fails(cfg.max_fails),
      fail_timeout(cfg.fail_timeout),
      backup(cfg.backup),
      administratively_down(cfg.down) {
    if (administratively_down) {
        state.store(static_cast<int>(BackendHealth::Down), std::memory_order_release);
    }

    auto resolved = Endpoint::resolve(endpoint, SOCK_STREAM);
    if (resolved.ok()) {
        resolved_addr = resolved.value().first;
        resolved_len = resolved.value().second;
        has_resolved_addr = true;
    } else {
        log_warn("upstream", "failed to resolve backend=" + endpoint.to_string() +
                                 " error=" + resolved.error().message);
    }
}

bool Backend::is_available(TimePoint now) const noexcept {
    if (administratively_down) {
        return false;
    }

    if (!active_healthy.load(std::memory_order_acquire)) {
        return false;
    }

    if (max_conns > 0) {
        const int64_t cur = std::max<int64_t>(0, active_conns.load(std::memory_order_acquire));
        if (cur >= static_cast<int64_t>(max_conns)) {
            return false;
        }
    }

    const BackendHealth h = health();
    if (h == BackendHealth::Up) {
        return true;
    }
    if (h == BackendHealth::Draining) {
        return false;
    }

    // BackendHealth::Down: allow a single recovery probe once fail_timeout has elapsed
    // since the last passive failure (when passive checks are enabled). Use CAS on
    // last_fail_ns so concurrent workers do not stampede a recovering backend.
    if (max_fails == 0) {
        return true;
    }

    const int64_t timeout_ns = to_ns(fail_timeout);
    int64_t last_ns = last_fail_ns.load(std::memory_order_acquire);
    if (last_ns > 0 && timeout_ns > 0) {
        const int64_t now_ns = to_ns(now);
        if (now_ns - last_ns >= timeout_ns) {
            auto& mutable_last_fail = const_cast<std::atomic<int64_t>&>(last_fail_ns);
            return mutable_last_fail.compare_exchange_strong(
                last_ns, now_ns, std::memory_order_acq_rel, std::memory_order_acquire);
        }
    }

    return false;
}

bool Backend::is_available_readonly(TimePoint now) const noexcept {
    if (administratively_down) {
        return false;
    }

    if (!active_healthy.load(std::memory_order_acquire)) {
        return false;
    }

    if (max_conns > 0) {
        const int64_t cur = std::max<int64_t>(0, active_conns.load(std::memory_order_acquire));
        if (cur >= static_cast<int64_t>(max_conns)) {
            return false;
        }
    }

    const BackendHealth h = health();
    if (h == BackendHealth::Up) {
        return true;
    }
    if (h == BackendHealth::Draining) {
        return false;
    }

    if (max_fails == 0) {
        return true;
    }

    const int64_t timeout_ns = to_ns(fail_timeout);
    const int64_t last_ns = last_fail_ns.load(std::memory_order_acquire);
    if (last_ns > 0 && timeout_ns > 0) {
        const int64_t now_ns = to_ns(now);
        return (now_ns - last_ns) >= timeout_ns;
    }

    return false;
}

void Backend::record_success() noexcept {
    consecutive_fails.store(0, std::memory_order_release);
    last_fail_ns.store(0, std::memory_order_release);

    if (!administratively_down && active_healthy.load(std::memory_order_acquire)) {
        if (health() == BackendHealth::Down) {
            set_health(BackendHealth::Up);
            try {
                log_info("upstream", "backend=" + address_string() + " recovered to UP");
            } catch (...) {
            }
        }
    }
}

void Backend::record_failure(TimePoint now) noexcept {
    if (administratively_down || max_fails == 0) {
        return;
    }

    const int64_t now_ns = to_ns(now);
    const int64_t timeout_ns = to_ns(fail_timeout);
    const int64_t prev_fail_ns = last_fail_ns.exchange(now_ns, std::memory_order_acq_rel);

    uint32_t fails = 0;
    if (prev_fail_ns > 0 && timeout_ns > 0 && (now_ns - prev_fail_ns) > timeout_ns) {
        consecutive_fails.store(1, std::memory_order_release);
        fails = 1;
    } else {
        fails = sat_inc(consecutive_fails);
    }

    if (fails >= max_fails && health() == BackendHealth::Up) {
        set_health(BackendHealth::Down);
        try {
            log_warn("upstream", "backend=" + address_string() + " marked DOWN (passive fails=" +
                                     std::to_string(fails) + ")");
        } catch (...) {
        }
    }
}

void Backend::apply_active_check_result(bool ok, uint32_t rise, uint32_t fall) noexcept {
    if (administratively_down) {
        return;
    }

    const uint32_t rise_thresh = rise > 0 ? rise : 1;
    const uint32_t fall_thresh = fall > 0 ? fall : 1;

    if (ok) {
        consecutive_fails.store(0, std::memory_order_release);
        const uint32_t ok_count = sat_inc(consecutive_ok);
        if (ok_count >= rise_thresh) {
            const bool was_healthy = active_healthy.exchange(true, std::memory_order_acq_rel);
            last_fail_ns.store(0, std::memory_order_release);
            if (!was_healthy || health() == BackendHealth::Down) {
                set_health(BackendHealth::Up);
                try {
                    log_info("health", "backend=" + address_string() +
                                           " active check UP (rise=" + std::to_string(ok_count) +
                                           ")");
                } catch (...) {
                }
            }
        }
    } else {
        consecutive_ok.store(0, std::memory_order_release);
        const uint32_t fail_count = sat_inc(consecutive_fails);
        if (fail_count >= fall_thresh) {
            const bool was_healthy = active_healthy.exchange(false, std::memory_order_acq_rel);
            if (was_healthy || health() == BackendHealth::Up) {
                set_health(BackendHealth::Down);
                try {
                    log_warn("health",
                             "backend=" + address_string() + " active check DOWN (fall=" +
                                 std::to_string(fail_count) + ")");
                } catch (...) {
                }
            }
        }
    }
}

UpstreamPool::UpstreamPool(const UpstreamConfig& cfg)
    : name_(cfg.name),
      algorithm_(cfg.algorithm),
      virtual_nodes_(cfg.virtual_nodes > 0 ? cfg.virtual_nodes : 150),
      health_check_(cfg.health_check) {
    backends_.reserve(cfg.servers.size());
    for (const auto& srv : cfg.servers) {
        backends_.push_back(std::make_shared<Backend>(srv));
    }
}

std::vector<std::shared_ptr<Backend>> UpstreamPool::available_backends(TimePoint now) const {
    std::vector<std::shared_ptr<Backend>> primaries;
    std::vector<std::shared_ptr<Backend>> backups;
    primaries.reserve(backends_.size());

    for (const auto& b : backends_) {
        if (!b->is_available(now)) {
            continue;
        }
        if (b->backup) {
            backups.push_back(b);
        } else {
            primaries.push_back(b);
        }
    }

    if (!primaries.empty()) {
        return primaries;
    }
    return backups;
}

std::string UpstreamPool::to_json() const {
    std::ostringstream os;
    os << "{\"name\":\"" << json_escape(name_) << "\""
       << ",\"algorithm\":\"" << json_escape(to_string(algorithm_)) << "\""
       << ",\"health_check_enabled\":" << (health_check_.enabled ? "true" : "false")
       << ",\"backends\":[";

    for (std::size_t i = 0; i < backends_.size(); ++i) {
        const auto& b = backends_[i];
        if (i > 0) {
            os << ',';
        }
        os << "{\"address\":\"" << json_escape(b->address_string()) << "\""
           << ",\"weight\":" << b->weight
           << ",\"max_conns\":" << b->max_conns
           << ",\"max_fails\":" << b->max_fails
           << ",\"fail_timeout_ms\":" << b->fail_timeout.count()
           << ",\"backup\":" << (b->backup ? "true" : "false")
           << ",\"down\":" << (b->administratively_down ? "true" : "false")
           << ",\"state\":\"" << json_escape(to_string(b->health())) << "\""
           << ",\"active_healthy\":" << (b->active_healthy.load(std::memory_order_acquire) ? "true" : "false")
           << ",\"active_conns\":" << b->active_conns.load(std::memory_order_relaxed)
           << ",\"total_conns\":" << b->total_conns.load(std::memory_order_relaxed)
           << ",\"bytes_in\":" << b->bytes_in.load(std::memory_order_relaxed)
           << ",\"bytes_out\":" << b->bytes_out.load(std::memory_order_relaxed)
           << ",\"consecutive_fails\":" << b->consecutive_fails.load(std::memory_order_relaxed)
           << '}';
    }

    os << "]}";
    return os.str();
}

void UpstreamRegistry::add_pool(std::shared_ptr<UpstreamPool> pool) {
    if (!pool) {
        return;
    }
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& existing : pools_) {
        if (existing->name() == pool->name()) {
            existing = std::move(pool);
            return;
        }
    }
    pools_.push_back(std::move(pool));
}

std::shared_ptr<UpstreamPool> UpstreamRegistry::get_pool(std::string_view name) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& pool : pools_) {
        if (pool->name() == name) {
            return pool;
        }
    }
    return nullptr;
}

std::vector<std::shared_ptr<UpstreamPool>> UpstreamRegistry::all_pools() const {
    std::lock_guard<std::mutex> lock(mu_);
    return pools_;
}

std::string UpstreamRegistry::to_json() const {
    std::vector<std::shared_ptr<UpstreamPool>> snapshot;
    {
        std::lock_guard<std::mutex> lock(mu_);
        snapshot = pools_;
    }

    std::ostringstream os;
    os << '[';
    for (std::size_t i = 0; i < snapshot.size(); ++i) {
        if (i > 0) {
            os << ',';
        }
        os << snapshot[i]->to_json();
    }
    os << ']';
    return os.str();
}

}  // namespace l4lb
