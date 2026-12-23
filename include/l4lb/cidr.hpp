#pragma once

#include "l4lb/types.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace l4lb {

// Parse a CIDR specification like "10.0.0.0/8", "192.168.1.5", "::1/128",
// "2001:db8::/32", or "all".
Result<CidrRule> parse_cidr(CidrRule::Action action, std::string_view spec);

// Return true if `ip` matches `rule`.
[[nodiscard]] bool cidr_matches(const CidrRule& rule, const IpAddress& ip) noexcept;

// First-match-wins allow/deny ACL evaluator (matching nginx stream semantics).
// If no rule matches, connections are allowed by default.
class AclEvaluator {
public:
    AclEvaluator() = default;
    explicit AclEvaluator(std::vector<CidrRule> rules);

    void set_rules(std::vector<CidrRule> rules);
    [[nodiscard]] const std::vector<CidrRule>& rules() const noexcept { return rules_; }
    [[nodiscard]] bool empty() const noexcept { return rules_.empty(); }

    // Returns true if the IP is allowed, false if denied.
    [[nodiscard]] bool is_allowed(const IpAddress& ip) const noexcept;

private:
    std::vector<CidrRule> rules_;
};

// Thread-safe per-IP concurrent connection limiter (nginx `limit_conn`).
class ConnectionLimiter {
public:
    explicit ConnectionLimiter(uint32_t max_conns_per_ip = 0)
        : max_conns_per_ip_(max_conns_per_ip) {}

    void set_limit(uint32_t max_conns_per_ip) noexcept;
    [[nodiscard]] uint32_t limit() const noexcept {
        return max_conns_per_ip_.load(std::memory_order_relaxed);
    }

    // Attempts to acquire a connection slot for `ip`.
    // Returns true if allowed (and increments counter); false if over limit.
    // Always returns true if limit is 0 (unlimited).
    bool try_acquire(const IpAddress& ip);

    // Releases a previously acquired slot for `ip`.
    void release(const IpAddress& ip);

    // Returns current active connection count for `ip`.
    [[nodiscard]] uint32_t current(const IpAddress& ip) const;

    // RAII guard for automatic release.
    class Guard {
    public:
        Guard() = default;
        Guard(ConnectionLimiter* limiter, IpAddress ip)
            : limiter_(limiter), ip_(ip), acquired_(true) {}
        ~Guard() { release(); }

        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;

        Guard(Guard&& other) noexcept
            : limiter_(other.limiter_), ip_(other.ip_), acquired_(other.acquired_) {
            other.limiter_ = nullptr;
            other.acquired_ = false;
        }
        Guard& operator=(Guard&& other) noexcept {
            if (this != &other) {
                release();
                limiter_ = other.limiter_;
                ip_ = other.ip_;
                acquired_ = other.acquired_;
                other.limiter_ = nullptr;
                other.acquired_ = false;
            }
            return *this;
        }

        void release() noexcept {
            if (acquired_ && limiter_) {
                limiter_->release(ip_);
                acquired_ = false;
            }
        }

        [[nodiscard]] explicit operator bool() const noexcept { return acquired_; }

    private:
        ConnectionLimiter* limiter_ = nullptr;
        IpAddress ip_{};
        bool acquired_ = false;
    };

private:
    static constexpr std::size_t kShards = 64;

    struct Shard {
        mutable std::mutex mu;
        std::unordered_map<IpAddress, uint32_t, IpAddressHash> counts;
    };

    [[nodiscard]] Shard& shard_for(const IpAddress& ip) noexcept {
        return shards_[ip.hash() & (kShards - 1)];
    }
    [[nodiscard]] const Shard& shard_for(const IpAddress& ip) const noexcept {
        return shards_[ip.hash() & (kShards - 1)];
    }

    std::atomic<uint32_t> max_conns_per_ip_{0};
    mutable std::array<Shard, kShards> shards_{};
};

}  // namespace l4lb
