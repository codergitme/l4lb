#include "l4lb/balancer.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <vector>

namespace l4lb {
namespace {

uint64_t fnv1a_64(std::string_view data) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : data) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t hash_context(const SelectContext& ctx) noexcept {
    if (!ctx.hash_key.empty()) {
        return splitmix64(fnv1a_64(ctx.hash_key));
    }
    return splitmix64(ctx.client_ip.hash());
}

double weighted_load(const Backend& b) noexcept {
    const int64_t active = std::max<int64_t>(0, b.active_conns.load(std::memory_order_relaxed));
    const double w = static_cast<double>(b.weight > 0 ? b.weight : 1);
    return static_cast<double>(active) / w;
}

int64_t sat_add(int64_t a, int64_t b) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
}

int64_t sat_sub(int64_t a, int64_t b) noexcept {
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) {
        return std::numeric_limits<int64_t>::min();
    }
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) {
        return std::numeric_limits<int64_t>::max();
    }
    return a - b;
}

// Smooth weighted round-robin (nginx-style) with a flat slot vector.
// Zero heap allocations and zero hash-table lookups on the hot path.
class RoundRobinBalancer final : public LoadBalancer {
public:
    LbAlgorithm algorithm() const noexcept override { return LbAlgorithm::RoundRobin; }

    std::shared_ptr<Backend> select(const UpstreamPool& pool, const SelectContext& ctx) override {
        const auto& backends = pool.backends();
        if (backends.empty()) {
            return nullptr;
        }

        std::lock_guard<std::mutex> lock(mu_);
        ensure_slots_locked(backends);

        std::size_t best_primary = backends.size();
        int64_t best_primary_cw = 0;
        int64_t total_primary_weight = 0;

        std::size_t best_backup = backends.size();
        int64_t best_backup_cw = 0;
        int64_t total_backup_weight = 0;

        bool need_recenter = false;
        static constexpr int64_t kRecenterThreshold = std::numeric_limits<int64_t>::max() / 4;

        for (std::size_t i = 0; i < backends.size(); ++i) {
            const auto& b = backends[i];
            if (!b->is_available(ctx.now)) {
                continue;
            }
            const int64_t w = static_cast<int64_t>(b->weight > 0 ? b->weight : 1);
            int64_t& cw = slots_[i].current_weight;
            cw = sat_add(cw, w);
            if (cw > kRecenterThreshold || cw < -kRecenterThreshold) {
                need_recenter = true;
            }

            if (!b->backup) {
                total_primary_weight = sat_add(total_primary_weight, w);
                if (best_primary == backends.size() || cw > best_primary_cw) {
                    best_primary = i;
                    best_primary_cw = cw;
                }
            } else {
                total_backup_weight = sat_add(total_backup_weight, w);
                if (best_backup == backends.size() || cw > best_backup_cw) {
                    best_backup = i;
                    best_backup_cw = cw;
                }
            }
        }

        std::size_t chosen = backends.size();
        if (best_primary < backends.size()) {
            chosen = best_primary;
            slots_[chosen].current_weight =
                sat_sub(slots_[chosen].current_weight, total_primary_weight);
        } else if (best_backup < backends.size()) {
            chosen = best_backup;
            slots_[chosen].current_weight =
                sat_sub(slots_[chosen].current_weight, total_backup_weight);
        } else {
            return nullptr;
        }

        if (need_recenter) {
            for (auto& slot : slots_) {
                slot.current_weight /= 2;
            }
        }

        return backends[chosen];
    }

private:
    struct Slot {
        const Backend* backend = nullptr;
        int64_t current_weight = 0;
    };

    void ensure_slots_locked(const std::vector<std::shared_ptr<Backend>>& backends) {
        bool matches = (slots_.size() == backends.size());
        if (matches) {
            for (std::size_t i = 0; i < backends.size(); ++i) {
                if (slots_[i].backend != backends[i].get()) {
                    matches = false;
                    break;
                }
            }
        }
        if (matches) {
            return;
        }
        slots_.clear();
        slots_.reserve(backends.size());
        for (const auto& b : backends) {
            slots_.push_back(Slot{b.get(), 0});
        }
    }

    std::mutex mu_;
    std::vector<Slot> slots_;
};

// Weighted least active connections with round-robin tie-breaking.
// Single-pass zero-allocation selection with primary-before-backup preference.
class LeastConnBalancer final : public LoadBalancer {
public:
    LbAlgorithm algorithm() const noexcept override { return LbAlgorithm::LeastConn; }

    std::shared_ptr<Backend> select(const UpstreamPool& pool, const SelectContext& ctx) override {
        const auto& backends = pool.backends();
        const std::size_t n = backends.size();
        if (n == 0) {
            return nullptr;
        }

        const std::size_t start = cursor_.fetch_add(1, std::memory_order_relaxed) % n;

        std::shared_ptr<Backend> best_primary;
        double best_primary_score = 0.0;

        std::shared_ptr<Backend> best_backup;
        double best_backup_score = 0.0;

        for (std::size_t offset = 0; offset < n; ++offset) {
            const auto& candidate = backends[(start + offset) % n];
            if (!candidate->is_available(ctx.now)) {
                continue;
            }
            const double score = weighted_load(*candidate);
            if (!candidate->backup) {
                if (!best_primary || score < best_primary_score) {
                    best_primary = candidate;
                    best_primary_score = score;
                }
            } else if (!best_primary) {
                if (!best_backup || score < best_backup_score) {
                    best_backup = candidate;
                    best_backup_score = score;
                }
            }
        }

        return best_primary ? best_primary : best_backup;
    }

private:
    std::atomic<std::size_t> cursor_{0};
};

// Client IP (or explicit hash_key) modulo available backends.
class IpHashBalancer final : public LoadBalancer {
public:
    LbAlgorithm algorithm() const noexcept override { return LbAlgorithm::IpHash; }

    std::shared_ptr<Backend> select(const UpstreamPool& pool, const SelectContext& ctx) override {
        auto avail = pool.available_backends(ctx.now);
        if (avail.empty()) {
            return nullptr;
        }
        const uint64_t h = hash_context(ctx);
        return avail[static_cast<std::size_t>(h % avail.size())];
    }
};

// Consistent hashing ring with virtual nodes.
class ConsistentHashBalancer final : public LoadBalancer {
public:
    explicit ConsistentHashBalancer(const UpstreamPool& pool) {
        const auto& backends = pool.backends();
        const uint32_t base_vnodes = pool.virtual_nodes() > 0 ? pool.virtual_nodes() : 150;

        for (std::size_t i = 0; i < backends.size(); ++i) {
            const auto& b = backends[i];
            const uint32_t w = b->weight > 0 ? b->weight : 1;
            const std::size_t count =
                std::min<std::size_t>(static_cast<std::size_t>(base_vnodes) * w, 4096);
            const std::string addr = b->address_string();
            for (std::size_t v = 0; v < count; ++v) {
                const std::string key = addr + "#" + std::to_string(v);
                ring_.push_back(RingNode{splitmix64(fnv1a_64(key)), i});
            }
        }

        std::sort(ring_.begin(), ring_.end(), [](const RingNode& a, const RingNode& b) {
            if (a.point != b.point) {
                return a.point < b.point;
            }
            return a.backend_index < b.backend_index;
        });
    }

    LbAlgorithm algorithm() const noexcept override { return LbAlgorithm::ConsistentHash; }

    std::shared_ptr<Backend> select(const UpstreamPool& pool, const SelectContext& ctx) override {
        const auto& backends = pool.backends();
        if (backends.empty() || ring_.empty()) {
            return nullptr;
        }

        // Determine if any primary backend is available so backups are only used as fallback.
        bool has_available_primary = false;
        bool has_available_any = false;
        for (const auto& b : backends) {
            if (b->is_available(ctx.now)) {
                has_available_any = true;
                if (!b->backup) {
                    has_available_primary = true;
                    break;
                }
            }
        }
        if (!has_available_any) {
            return nullptr;
        }

        const uint64_t target = hash_context(ctx);
        auto it = std::lower_bound(ring_.begin(), ring_.end(), target,
                                   [](const RingNode& node, uint64_t val) {
                                       return node.point < val;
                                   });
        const std::size_t start =
            (it == ring_.end()) ? 0 : static_cast<std::size_t>(it - ring_.begin());

        const std::size_t ring_size = ring_.size();
        for (std::size_t step = 0; step < ring_size; ++step) {
            const std::size_t idx = ring_[(start + step) % ring_size].backend_index;
            if (idx >= backends.size()) {
                continue;
            }
            const auto& b = backends[idx];
            if (!b->is_available(ctx.now)) {
                continue;
            }
            if (has_available_primary && b->backup) {
                continue;
            }
            return b;
        }

        return nullptr;
    }

private:
    struct RingNode {
        uint64_t point = 0;
        std::size_t backend_index = 0;
    };

    std::vector<RingNode> ring_;
};

// Power of Two Choices (random_two): pick two distinct backends at random and choose
// the one with lower weighted active connections.
class RandomTwoBalancer final : public LoadBalancer {
public:
    LbAlgorithm algorithm() const noexcept override { return LbAlgorithm::RandomTwo; }

    std::shared_ptr<Backend> select(const UpstreamPool& pool, const SelectContext& ctx) override {
        auto avail = pool.available_backends(ctx.now);
        if (avail.empty()) {
            return nullptr;
        }
        if (avail.size() == 1) {
            return avail[0];
        }

        thread_local std::mt19937_64 rng(std::random_device{}());
        std::uniform_int_distribution<std::size_t> dist_a(0, avail.size() - 1);
        std::uniform_int_distribution<std::size_t> dist_b(0, avail.size() - 2);

        const std::size_t i = dist_a(rng);
        std::size_t j = dist_b(rng);
        if (j >= i) {
            ++j;
        }

        const auto& a = avail[i];
        const auto& b = avail[j];
        return (weighted_load(*b) < weighted_load(*a)) ? b : a;
    }
};

}  // namespace

std::unique_ptr<LoadBalancer> create_load_balancer(const UpstreamPool& pool) {
    switch (pool.algorithm()) {
        case LbAlgorithm::RoundRobin:
            return std::make_unique<RoundRobinBalancer>();
        case LbAlgorithm::LeastConn:
            return std::make_unique<LeastConnBalancer>();
        case LbAlgorithm::IpHash:
            return std::make_unique<IpHashBalancer>();
        case LbAlgorithm::ConsistentHash:
            return std::make_unique<ConsistentHashBalancer>(pool);
        case LbAlgorithm::RandomTwo:
            return std::make_unique<RandomTwoBalancer>();
    }
    return std::make_unique<RoundRobinBalancer>();
}

}  // namespace l4lb
