#include "l4lb/cidr.hpp"

#include <cctype>
#include <cstddef>
#include <cstring>
#include <string>

namespace l4lb {

namespace {

bool parse_prefix_len(std::string_view text, uint8_t max_bits, uint8_t& out) noexcept {
    if (text.empty()) {
        return false;
    }
    uint32_t val = 0;
    for (char ch : text) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            return false;
        }
        val = val * 10u + static_cast<uint32_t>(ch - '0');
        if (val > max_bits) {
            return false;
        }
    }
    out = static_cast<uint8_t>(val);
    return true;
}

void mask_host_bits(IpAddress& ip, uint8_t prefix_len) noexcept {
    const std::size_t total_bytes = ip.is_ipv4() ? 4u : (ip.is_ipv6() ? 16u : 0u);
    const std::size_t full_bytes = prefix_len / 8u;
    const std::size_t rem_bits = prefix_len % 8u;

    if (full_bytes < total_bytes) {
        if (rem_bits > 0) {
            const uint8_t mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
            ip.bytes[full_bytes] &= mask;
            for (std::size_t i = full_bytes + 1; i < total_bytes; ++i) {
                ip.bytes[i] = 0;
            }
        } else {
            for (std::size_t i = full_bytes; i < total_bytes; ++i) {
                ip.bytes[i] = 0;
            }
        }
    }
}

bool is_ipv4_mapped(const IpAddress& ip) noexcept {
    if (!ip.is_ipv6()) {
        return false;
    }
    static constexpr std::array<uint8_t, 12> kV4MappedPrefix = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    return std::memcmp(ip.bytes.data(), kV4MappedPrefix.data(), kV4MappedPrefix.size()) == 0;
}

IpAddress unwrap_ipv4_mapped(const IpAddress& ip) noexcept {
    IpAddress v4;
    v4.family = AF_INET;
    std::memcpy(v4.bytes.data(), ip.bytes.data() + 12, 4);
    return v4;
}

}  // namespace

Result<CidrRule> parse_cidr(CidrRule::Action action, std::string_view spec) {
    if (spec.empty()) {
        return Error("empty CIDR rule");
    }

    CidrRule rule;
    rule.action = action;
    rule.raw = std::string(spec);

    if (spec == "all" || spec == "ALL") {
        rule.match_all = true;
        return rule;
    }

    const auto slash = spec.find('/');
    if (slash == std::string_view::npos) {
        auto ip = IpAddress::parse(spec);
        if (!ip) {
            return Error("invalid IP address in ACL rule: '" + std::string(spec) + "'");
        }
        rule.network = *ip;
        rule.prefix_len = ip->is_ipv4() ? 32 : 128;
        return rule;
    }

    if (spec.find('/', slash + 1) != std::string_view::npos) {
        return Error("invalid CIDR rule (multiple '/'): '" + std::string(spec) + "'");
    }

    const std::string_view addr_part = spec.substr(0, slash);
    const std::string_view len_part = spec.substr(slash + 1);

    auto ip = IpAddress::parse(addr_part);
    if (!ip) {
        return Error("invalid IP address in CIDR rule: '" + std::string(spec) + "'");
    }

    const uint8_t max_bits = ip->is_ipv4() ? 32 : 128;
    uint8_t prefix_len = 0;
    if (!parse_prefix_len(len_part, max_bits, prefix_len)) {
        return Error("invalid prefix length in CIDR rule: '" + std::string(spec) + "'");
    }

    mask_host_bits(*ip, prefix_len);
    rule.network = *ip;
    rule.prefix_len = prefix_len;
    return rule;
}

bool cidr_matches(const CidrRule& rule, const IpAddress& ip) noexcept {
    if (rule.match_all) {
        return true;
    }
    if (!rule.network.valid() || !ip.valid()) {
        return false;
    }

    IpAddress effective_net = rule.network;
    IpAddress effective_ip = ip;
    uint8_t effective_prefix = rule.prefix_len;

    if (effective_net.is_ipv4() && effective_ip.is_ipv6() && is_ipv4_mapped(effective_ip)) {
        effective_ip = unwrap_ipv4_mapped(effective_ip);
    } else if (effective_net.is_ipv6() && effective_ip.is_ipv4() &&
               is_ipv4_mapped(effective_net) && effective_prefix >= 96) {
        effective_net = unwrap_ipv4_mapped(effective_net);
        effective_prefix = static_cast<uint8_t>(effective_prefix - 96);
    }

    if (effective_net.family != effective_ip.family) {
        return false;
    }

    const std::size_t max_bytes = effective_ip.is_ipv4() ? 4u : 16u;
    if (effective_prefix > max_bytes * 8u) {
        return false;
    }

    const std::size_t full_bytes = effective_prefix / 8u;
    const std::size_t rem_bits = effective_prefix % 8u;

    if (full_bytes > 0 &&
        std::memcmp(effective_net.bytes.data(), effective_ip.bytes.data(), full_bytes) != 0) {
        return false;
    }

    if (rem_bits > 0) {
        const uint8_t mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
        if ((effective_net.bytes[full_bytes] & mask) != (effective_ip.bytes[full_bytes] & mask)) {
            return false;
        }
    }

    return true;
}

// ---------------------------------------------------------------------------
// AclEvaluator
// ---------------------------------------------------------------------------
AclEvaluator::AclEvaluator(std::vector<CidrRule> rules)
    : rules_(std::move(rules)) {}

void AclEvaluator::set_rules(std::vector<CidrRule> rules) {
    rules_ = std::move(rules);
}

bool AclEvaluator::is_allowed(const IpAddress& ip) const noexcept {
    for (const auto& rule : rules_) {
        if (cidr_matches(rule, ip)) {
            return rule.action == CidrRule::Action::Allow;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// ConnectionLimiter (64-way sharded)
// ---------------------------------------------------------------------------
void ConnectionLimiter::set_limit(uint32_t max_conns_per_ip) noexcept {
    max_conns_per_ip_.store(max_conns_per_ip, std::memory_order_relaxed);
}

bool ConnectionLimiter::try_acquire(const IpAddress& ip) {
    const uint32_t lim = max_conns_per_ip_.load(std::memory_order_relaxed);
    if (lim == 0) {
        return true;
    }
    Shard& shard = shard_for(ip);
    std::lock_guard<std::mutex> lock(shard.mu);
    auto it = shard.counts.find(ip);
    if (it != shard.counts.end()) {
        if (it->second >= lim) {
            return false;
        }
        ++it->second;
        return true;
    }
    shard.counts.emplace(ip, 1u);
    return true;
}

void ConnectionLimiter::release(const IpAddress& ip) {
    Shard& shard = shard_for(ip);
    std::lock_guard<std::mutex> lock(shard.mu);
    auto it = shard.counts.find(ip);
    if (it == shard.counts.end()) {
        return;
    }
    if (it->second <= 1u) {
        shard.counts.erase(it);
    } else {
        --it->second;
    }
}

uint32_t ConnectionLimiter::current(const IpAddress& ip) const {
    const Shard& shard = shard_for(ip);
    std::lock_guard<std::mutex> lock(shard.mu);
    auto it = shard.counts.find(ip);
    return (it != shard.counts.end()) ? it->second : 0u;
}

}  // namespace l4lb
