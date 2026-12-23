#include "l4lb/types.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>

namespace l4lb {

namespace {

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

bool parse_port(std::string_view text, uint16_t& out_port) noexcept {
    if (text.empty()) {
        return false;
    }
    uint32_t value = 0;
    for (char ch : text) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            return false;
        }
        value = value * 10u + static_cast<uint32_t>(ch - '0');
        if (value > 65535u) {
            return false;
        }
    }
    if (value == 0u) {
        return false;
    }
    out_port = static_cast<uint16_t>(value);
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// IpAddress
// ---------------------------------------------------------------------------
std::optional<IpAddress> IpAddress::parse(std::string_view text) {
    if (text.empty() || text.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }

    std::string buf(text);
    IpAddress ip;

    in_addr v4{};
    if (::inet_pton(AF_INET, buf.c_str(), &v4) == 1) {
        ip.family = AF_INET;
        std::memcpy(ip.bytes.data(), &v4, sizeof(v4));
        return ip;
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, buf.c_str(), &v6) == 1) {
        ip.family = AF_INET6;
        std::memcpy(ip.bytes.data(), &v6, sizeof(v6));
        return ip;
    }

    return std::nullopt;
}

IpAddress IpAddress::from_sockaddr(const sockaddr* addr, socklen_t len) {
    IpAddress ip;
    if (addr == nullptr) {
        return ip;
    }

    if (addr->sa_family == AF_INET &&
        len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(addr);
        ip.family = AF_INET;
        std::memcpy(ip.bytes.data(), &sa->sin_addr, sizeof(sa->sin_addr));
    } else if (addr->sa_family == AF_INET6 &&
               len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(addr);
        ip.family = AF_INET6;
        std::memcpy(ip.bytes.data(), &sa->sin6_addr, sizeof(sa->sin6_addr));
    }

    return ip;
}

std::string IpAddress::to_string() const {
    char buf[INET6_ADDRSTRLEN]{};
    if (family == AF_INET) {
        if (::inet_ntop(AF_INET, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (family == AF_INET6) {
        if (::inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }
    return {};
}

uint64_t IpAddress::hash() const noexcept {
    // FNV-1a 64-bit over family + active bytes, finalized with splitmix64.
    uint64_t h = 14695981039346656037ULL;
    constexpr uint64_t kPrime = 1099511628211ULL;

    h ^= static_cast<uint64_t>(family & 0xffu);
    h *= kPrime;

    const std::size_t n = (family == AF_INET) ? 4u : (family == AF_INET6 ? 16u : 0u);
    for (std::size_t i = 0; i < n; ++i) {
        h ^= bytes[i];
        h *= kPrime;
    }

    return splitmix64(h);
}

// ---------------------------------------------------------------------------
// Endpoint
// ---------------------------------------------------------------------------
std::string Endpoint::to_string() const {
    if (host.find(':') != std::string::npos) {
        std::string out;
        out.reserve(host.size() + 8);
        out.push_back('[');
        out.append(host);
        out.append("]:");
        out.append(std::to_string(port));
        return out;
    }
    return host + ":" + std::to_string(port);
}

Result<Endpoint> Endpoint::parse(std::string_view spec) {
    if (spec.empty() || spec.find('\0') != std::string_view::npos) {
        return Error("empty endpoint");
    }

    std::string_view host_part;
    std::string_view port_part;

    if (spec.front() == '[') {
        const auto close_bracket = spec.find(']');
        if (close_bracket == std::string_view::npos) {
            return Error("missing ']' in IPv6 endpoint '" + std::string(spec) + "'");
        }
        host_part = spec.substr(1, close_bracket - 1);
        if (host_part.empty()) {
            return Error("empty host in endpoint '" + std::string(spec) + "'");
        }
        auto ip6 = IpAddress::parse(host_part);
        if (!ip6 || !ip6->is_ipv6()) {
            return Error("invalid IPv6 address '" + std::string(host_part) +
                         "' in endpoint '" + std::string(spec) + "'");
        }
        if (close_bracket + 1 >= spec.size() || spec[close_bracket + 1] != ':') {
            return Error("expected ':port' after ']' in endpoint '" + std::string(spec) + "'");
        }
        port_part = spec.substr(close_bracket + 2);
    } else {
        const auto colon = spec.rfind(':');
        if (colon == std::string_view::npos) {
            return Error("missing ':port' in endpoint '" + std::string(spec) + "'");
        }
        // Reject unbracketed IPv6 literals.
        if (spec.find(':') != colon) {
            return Error("IPv6 endpoint must use brackets '[addr]:port': '" +
                         std::string(spec) + "'");
        }
        host_part = spec.substr(0, colon);
        port_part = spec.substr(colon + 1);
        if (host_part.empty()) {
            host_part = "0.0.0.0";
        }
    }

    uint16_t port = 0;
    if (!parse_port(port_part, port)) {
        return Error("invalid port '" + std::string(port_part) + "' in endpoint '" +
                     std::string(spec) + "'");
    }

    Endpoint ep;
    ep.host = std::string(host_part);
    ep.port = port;
    return ep;
}

Result<std::pair<sockaddr_storage, socklen_t>> Endpoint::resolve(
    const Endpoint& ep, int socktype) {
    if (!ep.valid()) {
        return Error("invalid endpoint '" + ep.to_string() + "'");
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;

    const std::string port_str = std::to_string(ep.port);
    addrinfo* res = nullptr;
    const int rc = ::getaddrinfo(ep.host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        return Error("failed to resolve '" + ep.to_string() + "': " +
                     std::string(::gai_strerror(rc)));
    }

    sockaddr_storage storage{};
    socklen_t len = 0;
    if (res->ai_addr != nullptr &&
        res->ai_addrlen <= sizeof(sockaddr_storage)) {
        std::memcpy(&storage, res->ai_addr, res->ai_addrlen);
        len = static_cast<socklen_t>(res->ai_addrlen);
        ::freeaddrinfo(res);
        return std::make_pair(storage, len);
    }

    ::freeaddrinfo(res);
    return Error("resolved address too large for '" + ep.to_string() + "'");
}

Endpoint Endpoint::from_sockaddr(const sockaddr* addr, socklen_t len) {
    Endpoint ep;
    if (addr == nullptr) {
        return ep;
    }

    const IpAddress ip = IpAddress::from_sockaddr(addr, len);
    ep.host = ip.to_string();

    if (addr->sa_family == AF_INET &&
        len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(addr);
        ep.port = ntohs(sa->sin_port);
    } else if (addr->sa_family == AF_INET6 &&
               len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(addr);
        ep.port = ntohs(sa->sin6_port);
    }

    return ep;
}

}  // namespace l4lb
