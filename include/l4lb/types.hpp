#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace l4lb {

// ---------------------------------------------------------------------------
// Clock aliases
// ---------------------------------------------------------------------------
using SteadyClock = std::chrono::steady_clock;
using SystemClock = std::chrono::system_clock;
using TimePoint = SteadyClock::time_point;
using Duration = SteadyClock::duration;
using Milliseconds = std::chrono::milliseconds;
using Seconds = std::chrono::seconds;

// ---------------------------------------------------------------------------
// Core enums
// ---------------------------------------------------------------------------
enum class Protocol {
    TCP,
    UDP,
};

enum class LbAlgorithm {
    RoundRobin,
    LeastConn,
    IpHash,
    ConsistentHash,
    RandomTwo,
};

enum class LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
};

enum class BackendHealth {
    Up,
    Down,
    Draining,
};

inline std::string_view to_string(Protocol p) noexcept {
    switch (p) {
        case Protocol::TCP: return "tcp";
        case Protocol::UDP: return "udp";
    }
    return "tcp";
}

inline std::optional<Protocol> parse_protocol(std::string_view s) noexcept {
    if (s == "tcp" || s == "TCP") return Protocol::TCP;
    if (s == "udp" || s == "UDP") return Protocol::UDP;
    return std::nullopt;
}

inline std::string_view to_string(LbAlgorithm alg) noexcept {
    switch (alg) {
        case LbAlgorithm::RoundRobin: return "round_robin";
        case LbAlgorithm::LeastConn: return "least_conn";
        case LbAlgorithm::IpHash: return "ip_hash";
        case LbAlgorithm::ConsistentHash: return "consistent_hash";
        case LbAlgorithm::RandomTwo: return "random_two";
    }
    return "round_robin";
}

inline std::optional<LbAlgorithm> parse_lb_algorithm(std::string_view s) noexcept {
    if (s == "round_robin" || s == "round-robin") return LbAlgorithm::RoundRobin;
    if (s == "least_conn" || s == "least-conn") return LbAlgorithm::LeastConn;
    if (s == "ip_hash" || s == "ip-hash") return LbAlgorithm::IpHash;
    if (s == "consistent_hash" || s == "consistent-hash" || s == "hash") return LbAlgorithm::ConsistentHash;
    if (s == "random_two" || s == "random-two" || s == "p2c") return LbAlgorithm::RandomTwo;
    return std::nullopt;
}

inline std::string_view to_string(LogLevel lvl) noexcept {
    switch (lvl) {
        case LogLevel::Debug: return "debug";
        case LogLevel::Info: return "info";
        case LogLevel::Warn: return "warn";
        case LogLevel::Error: return "error";
    }
    return "info";
}

inline std::optional<LogLevel> parse_log_level(std::string_view s) noexcept {
    if (s == "debug" || s == "DEBUG") return LogLevel::Debug;
    if (s == "info" || s == "INFO") return LogLevel::Info;
    if (s == "warn" || s == "WARN" || s == "warning" || s == "WARNING") return LogLevel::Warn;
    if (s == "error" || s == "ERROR") return LogLevel::Error;
    return std::nullopt;
}

inline std::string_view to_string(BackendHealth h) noexcept {
    switch (h) {
        case BackendHealth::Up: return "UP";
        case BackendHealth::Down: return "DOWN";
        case BackendHealth::Draining: return "DRAINING";
    }
    return "DOWN";
}

// ---------------------------------------------------------------------------
// Error / Result helpers (C++20 lightweight std::expected equivalent)
// ---------------------------------------------------------------------------
struct Error {
    std::string message;
    int err_no = 0;

    Error() = default;
    explicit Error(std::string msg, int code = 0)
        : message(std::move(msg)), err_no(code) {}
};

template <typename T>
class Result {
public:
    Result(T value) : data_(std::move(value)) {}
    Result(Error error) : data_(std::move(error)) {}

    [[nodiscard]] bool ok() const noexcept {
        return std::holds_alternative<T>(data_);
    }
    [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

    [[nodiscard]] T& value() & { return std::get<T>(data_); }
    [[nodiscard]] const T& value() const& { return std::get<T>(data_); }
    [[nodiscard]] T&& value() && { return std::get<T>(std::move(data_)); }

    [[nodiscard]] const Error& error() const& { return std::get<Error>(data_); }
    [[nodiscard]] Error& error() & { return std::get<Error>(data_); }

private:
    std::variant<T, Error> data_;
};

template <>
class Result<void> {
public:
    Result() = default;
    Result(Error error) : error_(std::move(error)) {}

    [[nodiscard]] bool ok() const noexcept { return !error_.has_value(); }
    [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

    [[nodiscard]] const Error& error() const& { return *error_; }
    [[nodiscard]] Error& error() & { return *error_; }

private:
    std::optional<Error> error_;
};

// ---------------------------------------------------------------------------
// IP Address representation (IPv4 or IPv6 in network byte order)
// ---------------------------------------------------------------------------
struct IpAddress {
    sa_family_t family = AF_UNSPEC;
    std::array<uint8_t, 16> bytes{};  // 4 bytes used for AF_INET, 16 for AF_INET6

    [[nodiscard]] bool is_ipv4() const noexcept { return family == AF_INET; }
    [[nodiscard]] bool is_ipv6() const noexcept { return family == AF_INET6; }
    [[nodiscard]] bool valid() const noexcept { return family == AF_INET || family == AF_INET6; }

    bool operator==(const IpAddress& other) const noexcept {
        return family == other.family && bytes == other.bytes;
    }
    bool operator!=(const IpAddress& other) const noexcept {
        return !(*this == other);
    }

    static std::optional<IpAddress> parse(std::string_view text);
    static IpAddress from_sockaddr(const sockaddr* addr, socklen_t len);
    [[nodiscard]] std::string to_string() const;
    [[nodiscard]] uint64_t hash() const noexcept;
};

struct IpAddressHash {
    std::size_t operator()(const IpAddress& ip) const noexcept {
        return static_cast<std::size_t>(ip.hash());
    }
};

// ---------------------------------------------------------------------------
// Endpoint (host/IP + port)
// ---------------------------------------------------------------------------
struct Endpoint {
    std::string host;
    uint16_t port = 0;

    [[nodiscard]] bool valid() const noexcept {
        return !host.empty() && port > 0;
    }

    [[nodiscard]] std::string to_string() const;
    bool operator==(const Endpoint& other) const noexcept {
        return host == other.host && port == other.port;
    }
    bool operator!=(const Endpoint& other) const noexcept {
        return !(*this == other);
    }

    // Parse "host:port", "[ipv6]:port", or ":port" (host defaults to "0.0.0.0").
    static Result<Endpoint> parse(std::string_view spec);

    // Resolve to a sockaddr_storage (supports IPv4/IPv6 literals and DNS).
    static Result<std::pair<sockaddr_storage, socklen_t>> resolve(
        const Endpoint& ep, int socktype = SOCK_STREAM);

    // Extract Endpoint from a sockaddr.
    static Endpoint from_sockaddr(const sockaddr* addr, socklen_t len);
};

// ---------------------------------------------------------------------------
// ACL CIDR rule
// ---------------------------------------------------------------------------
struct CidrRule {
    enum class Action {
        Allow,
        Deny,
    };

    Action action = Action::Allow;
    bool match_all = false;
    IpAddress network;
    uint8_t prefix_len = 0;
    std::string raw;  // original config string, e.g. "10.0.0.0/8" or "all"
};

}  // namespace l4lb
