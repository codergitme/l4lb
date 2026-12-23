#pragma once

#include "l4lb/cidr.hpp"
#include "l4lb/types.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace l4lb {

struct GlobalConfig {
    uint32_t worker_processes = 1;       // 0 = auto (hardware_concurrency)
    LogLevel log_level = LogLevel::Info;
    std::string log_file;                // empty = stderr
    bool log_json = false;
    std::optional<Endpoint> admin_listen;
    uint32_t max_connections = 65536;    // global per-worker safety cap
};

struct HealthCheckConfig {
    bool enabled = false;
    Milliseconds interval{5000};
    Milliseconds timeout{2000};
    uint32_t rise = 2;                   // consecutive successes to mark UP
    uint32_t fall = 3;                   // consecutive failures to mark DOWN
    std::string send;                    // optional payload to send after TCP connect
    std::string expect;                  // optional substring expected in response
};

struct ServerEntry {
    Endpoint endpoint;
    uint32_t weight = 1;
    uint32_t max_conns = 0;              // 0 = unlimited
    uint32_t max_fails = 3;              // passive health check failures
    Milliseconds fail_timeout{10000};    // passive failure window/recovery timeout
    bool backup = false;
    bool down = false;
};

struct UpstreamConfig {
    std::string name;
    LbAlgorithm algorithm = LbAlgorithm::RoundRobin;
    uint32_t virtual_nodes = 150;        // used by ConsistentHash
    std::vector<ServerEntry> servers;
    HealthCheckConfig health_check;
};

struct LimitConfig {
    uint32_t max_conns_per_ip = 0;       // 0 = unlimited
    uint32_t udp_session_limit = 0;      // 0 = unlimited
};

struct SniRoute {
    std::string pattern;                 // e.g. "api.example.com", "*.example.com", "*"
    std::string upstream;                // target upstream pool name
};

struct ListenerConfig {
    std::string name;                    // optional friendly name (defaults to listen address)
    Endpoint listen;
    Protocol protocol = Protocol::TCP;
    std::string proxy_pass;              // default upstream pool name
    bool proxy_protocol = false;         // inject PROXY protocol v1 header upstream
    bool proxy_protocol_accept = false;  // accept/strip incoming PROXY v1 header (optional)
    bool ssl_preread = false;            // peek TLS ClientHello SNI for routing
    std::vector<SniRoute> sni_routes;    // used when ssl_preread is true
    Milliseconds proxy_connect_timeout{5000};
    Milliseconds proxy_timeout{60000};   // idle timeout (TCP) or session timeout (UDP)
    Milliseconds udp_responses{0};       // unused/reserved
    std::vector<CidrRule> acl_rules;     // allow / deny rules (first-match-wins)
    LimitConfig limits;
    std::size_t buffer_size = 16384;     // per-direction relay buffer size in bytes
    bool reuseport = true;               // SO_REUSEPORT for multi-worker listeners
    bool tcp_nodelay = true;
};

struct Config {
    GlobalConfig global;
    std::vector<UpstreamConfig> upstreams;
    std::vector<ListenerConfig> listeners;

    [[nodiscard]] const UpstreamConfig* find_upstream(std::string_view name) const noexcept;
};

// nginx-stream-style configuration parser & validator.
// Supports:
//   - Comments starting with '#'
//   - Global directives: worker_processes, log_level, log_file, log_json,
//     admin_listen, max_connections
//   - `stream { ... }` block (or top-level `upstream` / `server` blocks)
//   - `upstream <name> { algorithm/least_conn/ip_hash/consistent_hash/random_two;
//     server host:port [weight=N] [max_conns=N] [max_fails=N] [fail_timeout=10s]
//     [backup] [down]; health_check { ... }; }`
//   - `server { listen host:port [udp]; proxy_pass <upstream>; proxy_protocol on|off;
//     ssl_preread on|off; sni_route <pattern> <upstream>; proxy_connect_timeout 5s;
//     proxy_timeout 60s; allow <cidr|all>; deny <cidr|all>; limit_conn <N>;
//     buffer_size 16k; server_name <name>; }`
class ConfigParser {
public:
    static Result<Config> parse_file(const std::string& path);
    static Result<Config> parse_string(std::string_view content,
                                       std::string_view source_name = "<string>");

    // Semantic validation (referenced upstreams exist, valid ports/timeouts, no duplicates).
    static Result<void> validate(const Config& cfg);
};

// Parse human-readable durations like "500ms", "5s", "2m", "1h" (bare integer = seconds).
Result<Milliseconds> parse_duration(std::string_view s);

// Parse human-readable sizes like "4k", "16k", "1m", "65536".
Result<std::size_t> parse_size(std::string_view s);

}  // namespace l4lb
