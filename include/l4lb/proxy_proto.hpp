#pragma once

#include "l4lb/types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace l4lb {

// ---------------------------------------------------------------------------
// PROXY protocol v1
// Format: "PROXY TCP4 <src_ip> <dst_ip> <src_port> <dst_port>\r\n"
//         "PROXY TCP6 <src_ip> <dst_ip> <src_port> <dst_port>\r\n"
//         "PROXY UNKNOWN\r\n"
// Maximum line length per spec: 108 bytes including CRLF.
// ---------------------------------------------------------------------------
struct ProxyProtocolV1 {
    enum class Family {
        Unknown,
        TCP4,
        TCP6,
    };

    Family family = Family::Unknown;
    IpAddress src_ip;
    IpAddress dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    static constexpr std::size_t kMaxHeaderLen = 108;

    // Build a PROXY v1 header string (terminated with "\r\n").
    [[nodiscard]] std::string format() const;

    // Convenience helper to build directly from socket addresses.
    static std::string build_from_endpoints(const Endpoint& src, const Endpoint& dst);
    static std::string build_from_sockaddrs(const sockaddr* src, socklen_t src_len,
                                            const sockaddr* dst, socklen_t dst_len);

    // Parse a PROXY v1 header from `data[0..len)`.
    // On success, returns parsed header and sets `bytes_consumed` to length including CRLF.
    // On incomplete header (waiting for \r\n and len < kMaxHeaderLen), returns nullopt
    // with `need_more = true`. On malformed header, returns nullopt with `need_more = false`.
    static std::optional<ProxyProtocolV1> parse(const char* data, std::size_t len,
                                                std::size_t& bytes_consumed,
                                                bool& need_more);
};

// ---------------------------------------------------------------------------
// TLS ClientHello SNI extractor (for L4 TLS passthrough routing)
// ---------------------------------------------------------------------------
enum class SniParseStatus {
    Ok,
    NeedMoreData,
    NoSni,      // Valid ClientHello, but no SNI extension present
    NotTls,     // Not a TLS ClientHello record
};

struct SniParseResult {
    SniParseStatus status = SniParseStatus::NotTls;
    std::string server_name;
};

// Inspects the leading bytes of a TCP stream (without consuming them) to extract
// the TLS ClientHello SNI (Server Name Indication) hostname.
// Safe against arbitrary fragmentation, malformed length fields, and non-TLS traffic.
SniParseResult parse_tls_client_hello_sni(const uint8_t* data, std::size_t len);

// Match a hostname against a pattern supporting exact match, leading wildcard
// ("*.example.com"), or catch-all ("*"). Case-insensitive.
[[nodiscard]] bool match_sni_pattern(std::string_view pattern, std::string_view hostname) noexcept;

}  // namespace l4lb
