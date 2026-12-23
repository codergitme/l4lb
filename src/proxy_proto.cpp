#include "l4lb/proxy_proto.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace l4lb {

namespace {

// Per HAProxy PROXY protocol v1 specification, the maximum line length
// including the terminating CRLF is 107 bytes.
constexpr std::size_t kProxyV1SpecMaxLen = 107;

inline uint16_t read_u16_be(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

inline uint32_t read_u24_be(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 16) |
           (static_cast<uint32_t>(p[1]) << 8) |
           static_cast<uint32_t>(p[2]);
}

// Strict TCP port parser for PROXY v1: digits only, no leading zero, range 1..65535.
inline bool parse_port_strict(std::string_view sv, uint16_t& out) noexcept {
    if (sv.empty() || sv.size() > 5 || sv[0] == '0') {
        return false;
    }
    uint32_t val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
        val = val * 10u + static_cast<uint32_t>(c - '0');
        if (val > 65535u) {
            return false;
        }
    }
    if (val == 0) {
        return false;
    }
    out = static_cast<uint16_t>(val);
    return true;
}

inline unsigned char to_lower_ascii(char c) noexcept {
    return static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(c)));
}

inline bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

inline bool is_valid_dns_hostname(const char* data, std::size_t len) noexcept {
    if (len == 0 || len > 253) {
        return false;
    }
    std::size_t label_len = 0;
    for (std::size_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == '.') {
            if (label_len == 0 || label_len > 63) {
                return false;  // leading dot or empty/overlong label
            }
            label_len = 0;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-';
        if (!ok) {
            return false;
        }
        ++label_len;
        if (label_len > 63) {
            return false;
        }
    }
    return label_len > 0;  // reject trailing dot
}

// Parses the body of a TLS ClientHello handshake message (starting right after
// the 4-byte handshake header) to locate the SNI server_name extension.
// Uses subtraction-based bounds checks throughout to preclude integer overflow.
SniParseResult parse_client_hello_body(const uint8_t* buf, std::size_t end) {
    std::size_t pos = 0;

    // Legacy client version (2 bytes) + random (32 bytes)
    if (end - pos < 2 + 32) {
        return {SniParseStatus::NotTls, {}};
    }
    pos += 2 + 32;

    // Legacy session ID
    if (end - pos < 1) {
        return {SniParseStatus::NotTls, {}};
    }
    const std::size_t session_id_len = buf[pos++];
    if (end - pos < session_id_len) {
        return {SniParseStatus::NotTls, {}};
    }
    pos += session_id_len;

    // Cipher suites (must be non-empty even byte count per TLS spec)
    if (end - pos < 2) {
        return {SniParseStatus::NotTls, {}};
    }
    const std::size_t cipher_suites_len = read_u16_be(buf + pos);
    pos += 2;
    if ((cipher_suites_len & 1u) != 0 || end - pos < cipher_suites_len) {
        return {SniParseStatus::NotTls, {}};
    }
    pos += cipher_suites_len;

    // Compression methods
    if (end - pos < 1) {
        return {SniParseStatus::NotTls, {}};
    }
    const std::size_t comp_methods_len = buf[pos++];
    if (end - pos < comp_methods_len) {
        return {SniParseStatus::NotTls, {}};
    }
    pos += comp_methods_len;

    // No extensions present
    if (pos == end) {
        return {SniParseStatus::NoSni, {}};
    }

    // Extensions length
    if (end - pos < 2) {
        return {SniParseStatus::NotTls, {}};
    }
    const std::size_t extensions_len = read_u16_be(buf + pos);
    pos += 2;
    if (end - pos < extensions_len) {
        return {SniParseStatus::NotTls, {}};
    }
    const std::size_t ext_end = pos + extensions_len;

    bool seen_sni_ext = false;
    std::string found_server_name;

    while (pos < ext_end) {
        if (ext_end - pos < 4) {
            return {SniParseStatus::NotTls, {}};
        }
        const uint16_t ext_type = read_u16_be(buf + pos);
        const std::size_t ext_data_len = read_u16_be(buf + pos + 2);
        pos += 4;
        if (ext_end - pos < ext_data_len) {
            return {SniParseStatus::NotTls, {}};
        }

        if (ext_type == 0x0000) {  // server_name extension (RFC 6066)
            if (seen_sni_ext) {
                // RFC 6066/8446 forbid duplicate server_name extensions.
                return {SniParseStatus::NotTls, {}};
            }
            seen_sni_ext = true;

            std::size_t sni_pos = pos;
            const std::size_t sni_end = pos + ext_data_len;
            if (sni_end - sni_pos < 2) {
                return {SniParseStatus::NotTls, {}};
            }
            const std::size_t list_len = read_u16_be(buf + sni_pos);
            sni_pos += 2;
            if (sni_end - sni_pos != list_len) {
                // Reject truncated or trailing unparsed bytes inside server_name extension.
                return {SniParseStatus::NotTls, {}};
            }
            const std::size_t list_end = sni_pos + list_len;

            bool seen_host_name = false;
            while (sni_pos < list_end) {
                if (list_end - sni_pos < 3) {
                    return {SniParseStatus::NotTls, {}};
                }
                const uint8_t name_type = buf[sni_pos];
                const std::size_t name_len = read_u16_be(buf + sni_pos + 1);
                sni_pos += 3;
                if (list_end - sni_pos < name_len) {
                    return {SniParseStatus::NotTls, {}};
                }
                if (name_type == 0x00) {  // host_name
                    if (seen_host_name) {
                        // RFC 6066 forbids multiple entries of the same name_type.
                        return {SniParseStatus::NotTls, {}};
                    }
                    seen_host_name = true;
                    if (name_len > 0) {
                        const char* name_ptr = reinterpret_cast<const char*>(buf + sni_pos);
                        if (!is_valid_dns_hostname(name_ptr, name_len)) {
                            return {SniParseStatus::NotTls, {}};
                        }
                        found_server_name.assign(name_ptr, name_len);
                    }
                }
                sni_pos += name_len;
            }
        }

        pos += ext_data_len;
    }

    if (!found_server_name.empty()) {
        return {SniParseStatus::Ok, std::move(found_server_name)};
    }
    return {SniParseStatus::NoSni, {}};
}

}  // namespace

std::string ProxyProtocolV1::format() const {
    if (family == Family::TCP4 && src_ip.is_ipv4() && dst_ip.is_ipv4()) {
        std::string out;
        out.reserve(64);
        out += "PROXY TCP4 ";
        out += src_ip.to_string();
        out += ' ';
        out += dst_ip.to_string();
        out += ' ';
        out += std::to_string(src_port);
        out += ' ';
        out += std::to_string(dst_port);
        out += "\r\n";
        return out;
    }
    if (family == Family::TCP6 && src_ip.is_ipv6() && dst_ip.is_ipv6()) {
        std::string out;
        out.reserve(kMaxHeaderLen);
        out += "PROXY TCP6 ";
        out += src_ip.to_string();
        out += ' ';
        out += dst_ip.to_string();
        out += ' ';
        out += std::to_string(src_port);
        out += ' ';
        out += std::to_string(dst_port);
        out += "\r\n";
        return out;
    }
    return "PROXY UNKNOWN\r\n";
}

std::string ProxyProtocolV1::build_from_endpoints(const Endpoint& src, const Endpoint& dst) {
    ProxyProtocolV1 hdr;
    auto src_ip = IpAddress::parse(src.host);
    auto dst_ip = IpAddress::parse(dst.host);
    if (src_ip && dst_ip) {
        if (src_ip->is_ipv4() && dst_ip->is_ipv4()) {
            hdr.family = Family::TCP4;
            hdr.src_ip = *src_ip;
            hdr.dst_ip = *dst_ip;
            hdr.src_port = src.port;
            hdr.dst_port = dst.port;
        } else if (src_ip->is_ipv6() && dst_ip->is_ipv6()) {
            hdr.family = Family::TCP6;
            hdr.src_ip = *src_ip;
            hdr.dst_ip = *dst_ip;
            hdr.src_port = src.port;
            hdr.dst_port = dst.port;
        }
    }
    return hdr.format();
}

std::string ProxyProtocolV1::build_from_sockaddrs(const sockaddr* src, socklen_t src_len,
                                                  const sockaddr* dst, socklen_t dst_len) {
    ProxyProtocolV1 hdr;
    if (!src || !dst) {
        return hdr.format();
    }

    auto extract_port = [](const sockaddr* addr, socklen_t len) -> uint16_t {
        if (addr->sa_family == AF_INET && len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(addr);
            return ntohs(sin->sin_port);
        }
        if (addr->sa_family == AF_INET6 && len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
            return ntohs(sin6->sin6_port);
        }
        return 0;
    };

    IpAddress src_ip = IpAddress::from_sockaddr(src, src_len);
    IpAddress dst_ip = IpAddress::from_sockaddr(dst, dst_len);
    if (src_ip.is_ipv4() && dst_ip.is_ipv4()) {
        hdr.family = Family::TCP4;
        hdr.src_ip = src_ip;
        hdr.dst_ip = dst_ip;
        hdr.src_port = extract_port(src, src_len);
        hdr.dst_port = extract_port(dst, dst_len);
    } else if (src_ip.is_ipv6() && dst_ip.is_ipv6()) {
        hdr.family = Family::TCP6;
        hdr.src_ip = src_ip;
        hdr.dst_ip = dst_ip;
        hdr.src_port = extract_port(src, src_len);
        hdr.dst_port = extract_port(dst, dst_len);
    }
    return hdr.format();
}

std::optional<ProxyProtocolV1> ProxyProtocolV1::parse(const char* data, std::size_t len,
                                                      std::size_t& bytes_consumed,
                                                      bool& need_more) {
    bytes_consumed = 0;
    need_more = false;

    if (!data || len == 0) {
        need_more = true;
        return std::nullopt;
    }

    const std::size_t scan_len = std::min(len, kProxyV1SpecMaxLen);
    std::size_t crlf_pos = std::string_view::npos;
    for (std::size_t i = 0; i + 1 < scan_len; ++i) {
        if (data[i] == '\r' && data[i + 1] == '\n') {
            crlf_pos = i;
            break;
        }
    }

    if (crlf_pos == std::string_view::npos) {
        if (len < kProxyV1SpecMaxLen) {
            need_more = true;
        }
        return std::nullopt;
    }

    // Strict check: line length including CRLF must not exceed 107 bytes.
    const std::size_t total_len = crlf_pos + 2;
    if (total_len > kProxyV1SpecMaxLen) {
        return std::nullopt;
    }

    const std::string_view line(data, crlf_pos);
    // Reject embedded CR, LF, or NUL inside the header line.
    for (char c : line) {
        if (c == '\r' || c == '\n' || c == '\0') {
            return std::nullopt;
        }
    }

    constexpr std::string_view kPrefix = "PROXY ";
    if (!line.starts_with(kPrefix)) {
        return std::nullopt;
    }

    const std::string_view rest = line.substr(kPrefix.size());

    // UNKNOWN may optionally be followed by arbitrary space-separated text up to CRLF.
    if (rest == "UNKNOWN" || rest.starts_with("UNKNOWN ")) {
        ProxyProtocolV1 hdr;
        hdr.family = Family::Unknown;
        bytes_consumed = total_len;
        return hdr;
    }

    // Strict single-space tokenization for TCP4/TCP6:
    // <family> <src_ip> <dst_ip> <src_port> <dst_port>
    std::string_view tokens[5];
    std::size_t token_count = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= rest.size(); ++i) {
        if (i == rest.size() || rest[i] == ' ') {
            if (i == start || token_count >= 5) {
                return std::nullopt;
            }
            tokens[token_count++] = rest.substr(start, i - start);
            start = i + 1;
        }
    }
    if (token_count != 5) {
        return std::nullopt;
    }

    ProxyProtocolV1 hdr;
    if (tokens[0] == "TCP4") {
        hdr.family = Family::TCP4;
    } else if (tokens[0] == "TCP6") {
        hdr.family = Family::TCP6;
    } else {
        return std::nullopt;
    }

    auto src_ip = IpAddress::parse(tokens[1]);
    auto dst_ip = IpAddress::parse(tokens[2]);
    if (!src_ip || !dst_ip) {
        return std::nullopt;
    }

    if (hdr.family == Family::TCP4 && (!src_ip->is_ipv4() || !dst_ip->is_ipv4())) {
        return std::nullopt;
    }
    if (hdr.family == Family::TCP6 && (!src_ip->is_ipv6() || !dst_ip->is_ipv6())) {
        return std::nullopt;
    }

    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    if (!parse_port_strict(tokens[3], src_port) || !parse_port_strict(tokens[4], dst_port)) {
        return std::nullopt;
    }

    hdr.src_ip = *src_ip;
    hdr.dst_ip = *dst_ip;
    hdr.src_port = src_port;
    hdr.dst_port = dst_port;
    bytes_consumed = total_len;
    return hdr;
}

SniParseResult parse_tls_client_hello_sni(const uint8_t* data, std::size_t len) {
    constexpr std::size_t kRecordHeaderLen = 5;
    constexpr std::size_t kMaxPlaintextRecordLen = 16384;
    constexpr std::size_t kMaxReassembledHandshakeLen = 65536;

    if (!data || len == 0) {
        return {SniParseStatus::NeedMoreData, {}};
    }

    // ContentType must be Handshake (0x16).
    if (data[0] != 0x16) {
        return {SniParseStatus::NotTls, {}};
    }
    if (len < kRecordHeaderLen) {
        return {SniParseStatus::NeedMoreData, {}};
    }

    // Legacy record version: SSL 3.0 (0x0300) through TLS 1.3 (0x0303/0x0304).
    if (data[1] != 0x03 || data[2] > 0x04) {
        return {SniParseStatus::NotTls, {}};
    }

    const std::size_t first_rec_len = read_u16_be(data + 3);
    if (first_rec_len == 0 || first_rec_len > kMaxPlaintextRecordLen) {
        return {SniParseStatus::NotTls, {}};
    }

    // Fail fast if handshake type byte is already available and not ClientHello (0x01).
    if (len > kRecordHeaderLen && data[kRecordHeaderLen] != 0x01) {
        return {SniParseStatus::NotTls, {}};
    }

    if (len - kRecordHeaderLen < first_rec_len) {
        return {SniParseStatus::NeedMoreData, {}};
    }

    const uint8_t* rec = data + kRecordHeaderLen;
    if (first_rec_len >= 4) {
        const uint8_t msg_type = rec[0];
        if (msg_type != 0x01) {
            return {SniParseStatus::NotTls, {}};
        }
        const std::size_t hs_len = read_u24_be(rec + 1);
        if (hs_len == 0 || hs_len > kMaxReassembledHandshakeLen) {
            return {SniParseStatus::NotTls, {}};
        }
        // Fast path: entire ClientHello fits in the first TLS record (zero allocation).
        if (first_rec_len >= 4 && first_rec_len - 4 >= hs_len) {
            return parse_client_hello_body(rec + 4, hs_len);
        }
    }

    // Multi-record fragmentation path: reassemble consecutive handshake records.
    std::vector<uint8_t> hs_buf;
    std::size_t offset = 0;
    std::size_t expected_total = 0;

    while (offset < len) {
        if (len - offset < kRecordHeaderLen) {
            return {SniParseStatus::NeedMoreData, {}};
        }
        if (data[offset] != 0x16 || data[offset + 1] != 0x03 || data[offset + 2] > 0x04) {
            return {SniParseStatus::NotTls, {}};
        }
        const std::size_t rec_len = read_u16_be(data + offset + 3);
        if (rec_len == 0 || rec_len > kMaxPlaintextRecordLen) {
            return {SniParseStatus::NotTls, {}};
        }
        if (len - offset - kRecordHeaderLen < rec_len) {
            return {SniParseStatus::NeedMoreData, {}};
        }

        if (kMaxReassembledHandshakeLen + 4 - hs_buf.size() < rec_len) {
            return {SniParseStatus::NotTls, {}};
        }
        const uint8_t* payload = data + offset + kRecordHeaderLen;
        hs_buf.insert(hs_buf.end(), payload, payload + rec_len);
        offset += kRecordHeaderLen + rec_len;

        if (expected_total == 0 && hs_buf.size() >= 4) {
            if (hs_buf[0] != 0x01) {
                return {SniParseStatus::NotTls, {}};
            }
            const std::size_t hs_len = read_u24_be(hs_buf.data() + 1);
            if (hs_len == 0 || hs_len > kMaxReassembledHandshakeLen) {
                return {SniParseStatus::NotTls, {}};
            }
            expected_total = 4 + hs_len;
        }

        if (expected_total > 0 && hs_buf.size() >= expected_total) {
            return parse_client_hello_body(hs_buf.data() + 4, expected_total - 4);
        }
    }

    return {SniParseStatus::NeedMoreData, {}};
}

bool match_sni_pattern(std::string_view pattern, std::string_view hostname) noexcept {
    if (pattern == "*") {
        return true;
    }
    if (pattern.empty() || hostname.empty()) {
        return false;
    }
    if (pattern.size() > 2 && pattern[0] == '*' && pattern[1] == '.') {
        const std::string_view suffix = pattern.substr(1);  // ".example.com"
        if (hostname.size() <= suffix.size()) {
            return false;
        }
        return iequals(hostname.substr(hostname.size() - suffix.size()), suffix);
    }
    return iequals(pattern, hostname);
}

}  // namespace l4lb
