#include "test_harness.hpp"

#include "l4lb/balancer.hpp"
#include "l4lb/cidr.hpp"
#include "l4lb/config.hpp"
#include "l4lb/metrics.hpp"
#include "l4lb/proxy_proto.hpp"
#include "l4lb/types.hpp"
#include "l4lb/upstream.hpp"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace l4lb;
using namespace l4lb_test;

namespace {

std::string find_example_config() {
    const std::vector<std::string> candidates = {
        "config/example.conf",
        "../config/example.conf",
        "/home/antigravity/l4lb/config/example.conf",
    };
    for (const auto& path : candidates) {
        if (std::filesystem::exists(path)) {
            return path;
        }
    }
    return "config/example.conf";
}

ServerEntry make_server(const std::string& host,
                        uint16_t port,
                        uint32_t weight = 1,
                        uint32_t max_conns = 0,
                        uint32_t max_fails = 3,
                        Milliseconds fail_timeout = Milliseconds(10000),
                        bool backup = false,
                        bool down = false) {
    ServerEntry entry;
    entry.endpoint = Endpoint{host, port};
    entry.weight = weight;
    entry.max_conns = max_conns;
    entry.max_fails = max_fails;
    entry.fail_timeout = fail_timeout;
    entry.backup = backup;
    entry.down = down;
    return entry;
}

}  // namespace

// ---------------------------------------------------------------------------
// Types, duration, and size parsing
// ---------------------------------------------------------------------------
TEST(unit_types_ip_and_endpoint) {
    auto v4 = IpAddress::parse("192.168.1.42");
    ASSERT_TRUE(v4.has_value());
    ASSERT_TRUE(v4->is_ipv4());
    ASSERT_FALSE(v4->is_ipv6());
    ASSERT_EQ(v4->to_string(), std::string("192.168.1.42"));

    auto v6 = IpAddress::parse("2001:db8::1");
    ASSERT_TRUE(v6.has_value());
    ASSERT_TRUE(v6->is_ipv6());
    ASSERT_FALSE(v6->is_ipv4());
    ASSERT_EQ(v6->to_string(), std::string("2001:db8::1"));

    ASSERT_FALSE(IpAddress::parse("999.1.1.1").has_value());
    ASSERT_FALSE(IpAddress::parse("not-an-ip").has_value());

    auto ep1 = Endpoint::parse("127.0.0.1:8080");
    ASSERT_TRUE(ep1.ok());
    ASSERT_EQ(ep1.value().host, std::string("127.0.0.1"));
    ASSERT_EQ(ep1.value().port, static_cast<uint16_t>(8080));
    ASSERT_EQ(ep1.value().to_string(), std::string("127.0.0.1:8080"));

    auto ep2 = Endpoint::parse("[::1]:8443");
    ASSERT_TRUE(ep2.ok());
    ASSERT_EQ(ep2.value().host, std::string("::1"));
    ASSERT_EQ(ep2.value().port, static_cast<uint16_t>(8443));
    ASSERT_EQ(ep2.value().to_string(), std::string("[::1]:8443"));

    auto ep3 = Endpoint::parse(":9000");
    ASSERT_TRUE(ep3.ok());
    ASSERT_EQ(ep3.value().host, std::string("0.0.0.0"));
    ASSERT_EQ(ep3.value().port, static_cast<uint16_t>(9000));

    ASSERT_FALSE(Endpoint::parse("no-port").ok());
    ASSERT_FALSE(Endpoint::parse("127.0.0.1:99999").ok());
    ASSERT_FALSE(Endpoint::parse("127.0.0.1:0").ok());
}

TEST(unit_parse_duration_and_size) {
    auto d1 = parse_duration("250ms");
    ASSERT_TRUE(d1.ok());
    ASSERT_EQ(d1.value().count(), 250);

    auto d2 = parse_duration("5s");
    ASSERT_TRUE(d2.ok());
    ASSERT_EQ(d2.value().count(), 5000);

    auto d3 = parse_duration("2m");
    ASSERT_TRUE(d3.ok());
    ASSERT_EQ(d3.value().count(), 120000);

    auto d4 = parse_duration("1h");
    ASSERT_TRUE(d4.ok());
    ASSERT_EQ(d4.value().count(), 3600000);

    auto d5 = parse_duration("10");
    ASSERT_TRUE(d5.ok());
    ASSERT_EQ(d5.value().count(), 10000);

    ASSERT_FALSE(parse_duration("").ok());
    ASSERT_FALSE(parse_duration("10x").ok());
    ASSERT_FALSE(parse_duration("abc").ok());

    auto s1 = parse_size("65536");
    ASSERT_TRUE(s1.ok());
    ASSERT_EQ(s1.value(), static_cast<std::size_t>(65536));

    auto s2 = parse_size("16k");
    ASSERT_TRUE(s2.ok());
    ASSERT_EQ(s2.value(), static_cast<std::size_t>(16 * 1024));

    auto s3 = parse_size("2m");
    ASSERT_TRUE(s3.ok());
    ASSERT_EQ(s3.value(), static_cast<std::size_t>(2 * 1024 * 1024));

    ASSERT_FALSE(parse_size("").ok());
    ASSERT_FALSE(parse_size("4z").ok());
}

// ---------------------------------------------------------------------------
// ConfigParser
// ---------------------------------------------------------------------------
TEST(unit_config_parse_example_file) {
    const std::string path = find_example_config();
    auto res = ConfigParser::parse_file(path);
    ASSERT_TRUE(res.ok());

    const Config& cfg = res.value();
    ASSERT_EQ(cfg.global.worker_processes, static_cast<uint32_t>(4));
    ASSERT_EQ(static_cast<int>(cfg.global.log_level), static_cast<int>(LogLevel::Info));
    ASSERT_FALSE(cfg.global.log_json);
    ASSERT_TRUE(cfg.global.admin_listen.has_value());
    ASSERT_EQ(cfg.global.admin_listen->host, std::string("127.0.0.1"));
    ASSERT_EQ(cfg.global.admin_listen->port, static_cast<uint16_t>(9090));
    ASSERT_EQ(cfg.global.max_connections, static_cast<uint32_t>(65536));

    ASSERT_EQ(cfg.upstreams.size(), static_cast<std::size_t>(5));
    const UpstreamConfig* app = cfg.find_upstream("app_backend");
    ASSERT_TRUE(app != nullptr);
    ASSERT_EQ(static_cast<int>(app->algorithm), static_cast<int>(LbAlgorithm::LeastConn));
    ASSERT_EQ(app->servers.size(), static_cast<std::size_t>(3));
    ASSERT_EQ(app->servers[0].weight, static_cast<uint32_t>(3));
    ASSERT_EQ(app->servers[0].max_conns, static_cast<uint32_t>(500));
    ASSERT_EQ(app->servers[0].max_fails, static_cast<uint32_t>(3));
    ASSERT_EQ(app->servers[0].fail_timeout.count(), 10000);
    ASSERT_FALSE(app->servers[0].backup);
    ASSERT_TRUE(app->servers[2].backup);

    ASSERT_TRUE(app->health_check.enabled);
    ASSERT_EQ(app->health_check.interval.count(), 5000);
    ASSERT_EQ(app->health_check.timeout.count(), 2000);
    ASSERT_EQ(app->health_check.rise, static_cast<uint32_t>(2));
    ASSERT_EQ(app->health_check.fall, static_cast<uint32_t>(3));
    ASSERT_EQ(app->health_check.send, std::string("PING\r\n"));
    ASSERT_EQ(app->health_check.expect, std::string("PONG"));

    const UpstreamConfig* tls_web = cfg.find_upstream("tls_web");
    ASSERT_TRUE(tls_web != nullptr);
    ASSERT_EQ(static_cast<int>(tls_web->algorithm),
              static_cast<int>(LbAlgorithm::ConsistentHash));
    ASSERT_EQ(tls_web->virtual_nodes, static_cast<uint32_t>(150));
    ASSERT_TRUE(tls_web->servers[2].down);

    ASSERT_EQ(cfg.listeners.size(), static_cast<std::size_t>(3));

    const ListenerConfig& l0 = cfg.listeners[0];
    ASSERT_EQ(l0.name, std::string("app_tcp"));
    ASSERT_EQ(l0.listen.port, static_cast<uint16_t>(8000));
    ASSERT_EQ(static_cast<int>(l0.protocol), static_cast<int>(Protocol::TCP));
    ASSERT_TRUE(l0.proxy_protocol);
    ASSERT_EQ(l0.proxy_connect_timeout.count(), 3000);
    ASSERT_EQ(l0.proxy_timeout.count(), 60000);
    ASSERT_EQ(l0.buffer_size, static_cast<std::size_t>(32 * 1024));
    ASSERT_EQ(l0.acl_rules.size(), static_cast<std::size_t>(4));
    ASSERT_EQ(l0.limits.max_conns_per_ip, static_cast<uint32_t>(100));

    const ListenerConfig& l1 = cfg.listeners[1];
    ASSERT_EQ(l1.name, std::string("tls_passthrough"));
    ASSERT_TRUE(l1.ssl_preread);
    ASSERT_EQ(l1.sni_routes.size(), static_cast<std::size_t>(2));
    ASSERT_EQ(l1.sni_routes[0].pattern, std::string("api.example.com"));
    ASSERT_EQ(l1.sni_routes[0].upstream, std::string("tls_api"));
    ASSERT_EQ(l1.sni_routes[1].pattern, std::string("*.example.com"));
    ASSERT_EQ(l1.sni_routes[1].upstream, std::string("tls_web"));
    ASSERT_EQ(l1.proxy_pass, std::string("tls_default"));

    const ListenerConfig& l2 = cfg.listeners[2];
    ASSERT_EQ(l2.name, std::string("dns_udp"));
    ASSERT_EQ(static_cast<int>(l2.protocol), static_cast<int>(Protocol::UDP));
    ASSERT_EQ(l2.listen.port, static_cast<uint16_t>(5353));
    ASSERT_EQ(l2.buffer_size, static_cast<std::size_t>(4 * 1024));

    ASSERT_TRUE(ConfigParser::validate(cfg).ok());
}

TEST(unit_config_syntax_errors) {
    // Missing semicolon
    auto r1 = ConfigParser::parse_string("worker_processes 2\n");
    ASSERT_FALSE(r1.ok());

    // Unclosed brace
    auto r2 = ConfigParser::parse_string("stream { upstream a { server 127.0.0.1:8080; }");
    ASSERT_FALSE(r2.ok());

    // Unknown directive
    auto r3 = ConfigParser::parse_string("foobar 123;");
    ASSERT_FALSE(r3.ok());

    // Bad duration
    auto r4 = ConfigParser::parse_string(R"(
        stream {
            upstream u { server 127.0.0.1:8080 fail_timeout=notaduration; }
            server { listen 127.0.0.1:9000; proxy_pass u; }
        }
    )");
    ASSERT_FALSE(r4.ok());

    // Bad CIDR in ACL
    auto r5 = ConfigParser::parse_string(R"(
        stream {
            upstream u { server 127.0.0.1:8080; }
            server { listen 127.0.0.1:9000; proxy_pass u; allow 999.999.999.999/8; }
        }
    )");
    ASSERT_FALSE(r5.ok());
}

TEST(unit_config_validation_errors) {
    // Missing referenced upstream
    auto r1 = ConfigParser::parse_string(R"(
        stream {
            server { listen 127.0.0.1:9000; proxy_pass does_not_exist; }
        }
    )");
    ASSERT_TRUE(r1.ok());
    ASSERT_FALSE(ConfigParser::validate(r1.value()).ok());

    // Duplicate upstream name
    auto r2 = ConfigParser::parse_string(R"(
        stream {
            upstream dup { server 127.0.0.1:8080; }
            upstream dup { server 127.0.0.1:8081; }
            server { listen 127.0.0.1:9000; proxy_pass dup; }
        }
    )");
    ASSERT_TRUE(r2.ok());
    ASSERT_FALSE(ConfigParser::validate(r2.value()).ok());

    // SNI route referencing unknown upstream
    auto r3 = ConfigParser::parse_string(R"(
        stream {
            upstream ok_pool { server 127.0.0.1:8080; }
            server {
                listen 127.0.0.1:9443;
                ssl_preread on;
                sni_route api.example.com missing_pool;
                proxy_pass ok_pool;
            }
        }
    )");
    ASSERT_TRUE(r3.ok());
    ASSERT_FALSE(ConfigParser::validate(r3.value()).ok());

    // Empty upstream server list
    auto r4 = ConfigParser::parse_string(R"(
        stream {
            upstream empty_pool {}
            server { listen 127.0.0.1:9000; proxy_pass empty_pool; }
        }
    )");
    ASSERT_TRUE(r4.ok());
    ASSERT_FALSE(ConfigParser::validate(r4.value()).ok());
}

// ---------------------------------------------------------------------------
// CIDR ACL & ConnectionLimiter
// ---------------------------------------------------------------------------
TEST(unit_cidr_ipv4_and_ipv6) {
    auto r_v4 = parse_cidr(CidrRule::Action::Allow, "10.20.0.0/16");
    ASSERT_TRUE(r_v4.ok());
    ASSERT_TRUE(cidr_matches(r_v4.value(), *IpAddress::parse("10.20.1.5")));
    ASSERT_TRUE(cidr_matches(r_v4.value(), *IpAddress::parse("10.20.255.254")));
    ASSERT_FALSE(cidr_matches(r_v4.value(), *IpAddress::parse("10.21.0.1")));
    ASSERT_FALSE(cidr_matches(r_v4.value(), *IpAddress::parse("::1")));

    auto r_v4_exact = parse_cidr(CidrRule::Action::Deny, "192.168.1.5");
    ASSERT_TRUE(r_v4_exact.ok());
    ASSERT_TRUE(cidr_matches(r_v4_exact.value(), *IpAddress::parse("192.168.1.5")));
    ASSERT_FALSE(cidr_matches(r_v4_exact.value(), *IpAddress::parse("192.168.1.6")));

    auto r_v6 = parse_cidr(CidrRule::Action::Allow, "2001:db8::/32");
    ASSERT_TRUE(r_v6.ok());
    ASSERT_TRUE(cidr_matches(r_v6.value(), *IpAddress::parse("2001:db8::1")));
    ASSERT_TRUE(cidr_matches(r_v6.value(), *IpAddress::parse("2001:db8:abcd::42")));
    ASSERT_FALSE(cidr_matches(r_v6.value(), *IpAddress::parse("2001:db9::1")));
    ASSERT_FALSE(cidr_matches(r_v6.value(), *IpAddress::parse("10.0.0.1")));

    auto r_v6_loop = parse_cidr(CidrRule::Action::Allow, "::1/128");
    ASSERT_TRUE(r_v6_loop.ok());
    ASSERT_TRUE(cidr_matches(r_v6_loop.value(), *IpAddress::parse("::1")));
    ASSERT_FALSE(cidr_matches(r_v6_loop.value(), *IpAddress::parse("::2")));

    auto r_all = parse_cidr(CidrRule::Action::Deny, "all");
    ASSERT_TRUE(r_all.ok());
    ASSERT_TRUE(cidr_matches(r_all.value(), *IpAddress::parse("1.2.3.4")));
    ASSERT_TRUE(cidr_matches(r_all.value(), *IpAddress::parse("fe80::1")));

    ASSERT_FALSE(parse_cidr(CidrRule::Action::Allow, "10.0.0.0/33").ok());
    ASSERT_FALSE(parse_cidr(CidrRule::Action::Allow, "::1/129").ok());
}

TEST(unit_acl_evaluator_first_match_and_default) {
    // Empty ACL allows by default
    AclEvaluator empty_acl;
    ASSERT_TRUE(empty_acl.empty());
    ASSERT_TRUE(empty_acl.is_allowed(*IpAddress::parse("8.8.8.8")));

    // First-match-wins: deny specific host, allow subnet, deny all
    std::vector<CidrRule> rules;
    rules.push_back(parse_cidr(CidrRule::Action::Deny, "10.0.0.99/32").value());
    rules.push_back(parse_cidr(CidrRule::Action::Allow, "10.0.0.0/8").value());
    rules.push_back(parse_cidr(CidrRule::Action::Allow, "2001:db8::/32").value());
    rules.push_back(parse_cidr(CidrRule::Action::Deny, "all").value());

    AclEvaluator acl(std::move(rules));
    ASSERT_FALSE(acl.is_allowed(*IpAddress::parse("10.0.0.99")));
    ASSERT_TRUE(acl.is_allowed(*IpAddress::parse("10.0.0.100")));
    ASSERT_TRUE(acl.is_allowed(*IpAddress::parse("2001:db8::cafe")));
    ASSERT_FALSE(acl.is_allowed(*IpAddress::parse("192.168.1.1")));
    ASSERT_FALSE(acl.is_allowed(*IpAddress::parse("::1")));
}

TEST(unit_connection_limiter) {
    const IpAddress ip1 = *IpAddress::parse("127.0.0.1");
    const IpAddress ip2 = *IpAddress::parse("127.0.0.2");

    // 0 = unlimited
    ConnectionLimiter unlimited(0);
    ASSERT_TRUE(unlimited.try_acquire(ip1));
    ASSERT_TRUE(unlimited.try_acquire(ip1));
    ASSERT_TRUE(unlimited.try_acquire(ip1));

    ConnectionLimiter lim(2);
    ASSERT_TRUE(lim.try_acquire(ip1));
    ASSERT_EQ(lim.current(ip1), static_cast<uint32_t>(1));
    ASSERT_TRUE(lim.try_acquire(ip1));
    ASSERT_EQ(lim.current(ip1), static_cast<uint32_t>(2));
    ASSERT_FALSE(lim.try_acquire(ip1));

    // Other IP is independent
    ASSERT_TRUE(lim.try_acquire(ip2));
    ASSERT_EQ(lim.current(ip2), static_cast<uint32_t>(1));

    lim.release(ip1);
    ASSERT_EQ(lim.current(ip1), static_cast<uint32_t>(1));
    ASSERT_TRUE(lim.try_acquire(ip1));

    // RAII Guard test
    {
        ConnectionLimiter::Guard g(&lim, ip2);
        ASSERT_TRUE(static_cast<bool>(g));
        ConnectionLimiter::Guard moved(std::move(g));
        ASSERT_FALSE(static_cast<bool>(g));
        ASSERT_TRUE(static_cast<bool>(moved));
    }
    ASSERT_EQ(lim.current(ip2), static_cast<uint32_t>(0));
}

// ---------------------------------------------------------------------------
// PROXY protocol v1 & TLS ClientHello SNI parser
// ---------------------------------------------------------------------------
TEST(unit_proxy_protocol_v1) {
    // TCP4 build + parse
    const std::string hdr4 = ProxyProtocolV1::build_from_endpoints(
        Endpoint{"192.0.2.1", 56324}, Endpoint{"198.51.100.2", 443});
    ASSERT_EQ(hdr4, std::string("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n"));

    std::size_t consumed = 0;
    bool need_more = false;
    const std::string payload4 = hdr4 + "GET / HTTP/1.1\r\n";
    auto p4 = ProxyProtocolV1::parse(payload4.data(), payload4.size(), consumed, need_more);
    ASSERT_TRUE(p4.has_value());
    ASSERT_EQ(static_cast<int>(p4->family), static_cast<int>(ProxyProtocolV1::Family::TCP4));
    ASSERT_EQ(p4->src_ip.to_string(), std::string("192.0.2.1"));
    ASSERT_EQ(p4->dst_ip.to_string(), std::string("198.51.100.2"));
    ASSERT_EQ(p4->src_port, static_cast<uint16_t>(56324));
    ASSERT_EQ(p4->dst_port, static_cast<uint16_t>(443));
    ASSERT_EQ(consumed, hdr4.size());

    // TCP6 build + parse
    const std::string hdr6 = ProxyProtocolV1::build_from_endpoints(
        Endpoint{"2001:db8::1", 12345}, Endpoint{"2001:db8::2", 8443});
    ASSERT_EQ(hdr6, std::string("PROXY TCP6 2001:db8::1 2001:db8::2 12345 8443\r\n"));

    auto p6 = ProxyProtocolV1::parse(hdr6.data(), hdr6.size(), consumed, need_more);
    ASSERT_TRUE(p6.has_value());
    ASSERT_EQ(static_cast<int>(p6->family), static_cast<int>(ProxyProtocolV1::Family::TCP6));
    ASSERT_EQ(p6->src_ip.to_string(), std::string("2001:db8::1"));
    ASSERT_EQ(p6->dst_ip.to_string(), std::string("2001:db8::2"));
    ASSERT_EQ(p6->src_port, static_cast<uint16_t>(12345));
    ASSERT_EQ(p6->dst_port, static_cast<uint16_t>(8443));
    ASSERT_EQ(consumed, hdr6.size());

    // UNKNOWN (mismatched families)
    const std::string hdr_unk = ProxyProtocolV1::build_from_endpoints(
        Endpoint{"127.0.0.1", 1000}, Endpoint{"::1", 2000});
    ASSERT_EQ(hdr_unk, std::string("PROXY UNKNOWN\r\n"));

    auto punk = ProxyProtocolV1::parse(hdr_unk.data(), hdr_unk.size(), consumed, need_more);
    ASSERT_TRUE(punk.has_value());
    ASSERT_EQ(static_cast<int>(punk->family), static_cast<int>(ProxyProtocolV1::Family::Unknown));
    ASSERT_EQ(consumed, hdr_unk.size());

    // Incomplete header
    const std::string partial = "PROXY TCP4 127.0.0.1 127.0.0.1 1234 56";
    auto p_inc = ProxyProtocolV1::parse(partial.data(), partial.size(), consumed, need_more);
    ASSERT_FALSE(p_inc.has_value());
    ASSERT_TRUE(need_more);

    // Malformed header
    const std::string bad = "NOTPROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n";
    auto p_bad = ProxyProtocolV1::parse(bad.data(), bad.size(), consumed, need_more);
    ASSERT_FALSE(p_bad.has_value());
    ASSERT_FALSE(need_more);
}

TEST(unit_tls_client_hello_sni_parser) {
    const auto hello = build_tls_client_hello("api.example.com");
    auto res = parse_tls_client_hello_sni(hello.data(), hello.size());
    ASSERT_EQ(static_cast<int>(res.status), static_cast<int>(SniParseStatus::Ok));
    ASSERT_EQ(res.server_name, std::string("api.example.com"));

    // Fragmented / incomplete records must return NeedMoreData
    for (std::size_t cut : {std::size_t{1}, std::size_t{3}, std::size_t{5}, std::size_t{10},
                            hello.size() / 2, hello.size() - 1}) {
        auto partial = parse_tls_client_hello_sni(hello.data(), cut);
        ASSERT_EQ(static_cast<int>(partial.status),
                  static_cast<int>(SniParseStatus::NeedMoreData));
    }

    // Valid ClientHello without SNI extension
    const auto no_sni = build_tls_client_hello("");
    auto r_no_sni = parse_tls_client_hello_sni(no_sni.data(), no_sni.size());
    ASSERT_EQ(static_cast<int>(r_no_sni.status), static_cast<int>(SniParseStatus::NoSni));

    // Non-TLS plaintext bytes
    const std::string http_req = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    auto r_http = parse_tls_client_hello_sni(
        reinterpret_cast<const uint8_t*>(http_req.data()), http_req.size());
    ASSERT_EQ(static_cast<int>(r_http.status), static_cast<int>(SniParseStatus::NotTls));

    // Pattern matching
    ASSERT_TRUE(match_sni_pattern("api.example.com", "api.example.com"));
    ASSERT_TRUE(match_sni_pattern("api.example.com", "API.EXAMPLE.COM"));
    ASSERT_FALSE(match_sni_pattern("api.example.com", "web.example.com"));
    ASSERT_TRUE(match_sni_pattern("*.example.com", "web.example.com"));
    ASSERT_TRUE(match_sni_pattern("*.example.com", "sub.web.example.com"));
    ASSERT_FALSE(match_sni_pattern("*.example.com", "example.com"));
    ASSERT_FALSE(match_sni_pattern("*.example.com", "badexample.com"));
    ASSERT_TRUE(match_sni_pattern("*", "anything.org"));
}

// ---------------------------------------------------------------------------
// UpstreamPool & LoadBalancer strategies
// ---------------------------------------------------------------------------
TEST(unit_balancer_weighted_round_robin) {
    UpstreamConfig cfg;
    cfg.name = "wrr";
    cfg.algorithm = LbAlgorithm::RoundRobin;
    cfg.servers.push_back(make_server("127.0.0.1", 10001, 3));
    cfg.servers.push_back(make_server("127.0.0.1", 10002, 2));
    cfg.servers.push_back(make_server("127.0.0.1", 10003, 1));

    UpstreamPool pool(cfg);
    auto lb = create_load_balancer(pool);
    ASSERT_EQ(static_cast<int>(lb->algorithm()), static_cast<int>(LbAlgorithm::RoundRobin));

    std::unordered_map<uint16_t, int> counts;
    SelectContext ctx;
    for (int i = 0; i < 60; ++i) {
        auto b = lb->select(pool, ctx);
        ASSERT_TRUE(b != nullptr);
        counts[b->endpoint.port]++;
    }
    ASSERT_EQ(counts[10001], 30);
    ASSERT_EQ(counts[10002], 20);
    ASSERT_EQ(counts[10003], 10);
}

TEST(unit_balancer_least_conn) {
    UpstreamConfig cfg;
    cfg.name = "lc";
    cfg.algorithm = LbAlgorithm::LeastConn;
    cfg.servers.push_back(make_server("127.0.0.1", 10001, 1));
    cfg.servers.push_back(make_server("127.0.0.1", 10002, 1));
    cfg.servers.push_back(make_server("127.0.0.1", 10003, 1));

    UpstreamPool pool(cfg);
    pool.backends()[0]->active_conns.store(5);
    pool.backends()[1]->active_conns.store(1);
    pool.backends()[2]->active_conns.store(9);

    auto lb = create_load_balancer(pool);
    auto chosen = lb->select(pool, SelectContext{});
    ASSERT_TRUE(chosen != nullptr);
    ASSERT_EQ(chosen->endpoint.port, static_cast<uint16_t>(10002));
}

TEST(unit_balancer_ip_hash_and_random_two) {
    UpstreamConfig cfg;
    cfg.name = "ih";
    cfg.algorithm = LbAlgorithm::IpHash;
    for (uint16_t p = 10001; p <= 10004; ++p) {
        cfg.servers.push_back(make_server("127.0.0.1", p, 1));
    }

    UpstreamPool pool(cfg);
    auto lb = create_load_balancer(pool);

    SelectContext ctx;
    ctx.client_ip = *IpAddress::parse("203.0.113.7");
    auto first = lb->select(pool, ctx);
    ASSERT_TRUE(first != nullptr);
    for (int i = 0; i < 20; ++i) {
        auto again = lb->select(pool, ctx);
        ASSERT_TRUE(again != nullptr);
        ASSERT_EQ(again->endpoint.port, first->endpoint.port);
    }

    // RandomTwo returns valid available backends
    UpstreamConfig p2c_cfg = cfg;
    p2c_cfg.algorithm = LbAlgorithm::RandomTwo;
    UpstreamPool p2c_pool(p2c_cfg);
    auto p2c_lb = create_load_balancer(p2c_pool);
    for (int i = 0; i < 30; ++i) {
        auto b = p2c_lb->select(p2c_pool, SelectContext{});
        ASSERT_TRUE(b != nullptr);
        ASSERT_GE(b->endpoint.port, static_cast<uint16_t>(10001));
        ASSERT_LE(b->endpoint.port, static_cast<uint16_t>(10004));
    }
}

TEST(unit_balancer_consistent_hash_stability_and_distribution) {
    UpstreamConfig cfg1;
    cfg1.name = "ch";
    cfg1.algorithm = LbAlgorithm::ConsistentHash;
    cfg1.virtual_nodes = 150;
    for (uint16_t p = 10001; p <= 10004; ++p) {
        cfg1.servers.push_back(make_server("127.0.0.1", p, 1));
    }
    UpstreamPool pool1(cfg1);
    auto lb1 = create_load_balancer(pool1);

    // Build pool2 with one additional backend
    UpstreamConfig cfg2 = cfg1;
    cfg2.servers.push_back(make_server("127.0.0.1", 10005, 1));
    UpstreamPool pool2(cfg2);
    auto lb2 = create_load_balancer(pool2);

    constexpr int kKeys = 1000;
    int unchanged = 0;
    std::unordered_map<uint16_t, int> dist;
    for (int i = 0; i < kKeys; ++i) {
        const std::string key = "client-" + std::to_string(i);
        SelectContext ctx;
        ctx.hash_key = key;
        auto b1 = lb1->select(pool1, ctx);
        auto b2 = lb2->select(pool2, ctx);
        ASSERT_TRUE(b1 != nullptr);
        ASSERT_TRUE(b2 != nullptr);
        dist[b1->endpoint.port]++;
        if (b1->endpoint.port == b2->endpoint.port) {
            ++unchanged;
        }
    }

    // All 4 original backends should receive meaningful traffic
    ASSERT_EQ(dist.size(), static_cast<std::size_t>(4));
    for (const auto& [port, count] : dist) {
        ASSERT_GT(count, 100);
    }

    // Ideal consistent hashing keeps ~80% of keys mapped to the same backend
    // when going from 4 -> 5 nodes; assert well above naive modulo (~20%).
    ASSERT_GT(unchanged, 550);
}

TEST(unit_upstream_backup_max_conns_and_passive_fail) {
    UpstreamConfig cfg;
    cfg.name = "resilience";
    cfg.algorithm = LbAlgorithm::RoundRobin;
    cfg.servers.push_back(make_server("127.0.0.1", 10001, 1, /*max_conns=*/2,
                                      /*max_fails=*/2, Milliseconds(200), /*backup=*/false));
    cfg.servers.push_back(make_server("127.0.0.1", 10002, 1, /*max_conns=*/0,
                                      /*max_fails=*/2, Milliseconds(200), /*backup=*/true));

    UpstreamPool pool(cfg);
    auto lb = create_load_balancer(pool);
    auto primary = pool.backends()[0];
    auto backup = pool.backends()[1];

    const TimePoint t0 = SteadyClock::now();
    SelectContext ctx;
    ctx.now = t0;

    // While primary is healthy and under max_conns, backup is not selected
    for (int i = 0; i < 5; ++i) {
        auto b = lb->select(pool, ctx);
        ASSERT_TRUE(b != nullptr);
        ASSERT_EQ(b->endpoint.port, primary->endpoint.port);
    }

    // Hit max_conns on primary -> backup takes over
    primary->active_conns.store(2);
    auto b_full = lb->select(pool, ctx);
    ASSERT_TRUE(b_full != nullptr);
    ASSERT_EQ(b_full->endpoint.port, backup->endpoint.port);
    primary->active_conns.store(0);

    // Passive max_fails=2 trips primary DOWN for fail_timeout=200ms
    primary->record_failure(t0);
    ASSERT_TRUE(primary->is_available(t0));  // 1 fail < max_fails(2)
    primary->record_failure(t0);
    ASSERT_FALSE(primary->is_available(t0 + Milliseconds(50)));

    ctx.now = t0 + Milliseconds(50);
    auto b_failover = lb->select(pool, ctx);
    ASSERT_TRUE(b_failover != nullptr);
    ASSERT_EQ(b_failover->endpoint.port, backup->endpoint.port);

    // After fail_timeout elapses, primary is eligible for recovery probing
    ASSERT_TRUE(primary->is_available(t0 + Milliseconds(250)));
    primary->record_success();
    ASSERT_EQ(primary->consecutive_fails.load(), static_cast<uint32_t>(0));

    // Active health check thresholds (rise=2, fall=3)
    primary->apply_active_check_result(false, 2, 3);
    primary->apply_active_check_result(false, 2, 3);
    ASSERT_TRUE(primary->active_healthy.load());
    primary->apply_active_check_result(false, 2, 3);
    ASSERT_FALSE(primary->active_healthy.load());
    ASSERT_EQ(static_cast<int>(primary->health()), static_cast<int>(BackendHealth::Down));

    primary->apply_active_check_result(true, 2, 3);
    ASSERT_FALSE(primary->active_healthy.load());
    primary->apply_active_check_result(true, 2, 3);
    ASSERT_TRUE(primary->active_healthy.load());
    ASSERT_EQ(static_cast<int>(primary->health()), static_cast<int>(BackendHealth::Up));

    // JSON formatting sanity
    const std::string json = pool.to_json();
    ASSERT_CONTAINS(json, "resilience");
    ASSERT_CONTAINS(json, "127.0.0.1:10001");
}

// ---------------------------------------------------------------------------
// MetricsRegistry
// ---------------------------------------------------------------------------
TEST(unit_metrics_json_and_prometheus) {
    MetricsRegistry reg;
    reg.reset();
    reg.connections_total.store(42);
    reg.active_connections.store(3);
    reg.bytes_in.store(1024);
    reg.bytes_out.store(2048);
    reg.acl_denied_total.store(5);

    auto lm = reg.get_or_create_listener("app_tcp", Protocol::TCP);
    lm->connections_total.store(42);
    lm->bytes_in.store(1024);
    lm->bytes_out.store(2048);

    auto bm = reg.get_or_create_backend("app_backend", "127.0.0.1:8080");
    bm->connections_total.store(40);
    bm->healthy.store(1);

    ASSERT_GE(reg.uptime_seconds(), 0.0);

    const std::string json = reg.to_json();
    ASSERT_CONTAINS(json, "\"connections_total\"");
    ASSERT_CONTAINS(json, "42");
    ASSERT_CONTAINS(json, "app_tcp");
    ASSERT_CONTAINS(json, "app_backend");
    ASSERT_CONTAINS(json, "127.0.0.1:8080");

    const std::string prom = reg.to_prometheus();
    ASSERT_CONTAINS(prom, "# HELP");
    ASSERT_CONTAINS(prom, "# TYPE");
    ASSERT_CONTAINS(prom, "l4lb_connections_total");
    ASSERT_CONTAINS(prom, "app_tcp");
    ASSERT_CONTAINS(prom, "app_backend");
}

// ---------------------------------------------------------------------------
// Hardening & edge-case unit tests
// ---------------------------------------------------------------------------
TEST(unit_cidr_ipv4_mapped_and_boundaries) {
    // IPv4-mapped IPv6 matching against IPv4 CIDR rules
    auto r_v4_exact = parse_cidr(CidrRule::Action::Allow, "127.0.0.1/32");
    auto r_v4_sub = parse_cidr(CidrRule::Action::Allow, "10.20.0.0/16");
    auto r_v4_zero = parse_cidr(CidrRule::Action::Allow, "0.0.0.0/0");
    auto r_v6_exact = parse_cidr(CidrRule::Action::Allow, "::1/128");
    auto r_v6_zero = parse_cidr(CidrRule::Action::Allow, "::/0");
    ASSERT_TRUE(r_v4_exact.ok() && r_v4_sub.ok() && r_v4_zero.ok());
    ASSERT_TRUE(r_v6_exact.ok() && r_v6_zero.ok());

    auto mapped_loop = IpAddress::parse("::ffff:127.0.0.1");
    auto mapped_priv = IpAddress::parse("::ffff:10.20.30.40");
    auto mapped_other = IpAddress::parse("::ffff:192.0.2.1");
    ASSERT_TRUE(mapped_loop.has_value() && mapped_priv.has_value() && mapped_other.has_value());

    ASSERT_TRUE(cidr_matches(r_v4_exact.value(), *mapped_loop));
    ASSERT_FALSE(cidr_matches(r_v4_exact.value(), *mapped_other));
    ASSERT_TRUE(cidr_matches(r_v4_sub.value(), *mapped_priv));
    ASSERT_FALSE(cidr_matches(r_v4_sub.value(), *mapped_loop));
    ASSERT_TRUE(cidr_matches(r_v4_zero.value(), *mapped_other));

    // /0 and /32 / /128 boundary checks
    ASSERT_TRUE(cidr_matches(r_v4_zero.value(), *IpAddress::parse("203.0.113.99")));
    ASSERT_TRUE(cidr_matches(r_v6_zero.value(), *IpAddress::parse("fe80::1")));
    ASSERT_TRUE(cidr_matches(r_v6_exact.value(), *IpAddress::parse("::1")));
    ASSERT_FALSE(cidr_matches(r_v6_exact.value(), *IpAddress::parse("::2")));

    // First-match ACL with IPv4 deny rule must block ::ffff:127.0.0.1
    std::vector<CidrRule> rules;
    rules.push_back(parse_cidr(CidrRule::Action::Deny, "127.0.0.1/32").value());
    rules.push_back(parse_cidr(CidrRule::Action::Allow, "all").value());
    AclEvaluator acl(std::move(rules));
    ASSERT_FALSE(acl.is_allowed(*mapped_loop));
    ASSERT_TRUE(acl.is_allowed(*mapped_other));
}

TEST(unit_connection_limiter_multithreaded_stress) {
    constexpr uint32_t kCap = 5;
    constexpr int kThreads = 8;
    constexpr int kIters = 1000;

    ConnectionLimiter lim(kCap);
    const IpAddress shared_ip = *IpAddress::parse("10.0.0.1");
    const IpAddress other_ip = *IpAddress::parse("10.0.0.2");

    std::atomic<uint32_t> inflight{0};
    std::atomic<uint32_t> max_seen{0};
    std::atomic<uint64_t> acquired_total{0};

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            const IpAddress& ip = (t % 2 == 0) ? shared_ip : other_ip;
            if (t % 2 == 0) {
                for (int i = 0; i < kIters; ++i) {
                    if (lim.try_acquire(ip)) {
                        const uint32_t cur = inflight.fetch_add(1, std::memory_order_acq_rel) + 1;
                        uint32_t prev = max_seen.load(std::memory_order_relaxed);
                        while (cur > prev &&
                               !max_seen.compare_exchange_weak(prev, cur, std::memory_order_relaxed)) {
                        }
                        acquired_total.fetch_add(1, std::memory_order_relaxed);
                        std::this_thread::yield();
                        inflight.fetch_sub(1, std::memory_order_acq_rel);
                        lim.release(ip);
                    }
                }
            } else {
                for (int i = 0; i < kIters; ++i) {
                    if (lim.try_acquire(ip)) {
                        ConnectionLimiter::Guard g(&lim, ip);
                        std::this_thread::yield();
                    }
                }
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    ASSERT_GT(acquired_total.load(), static_cast<uint64_t>(0));
    ASSERT_LE(max_seen.load(), kCap);
    ASSERT_EQ(lim.current(shared_ip), static_cast<uint32_t>(0));
    ASSERT_EQ(lim.current(other_ip), static_cast<uint32_t>(0));

    // Mismatched extra release must not underflow
    lim.release(shared_ip);
    ASSERT_EQ(lim.current(shared_ip), static_cast<uint32_t>(0));
    ASSERT_TRUE(lim.try_acquire(shared_ip));
    ASSERT_EQ(lim.current(shared_ip), static_cast<uint32_t>(1));
    lim.release(shared_ip);
}

TEST(unit_proxy_protocol_v1_boundaries) {
    std::size_t consumed = 0;
    bool need_more = false;

    // 107 bytes (longest valid IPv6 header including CRLF):
    // "PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n"
    const std::string max_v6 =
        "PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff "
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
    ASSERT_EQ(max_v6.size(), static_cast<std::size_t>(104));
    ASSERT_LE(max_v6.size(), static_cast<std::size_t>(107));
    auto p_max = ProxyProtocolV1::parse(max_v6.data(), max_v6.size(), consumed, need_more);
    ASSERT_TRUE(p_max.has_value());
    ASSERT_EQ(consumed, max_v6.size());
    ASSERT_EQ(p_max->src_port, static_cast<uint16_t>(65535));
    ASSERT_EQ(p_max->dst_port, static_cast<uint16_t>(65535));

    // 108+ bytes without CRLF -> malformed (need_more = false)
    const std::string too_long(108, 'A');
    auto p_long = ProxyProtocolV1::parse(too_long.data(), too_long.size(), consumed, need_more);
    ASSERT_FALSE(p_long.has_value());
    ASSERT_FALSE(need_more);

    // 108 bytes ending in CRLF -> exceeds 107-byte valid header ceiling or rejected
    const std::string missing_crlf = "PROXY TCP4 1.2.3.4 5.6.7.8 1234 80\n";
    auto p_lf = ProxyProtocolV1::parse(missing_crlf.data(), missing_crlf.size(), consumed, need_more);
    ASSERT_FALSE(p_lf.has_value());

    // Port 0 and port 65536 must be rejected
    const std::string port_zero = "PROXY TCP4 1.2.3.4 5.6.7.8 0 80\r\n";
    auto p_p0 = ProxyProtocolV1::parse(port_zero.data(), port_zero.size(), consumed, need_more);
    ASSERT_FALSE(p_p0.has_value());
    ASSERT_FALSE(need_more);

    const std::string port_high = "PROXY TCP4 1.2.3.4 5.6.7.8 1234 65536\r\n";
    auto p_ph = ProxyProtocolV1::parse(port_high.data(), port_high.size(), consumed, need_more);
    ASSERT_FALSE(p_ph.has_value());
    ASSERT_FALSE(need_more);

    // Trailing application bytes preserved after CRLF
    const std::string hdr = "PROXY TCP4 10.0.0.1 10.0.0.2 50000 443\r\n";
    const std::string combined = hdr + "TLS_BYTES_HERE";
    auto p_trail = ProxyProtocolV1::parse(combined.data(), combined.size(), consumed, need_more);
    ASSERT_TRUE(p_trail.has_value());
    ASSERT_EQ(consumed, hdr.size());
    ASSERT_EQ(combined.substr(consumed), std::string("TLS_BYTES_HERE"));
}

TEST(unit_tls_sni_adversarial) {
    // Overflowing extension length
    auto overflow = build_tls_client_hello("ok.example.com");
    // Locate extensions length (record hdr=5, hs hdr=4, ver=2, random=32, sid_len=1, cs=4, comp=2 => 50)
    ASSERT_GT(overflow.size(), static_cast<std::size_t>(55));
    overflow[50] = 0xFF;
    overflow[51] = 0xFF;
    auto r_ov = parse_tls_client_hello_sni(overflow.data(), overflow.size());
    ASSERT_NE(static_cast<int>(r_ov.status), static_cast<int>(SniParseStatus::Ok));

    // Null byte embedded in SNI hostname
    std::string nul_name = "api";
    nul_name.push_back('\0');
    nul_name += ".example.com";
    auto nul_ch = build_tls_client_hello(nul_name);
    auto r_nul = parse_tls_client_hello_sni(nul_ch.data(), nul_ch.size());
    ASSERT_NE(static_cast<int>(r_nul.status), static_cast<int>(SniParseStatus::Ok));

    // Multi-record fragmented ClientHello (split handshake payload across 2 TLS records)
    const auto full = build_tls_client_hello("split.example.com");
    ASSERT_GT(full.size(), static_cast<std::size_t>(30));
    const std::size_t hs_total = full.size() - 5;
    const std::size_t split = hs_total / 2;
    std::vector<uint8_t> multi;
    // Record 1
    multi.push_back(0x16);
    multi.push_back(0x03);
    multi.push_back(0x01);
    multi.push_back(static_cast<uint8_t>((split >> 8) & 0xFF));
    multi.push_back(static_cast<uint8_t>(split & 0xFF));
    multi.insert(multi.end(), full.begin() + 5, full.begin() + 5 + static_cast<std::ptrdiff_t>(split));
    // Record 2
    const std::size_t rem = hs_total - split;
    multi.push_back(0x16);
    multi.push_back(0x03);
    multi.push_back(0x01);
    multi.push_back(static_cast<uint8_t>((rem >> 8) & 0xFF));
    multi.push_back(static_cast<uint8_t>(rem & 0xFF));
    multi.insert(multi.end(), full.begin() + 5 + static_cast<std::ptrdiff_t>(split), full.end());

    auto r_multi = parse_tls_client_hello_sni(multi.data(), multi.size());
    ASSERT_EQ(static_cast<int>(r_multi.status), static_cast<int>(SniParseStatus::Ok));
    ASSERT_EQ(r_multi.server_name, std::string("split.example.com"));

    // Non-TLS garbage bytes
    const uint8_t garbage[] = {0x00, 0x17, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF};
    auto r_garbage = parse_tls_client_hello_sni(garbage, sizeof(garbage));
    ASSERT_EQ(static_cast<int>(r_garbage.status), static_cast<int>(SniParseStatus::NotTls));
}

TEST(unit_balancer_edge_cases) {
    // All backends administratively down -> nullptr across all strategies
    for (LbAlgorithm alg : {LbAlgorithm::RoundRobin, LbAlgorithm::LeastConn,
                            LbAlgorithm::IpHash, LbAlgorithm::ConsistentHash,
                            LbAlgorithm::RandomTwo}) {
        UpstreamConfig cfg;
        cfg.name = "all_down";
        cfg.algorithm = alg;
        cfg.servers.push_back(make_server("127.0.0.1", 10001, 1, 0, 3, Milliseconds(1000), false, true));
        cfg.servers.push_back(make_server("127.0.0.1", 10002, 2, 0, 3, Milliseconds(1000), false, true));
        UpstreamPool pool(cfg);
        auto lb = create_load_balancer(pool);
        ASSERT_TRUE(lb->select(pool, SelectContext{}) == nullptr);
    }

    // weight=0 and huge weight must not crash, divide by zero, or overflow
    {
        UpstreamConfig cfg;
        cfg.name = "weird_weights";
        cfg.algorithm = LbAlgorithm::RoundRobin;
        cfg.servers.push_back(make_server("127.0.0.1", 10001, 0));
        cfg.servers.push_back(make_server("127.0.0.1", 10002, 1000000));
        UpstreamPool pool(cfg);
        auto lb = create_load_balancer(pool);
        for (int i = 0; i < 20; ++i) {
            auto b = lb->select(pool, SelectContext{});
            ASSERT_TRUE(b != nullptr);
        }
    }

    // ConsistentHash churn stability when removing 1 of 5 backends
    UpstreamConfig cfg5;
    cfg5.name = "ch5";
    cfg5.algorithm = LbAlgorithm::ConsistentHash;
    cfg5.virtual_nodes = 150;
    for (uint16_t p = 10001; p <= 10005; ++p) {
        cfg5.servers.push_back(make_server("127.0.0.1", p, 1));
    }
    UpstreamPool pool5(cfg5);
    auto lb5 = create_load_balancer(pool5);

    UpstreamConfig cfg4 = cfg5;
    cfg4.servers.pop_back();
    UpstreamPool pool4(cfg4);
    auto lb4 = create_load_balancer(pool4);

    int unchanged = 0;
    for (int i = 0; i < 1000; ++i) {
        const std::string key = "session-" + std::to_string(i);
        SelectContext ctx;
        ctx.hash_key = key;
        auto b5 = lb5->select(pool5, ctx);
        auto b4 = lb4->select(pool4, ctx);
        ASSERT_TRUE(b5 != nullptr && b4 != nullptr);
        if (b5->endpoint.port == b4->endpoint.port) {
            ++unchanged;
        }
    }
    ASSERT_GT(unchanged, 600);
}

TEST(unit_config_worker_auto_and_duplicate_listener) {
    // worker_processes auto;
    auto r_auto = ConfigParser::parse_string(R"(
        worker_processes auto;
        stream {
            upstream u { server 127.0.0.1:8080; }
            server { listen 127.0.0.1:9000; proxy_pass u; }
        }
    )");
    ASSERT_TRUE(r_auto.ok());
    ASSERT_TRUE(ConfigParser::validate(r_auto.value()).ok());
    // Per config.hpp: 0 = auto (resolved to hardware_concurrency() at runtime)
    ASSERT_EQ(r_auto.value().global.worker_processes, static_cast<uint32_t>(0));

    // Duplicate bind address + port + protocol must fail validation
    auto r_dup = ConfigParser::parse_string(R"(
        stream {
            upstream u { server 127.0.0.1:8080; }
            server { listen 127.0.0.1:9000; proxy_pass u; }
            server { listen 127.0.0.1:9000; proxy_pass u; }
        }
    )");
    ASSERT_TRUE(r_dup.ok());
    ASSERT_FALSE(ConfigParser::validate(r_dup.value()).ok());

    // Same host + port with different protocol (TCP vs UDP) is valid
    auto r_tcp_udp = ConfigParser::parse_string(R"(
        stream {
            upstream u { server 127.0.0.1:8080; }
            server { listen 127.0.0.1:9000; proxy_pass u; }
            server { listen 127.0.0.1:9000 udp; proxy_pass u; }
        }
    )");
    ASSERT_TRUE(r_tcp_udp.ok());
    ASSERT_TRUE(ConfigParser::validate(r_tcp_udp.value()).ok());
}
