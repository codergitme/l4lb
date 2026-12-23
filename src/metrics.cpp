#include "l4lb/metrics.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace l4lb {

namespace {

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string prom_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

const char* healthy_code_to_string(int code) noexcept {
    switch (code) {
        case 1: return "UP";
        case 2: return "DRAINING";
        default: return "DOWN";
    }
}

std::string format_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.3f", v);
    return buf;
}

}  // namespace

MetricsRegistry::MetricsRegistry() : start_time_(SteadyClock::now()) {}

MetricsRegistry& MetricsRegistry::instance() {
    static MetricsRegistry inst;
    return inst;
}

std::shared_ptr<ListenerMetrics> MetricsRegistry::get_or_create_listener(
    const std::string& name, Protocol proto) {
    std::string key;
    key.reserve(name.size() + 4);
    key += name;
    key += '|';
    key += to_string(proto);

    std::lock_guard<std::mutex> lock(mu_);
    auto it = listeners_.find(key);
    if (it != listeners_.end()) {
        return it->second;
    }
    auto m = std::make_shared<ListenerMetrics>();
    m->name = name;
    m->protocol = proto;
    listeners_.emplace(std::move(key), m);
    return m;
}

std::shared_ptr<BackendMetrics> MetricsRegistry::get_or_create_backend(
    const std::string& upstream, const std::string& address) {
    std::string key;
    key.reserve(upstream.size() + address.size() + 1);
    key += upstream;
    key += '|';
    key += address;

    std::lock_guard<std::mutex> lock(mu_);
    auto it = backends_.find(key);
    if (it != backends_.end()) {
        return it->second;
    }
    auto m = std::make_shared<BackendMetrics>();
    m->upstream = upstream;
    m->address = address;
    backends_.emplace(std::move(key), m);
    return m;
}

void MetricsRegistry::reset() {
    connections_total.store(0, std::memory_order_relaxed);
    active_connections.store(0, std::memory_order_relaxed);
    bytes_in.store(0, std::memory_order_relaxed);
    bytes_out.store(0, std::memory_order_relaxed);
    errors_total.store(0, std::memory_order_relaxed);
    acl_denied_total.store(0, std::memory_order_relaxed);
    limit_conn_rejected_total.store(0, std::memory_order_relaxed);
    reloads_total.store(0, std::memory_order_relaxed);

    std::lock_guard<std::mutex> lock(mu_);
    listeners_.clear();
    backends_.clear();
    start_time_ = SteadyClock::now();
}

double MetricsRegistry::uptime_seconds() const noexcept {
    const auto elapsed = SteadyClock::now() - start_time_;
    return std::chrono::duration<double>(elapsed).count();
}

std::string MetricsRegistry::to_json() const {
    std::vector<std::shared_ptr<ListenerMetrics>> listeners;
    std::vector<std::shared_ptr<BackendMetrics>> backends;
    {
        std::lock_guard<std::mutex> lock(mu_);
        listeners.reserve(listeners_.size());
        for (const auto& [_, m] : listeners_) {
            listeners.push_back(m);
        }
        backends.reserve(backends_.size());
        for (const auto& [_, m] : backends_) {
            backends.push_back(m);
        }
    }

    std::sort(listeners.begin(), listeners.end(),
              [](const auto& a, const auto& b) {
                  if (a->name != b->name) return a->name < b->name;
                  return a->protocol < b->protocol;
              });
    std::sort(backends.begin(), backends.end(),
              [](const auto& a, const auto& b) {
                  if (a->upstream != b->upstream) return a->upstream < b->upstream;
                  return a->address < b->address;
              });

    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"uptime_seconds\": " << format_double(uptime_seconds()) << ",\n";
    oss << "  \"connections_total\": " << connections_total.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"active_connections\": " << active_connections.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"bytes_in\": " << bytes_in.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"bytes_out\": " << bytes_out.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"errors_total\": " << errors_total.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"acl_denied_total\": " << acl_denied_total.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"limit_conn_rejected_total\": "
        << limit_conn_rejected_total.load(std::memory_order_relaxed) << ",\n";
    oss << "  \"reloads_total\": " << reloads_total.load(std::memory_order_relaxed) << ",\n";

    oss << "  \"listeners\": [";
    for (std::size_t i = 0; i < listeners.size(); ++i) {
        const auto& m = *listeners[i];
        if (i > 0) oss << ",";
        oss << "\n    {"
            << "\"name\": \"" << json_escape(m.name) << "\", "
            << "\"protocol\": \"" << to_string(m.protocol) << "\", "
            << "\"connections_total\": " << m.connections_total.load(std::memory_order_relaxed) << ", "
            << "\"active_connections\": " << m.active_connections.load(std::memory_order_relaxed) << ", "
            << "\"bytes_in\": " << m.bytes_in.load(std::memory_order_relaxed) << ", "
            << "\"bytes_out\": " << m.bytes_out.load(std::memory_order_relaxed) << ", "
            << "\"acl_denied\": " << m.acl_denied.load(std::memory_order_relaxed) << ", "
            << "\"rate_limited\": " << m.rate_limited.load(std::memory_order_relaxed) << ", "
            << "\"upstream_errors\": " << m.upstream_errors.load(std::memory_order_relaxed) << ", "
            << "\"sni_routed\": " << m.sni_routed.load(std::memory_order_relaxed) << ", "
            << "\"udp_packets_in\": " << m.udp_packets_in.load(std::memory_order_relaxed) << ", "
            << "\"udp_packets_out\": " << m.udp_packets_out.load(std::memory_order_relaxed) << ", "
            << "\"udp_active_sessions\": " << m.udp_active_sessions.load(std::memory_order_relaxed)
            << "}";
    }
    if (!listeners.empty()) oss << "\n  ";
    oss << "],\n";

    oss << "  \"backends\": [";
    for (std::size_t i = 0; i < backends.size(); ++i) {
        const auto& m = *backends[i];
        const int healthy_code = m.healthy.load(std::memory_order_relaxed);
        if (i > 0) oss << ",";
        oss << "\n    {"
            << "\"upstream\": \"" << json_escape(m.upstream) << "\", "
            << "\"address\": \"" << json_escape(m.address) << "\", "
            << "\"state\": \"" << healthy_code_to_string(healthy_code) << "\", "
            << "\"healthy\": " << healthy_code << ", "
            << "\"connections_total\": " << m.connections_total.load(std::memory_order_relaxed) << ", "
            << "\"active_connections\": " << m.active_connections.load(std::memory_order_relaxed) << ", "
            << "\"bytes_in\": " << m.bytes_in.load(std::memory_order_relaxed) << ", "
            << "\"bytes_out\": " << m.bytes_out.load(std::memory_order_relaxed) << ", "
            << "\"failures_total\": " << m.failures_total.load(std::memory_order_relaxed) << ", "
            << "\"connect_errors\": " << m.connect_errors.load(std::memory_order_relaxed) << ", "
            << "\"connect_latency_us_sum\": "
            << m.connect_latency_us_sum.load(std::memory_order_relaxed) << ", "
            << "\"connect_latency_count\": "
            << m.connect_latency_count.load(std::memory_order_relaxed) << ", "
            << "\"health_checks_passed\": "
            << m.health_checks_passed.load(std::memory_order_relaxed) << ", "
            << "\"health_checks_failed\": "
            << m.health_checks_failed.load(std::memory_order_relaxed)
            << "}";
    }
    if (!backends.empty()) oss << "\n  ";
    oss << "]\n";
    oss << "}\n";
    return oss.str();
}

std::string MetricsRegistry::to_prometheus() const {
    std::vector<std::shared_ptr<ListenerMetrics>> listeners;
    std::vector<std::shared_ptr<BackendMetrics>> backends;
    {
        std::lock_guard<std::mutex> lock(mu_);
        listeners.reserve(listeners_.size());
        for (const auto& [_, m] : listeners_) {
            listeners.push_back(m);
        }
        backends.reserve(backends_.size());
        for (const auto& [_, m] : backends_) {
            backends.push_back(m);
        }
    }

    std::sort(listeners.begin(), listeners.end(),
              [](const auto& a, const auto& b) {
                  if (a->name != b->name) return a->name < b->name;
                  return a->protocol < b->protocol;
              });
    std::sort(backends.begin(), backends.end(),
              [](const auto& a, const auto& b) {
                  if (a->upstream != b->upstream) return a->upstream < b->upstream;
                  return a->address < b->address;
              });

    std::ostringstream oss;

    // Global metrics
    oss << "# HELP l4lb_uptime_seconds Process uptime in seconds.\n"
        << "# TYPE l4lb_uptime_seconds gauge\n"
        << "l4lb_uptime_seconds " << format_double(uptime_seconds()) << "\n";

    oss << "# HELP l4lb_connections_total Total accepted connections.\n"
        << "# TYPE l4lb_connections_total counter\n"
        << "l4lb_connections_total " << connections_total.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_active_connections Currently active connections.\n"
        << "# TYPE l4lb_active_connections gauge\n"
        << "l4lb_active_connections " << active_connections.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_bytes_in_total Total bytes received from clients.\n"
        << "# TYPE l4lb_bytes_in_total counter\n"
        << "l4lb_bytes_in_total " << bytes_in.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_bytes_out_total Total bytes sent to clients.\n"
        << "# TYPE l4lb_bytes_out_total counter\n"
        << "l4lb_bytes_out_total " << bytes_out.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_errors_total Total proxy errors.\n"
        << "# TYPE l4lb_errors_total counter\n"
        << "l4lb_errors_total " << errors_total.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_acl_denied_total Total connections denied by ACL.\n"
        << "# TYPE l4lb_acl_denied_total counter\n"
        << "l4lb_acl_denied_total " << acl_denied_total.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_limit_conn_rejected_total Total connections rejected by connection limits.\n"
        << "# TYPE l4lb_limit_conn_rejected_total counter\n"
        << "l4lb_limit_conn_rejected_total "
        << limit_conn_rejected_total.load(std::memory_order_relaxed) << "\n";

    oss << "# HELP l4lb_reloads_total Total configuration reloads.\n"
        << "# TYPE l4lb_reloads_total counter\n"
        << "l4lb_reloads_total " << reloads_total.load(std::memory_order_relaxed) << "\n";

    // Listener metrics
    if (!listeners.empty()) {
        auto write_listener_metric = [&](const char* metric, const char* help, const char* type,
                                         auto getter) {
            oss << "# HELP " << metric << ' ' << help << "\n"
                << "# TYPE " << metric << ' ' << type << "\n";
            for (const auto& m : listeners) {
                oss << metric << "{listener=\"" << prom_escape(m->name)
                    << "\",protocol=\"" << to_string(m->protocol) << "\"} "
                    << getter(*m) << "\n";
            }
        };

        write_listener_metric("l4lb_listener_connections_total",
                              "Total connections per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.connections_total.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_active_connections",
                              "Active connections per listener.", "gauge",
                              [](const ListenerMetrics& m) {
                                  return m.active_connections.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_bytes_in_total",
                              "Bytes received from clients per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.bytes_in.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_bytes_out_total",
                              "Bytes sent to clients per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.bytes_out.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_acl_denied_total",
                              "ACL-denied connections per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.acl_denied.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_rate_limited_total",
                              "Rate-limited connections per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.rate_limited.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_upstream_errors_total",
                              "Upstream errors per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.upstream_errors.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_sni_routed_total",
                              "SNI-routed TLS connections per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.sni_routed.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_udp_packets_in_total",
                              "UDP packets received from clients per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.udp_packets_in.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_udp_packets_out_total",
                              "UDP packets sent to clients per listener.", "counter",
                              [](const ListenerMetrics& m) {
                                  return m.udp_packets_out.load(std::memory_order_relaxed);
                              });
        write_listener_metric("l4lb_listener_udp_active_sessions",
                              "Active UDP sessions per listener.", "gauge",
                              [](const ListenerMetrics& m) {
                                  return m.udp_active_sessions.load(std::memory_order_relaxed);
                              });
    }

    // Backend metrics
    if (!backends.empty()) {
        auto write_backend_metric = [&](const char* metric, const char* help, const char* type,
                                        auto getter) {
            oss << "# HELP " << metric << ' ' << help << "\n"
                << "# TYPE " << metric << ' ' << type << "\n";
            for (const auto& m : backends) {
                oss << metric << "{upstream=\"" << prom_escape(m->upstream)
                    << "\",address=\"" << prom_escape(m->address) << "\"} "
                    << getter(*m) << "\n";
            }
        };

        write_backend_metric("l4lb_backend_connections_total",
                             "Total connections forwarded to backend.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.connections_total.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_active_connections",
                             "Currently active connections to backend.", "gauge",
                             [](const BackendMetrics& m) {
                                 return m.active_connections.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_bytes_in_total",
                             "Bytes received from backend.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.bytes_in.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_bytes_out_total",
                             "Bytes sent to backend.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.bytes_out.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_failures_total",
                             "Total backend failures.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.failures_total.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_connect_errors_total",
                             "Total backend connect errors.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.connect_errors.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_connect_latency_us_sum",
                             "Cumulative backend connect latency in microseconds.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.connect_latency_us_sum.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_connect_latency_us_count",
                             "Total backend connect latency observations.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.connect_latency_count.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_health_checks_passed_total",
                             "Total passed active health checks for backend.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.health_checks_passed.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_health_checks_failed_total",
                             "Total failed active health checks for backend.", "counter",
                             [](const BackendMetrics& m) {
                                 return m.health_checks_failed.load(std::memory_order_relaxed);
                             });
        write_backend_metric("l4lb_backend_healthy",
                             "Backend health state (1=UP, 0=DOWN, 2=DRAINING).", "gauge",
                             [](const BackendMetrics& m) {
                                 return m.healthy.load(std::memory_order_relaxed);
                             });
    }

    return oss.str();
}

}  // namespace l4lb
