#include "l4lb/config.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_set>
#include <vector>

namespace l4lb {

namespace {

// ---------------------------------------------------------------------------
// Generic numeric / bool parsing helpers
// ---------------------------------------------------------------------------
std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

Result<uint64_t> parse_uint64(std::string_view s) {
    if (s.empty()) {
        return Error("expected non-negative integer");
    }
    uint64_t val = 0;
    constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
    for (char ch : s) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            return Error("invalid integer '" + std::string(s) + "'");
        }
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (val > (kMax - digit) / 10u) {
            return Error("integer overflow in '" + std::string(s) + "'");
        }
        val = val * 10u + digit;
    }
    return val;
}

Result<uint32_t> parse_uint32(std::string_view s) {
    auto res = parse_uint64(s);
    if (!res) {
        return res.error();
    }
    if (res.value() > std::numeric_limits<uint32_t>::max()) {
        return Error("value out of range for uint32: '" + std::string(s) + "'");
    }
    return static_cast<uint32_t>(res.value());
}

Result<bool> parse_bool(std::string_view s) {
    const std::string low = to_lower(s);
    if (low == "on" || low == "true" || low == "yes" || low == "1") {
        return true;
    }
    if (low == "off" || low == "false" || low == "no" || low == "0") {
        return false;
    }
    return Error("invalid boolean '" + std::string(s) + "' (expected on/off)");
}

int hex_digit_value(char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------
enum class TokenKind {
    Word,
    LBrace,
    RBrace,
    Semicolon,
    Eof,
};

struct Token {
    TokenKind kind = TokenKind::Eof;
    std::string text;
    std::size_t line = 1;
    std::size_t col = 1;
    bool quoted = false;
};

class Lexer {
public:
    Lexer(std::string_view input, std::string_view source_name)
        : input_(input), source_(source_name) {}

    Result<std::vector<Token>> tokenize() {
        std::vector<Token> tokens;
        while (true) {
            skip_ws_and_comments();
            if (pos_ >= input_.size()) {
                tokens.push_back(Token{TokenKind::Eof, "", line_, col_, false});
                break;
            }

            const std::size_t start_line = line_;
            const std::size_t start_col = col_;
            const char c = input_[pos_];

            if (c == '{') {
                advance();
                tokens.push_back(Token{TokenKind::LBrace, "{", start_line, start_col, false});
            } else if (c == '}') {
                advance();
                tokens.push_back(Token{TokenKind::RBrace, "}", start_line, start_col, false});
            } else if (c == ';') {
                advance();
                tokens.push_back(Token{TokenKind::Semicolon, ";", start_line, start_col, false});
            } else if (c == '"' || c == '\'') {
                auto str = read_quoted(c, start_line, start_col);
                if (!str) {
                    return str.error();
                }
                tokens.push_back(Token{TokenKind::Word, std::move(str.value()),
                                       start_line, start_col, true});
            } else {
                std::string word = read_word();
                tokens.push_back(Token{TokenKind::Word, std::move(word),
                                       start_line, start_col, false});
            }
        }
        return tokens;
    }

private:
    char peek() const noexcept {
        return (pos_ < input_.size()) ? input_[pos_] : '\0';
    }

    char advance() noexcept {
        const char c = input_[pos_++];
        if (c == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return c;
    }

    void skip_ws_and_comments() noexcept {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (std::isspace(static_cast<unsigned char>(c))) {
                advance();
            } else if (c == '#') {
                while (pos_ < input_.size() && input_[pos_] != '\n') {
                    advance();
                }
            } else {
                break;
            }
        }
    }

    Result<std::string> read_quoted(char quote, std::size_t start_line,
                                    std::size_t start_col) {
        advance();  // consume opening quote
        std::string out;
        while (pos_ < input_.size()) {
            const char c = advance();
            if (c == quote) {
                return out;
            }
            if (c == '\\') {
                if (pos_ >= input_.size()) {
                    return error_at(start_line, start_col, "unterminated escape sequence");
                }
                const char esc = advance();
                switch (esc) {
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case '0':  out.push_back('\0'); break;
                    case '\\': out.push_back('\\'); break;
                    case '"':  out.push_back('"');  break;
                    case '\'': out.push_back('\''); break;
                    case 'x': {
                        if (pos_ + 1 >= input_.size()) {
                            return error_at(line_, col_, "incomplete \\xHH escape");
                        }
                        const int hi = hex_digit_value(advance());
                        const int lo = hex_digit_value(advance());
                        if (hi < 0 || lo < 0) {
                            return error_at(line_, col_, "invalid \\xHH escape");
                        }
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        break;
                    }
                    default:
                        out.push_back(esc);
                        break;
                }
            } else {
                out.push_back(c);
            }
        }
        return error_at(start_line, start_col, "unterminated quoted string");
    }

    std::string read_word() noexcept {
        std::string out;
        while (pos_ < input_.size()) {
            const char c = peek();
            if (std::isspace(static_cast<unsigned char>(c)) ||
                c == '{' || c == '}' || c == ';' || c == '#' ||
                c == '"' || c == '\'') {
                break;
            }
            out.push_back(advance());
        }
        return out;
    }

    Error error_at(std::size_t line, std::size_t col, std::string_view msg) const {
        return Error(source_ + ":" + std::to_string(line) + ":" +
                     std::to_string(col) + ": " + std::string(msg));
    }

    std::string_view input_;
    std::string source_;
    std::size_t pos_ = 0;
    std::size_t line_ = 1;
    std::size_t col_ = 1;
};

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------
class Parser {
public:
    Parser(std::vector<Token> tokens, std::string_view source_name)
        : tokens_(std::move(tokens)), source_(source_name) {}

    Result<Config> parse() {
        Config cfg;
        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind != TokenKind::Word) {
                return error_at(tok, "unexpected token '" + tok.text + "'");
            }

            if (tok.text == "stream") {
                advance();
                auto r = parse_stream_block(cfg);
                if (!r) return r.error();
            } else if (tok.text == "upstream") {
                advance();
                auto r = parse_upstream_block(cfg);
                if (!r) return r.error();
            } else if (tok.text == "server") {
                advance();
                auto r = parse_server_block(cfg);
                if (!r) return r.error();
            } else {
                auto r = parse_global_directive(cfg.global);
                if (!r) return r.error();
            }
        }
        return cfg;
    }

private:
    const Token& peek() const noexcept { return tokens_[idx_]; }
    const Token& advance() noexcept { return tokens_[idx_++]; }
    bool at_end() const noexcept { return tokens_[idx_].kind == TokenKind::Eof; }

    Error error_at(const Token& tok, std::string_view msg) const {
        return Error(source_ + ":" + std::to_string(tok.line) + ": " +
                     std::string(msg));
    }

    Result<std::vector<Token>> read_directive_args() {
        std::vector<Token> args;
        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind == TokenKind::Semicolon) {
                advance();
                return args;
            }
            if (tok.kind == TokenKind::LBrace || tok.kind == TokenKind::RBrace) {
                return error_at(tok, "expected ';' before '" + tok.text + "'");
            }
            args.push_back(advance());
        }
        return error_at(peek(), "unexpected end of file (missing ';')");
    }

    Result<void> expect_lbrace(std::string_view context) {
        const Token& tok = peek();
        if (tok.kind != TokenKind::LBrace) {
            return error_at(tok, "expected '{' after " + std::string(context));
        }
        advance();
        return {};
    }

    Result<void> require_arg_count(const Token& name,
                                   const std::vector<Token>& args,
                                   std::size_t count) {
        if (args.size() != count) {
            return error_at(name, "directive '" + name.text + "' expects " +
                                      std::to_string(count) + " argument(s), got " +
                                      std::to_string(args.size()));
        }
        return {};
    }

    Result<void> parse_global_directive(GlobalConfig& g) {
        const Token name = advance();
        auto args_res = read_directive_args();
        if (!args_res) return args_res.error();
        const auto& args = args_res.value();

        if (name.text == "worker_processes") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            if (to_lower(args[0].text) == "auto") {
                g.worker_processes = 0;
            } else {
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                g.worker_processes = v.value();
            }
        } else if (name.text == "log_level") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            auto lvl = parse_log_level(args[0].text);
            if (!lvl) return error_at(args[0], "invalid log_level '" + args[0].text + "'");
            g.log_level = *lvl;
        } else if (name.text == "log_file") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            g.log_file = args[0].text;
        } else if (name.text == "log_json") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            auto b = parse_bool(args[0].text);
            if (!b) return error_at(args[0], b.error().message);
            g.log_json = b.value();
        } else if (name.text == "admin_listen") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            auto ep = Endpoint::parse(args[0].text);
            if (!ep) return error_at(args[0], ep.error().message);
            g.admin_listen = ep.value();
        } else if (name.text == "max_connections") {
            auto c = require_arg_count(name, args, 1);
            if (!c) return c.error();
            auto v = parse_uint32(args[0].text);
            if (!v) return error_at(args[0], v.error().message);
            g.max_connections = v.value();
        } else {
            return error_at(name, "unknown top-level directive '" + name.text + "'");
        }

        return {};
    }

    Result<void> parse_stream_block(Config& cfg) {
        auto lb = expect_lbrace("'stream'");
        if (!lb) return lb.error();

        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind == TokenKind::RBrace) {
                advance();
                return {};
            }
            if (tok.kind != TokenKind::Word) {
                return error_at(tok, "unexpected token '" + tok.text + "' in stream block");
            }
            if (tok.text == "upstream") {
                advance();
                auto r = parse_upstream_block(cfg);
                if (!r) return r.error();
            } else if (tok.text == "server") {
                advance();
                auto r = parse_server_block(cfg);
                if (!r) return r.error();
            } else {
                return error_at(tok, "unknown directive '" + tok.text + "' in stream block");
            }
        }
        return error_at(peek(), "unterminated 'stream' block (missing '}')");
    }

    Result<void> parse_upstream_block(Config& cfg) {
        const Token& name_tok = peek();
        if (name_tok.kind != TokenKind::Word || name_tok.text.empty()) {
            return error_at(name_tok, "expected upstream name after 'upstream'");
        }
        UpstreamConfig up;
        up.name = advance().text;

        auto lb = expect_lbrace("upstream '" + up.name + "'");
        if (!lb) return lb.error();

        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind == TokenKind::RBrace) {
                advance();
                cfg.upstreams.push_back(std::move(up));
                return {};
            }
            if (tok.kind != TokenKind::Word) {
                return error_at(tok, "unexpected token '" + tok.text + "' in upstream block");
            }

            if (tok.text == "health_check") {
                advance();
                auto r = parse_health_check_block(up.health_check);
                if (!r) return r.error();
                continue;
            }

            const Token dir = advance();
            auto args_res = read_directive_args();
            if (!args_res) return args_res.error();
            const auto& args = args_res.value();

            if (dir.text == "algorithm" || dir.text == "balancer") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto alg = parse_lb_algorithm(args[0].text);
                if (!alg) {
                    return error_at(args[0], "unknown algorithm '" + args[0].text + "'");
                }
                up.algorithm = *alg;
            } else if (auto alg = parse_lb_algorithm(dir.text)) {
                // nginx-style shorthand: `least_conn;`, `ip_hash;`, etc.
                auto c = require_arg_count(dir, args, 0);
                if (!c) return c.error();
                up.algorithm = *alg;
            } else if (dir.text == "virtual_nodes") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                up.virtual_nodes = v.value();
            } else if (dir.text == "server") {
                auto entry = parse_upstream_server(dir, args);
                if (!entry) return entry.error();
                up.servers.push_back(std::move(entry.value()));
            } else {
                return error_at(dir, "unknown directive '" + dir.text + "' in upstream '" +
                                         up.name + "'");
            }
        }
        return error_at(peek(), "unterminated upstream block '" + up.name + "' (missing '}')");
    }

    Result<ServerEntry> parse_upstream_server(const Token& dir,
                                              const std::vector<Token>& args) {
        if (args.empty()) {
            return error_at(dir, "upstream 'server' requires an endpoint address");
        }
        auto ep = Endpoint::parse(args[0].text);
        if (!ep) {
            return error_at(args[0], ep.error().message);
        }

        ServerEntry entry;
        entry.endpoint = std::move(ep.value());

        for (std::size_t i = 1; i < args.size(); ++i) {
            const Token& tok = args[i];
            const std::string_view sv = tok.text;

            if (sv == "backup") {
                entry.backup = true;
            } else if (sv == "down") {
                entry.down = true;
            } else if (sv.starts_with("weight=")) {
                auto v = parse_uint32(sv.substr(7));
                if (!v) return error_at(tok, "invalid weight: " + v.error().message);
                entry.weight = v.value();
            } else if (sv.starts_with("max_conns=")) {
                auto v = parse_uint32(sv.substr(10));
                if (!v) return error_at(tok, "invalid max_conns: " + v.error().message);
                entry.max_conns = v.value();
            } else if (sv.starts_with("max_fails=")) {
                auto v = parse_uint32(sv.substr(10));
                if (!v) return error_at(tok, "invalid max_fails: " + v.error().message);
                entry.max_fails = v.value();
            } else if (sv.starts_with("fail_timeout=")) {
                auto d = parse_duration(sv.substr(13));
                if (!d) return error_at(tok, "invalid fail_timeout: " + d.error().message);
                entry.fail_timeout = d.value();
            } else {
                return error_at(tok, "unknown upstream server parameter '" + tok.text + "'");
            }
        }
        return entry;
    }

    Result<void> parse_health_check_block(HealthCheckConfig& hc) {
        auto lb = expect_lbrace("'health_check'");
        if (!lb) return lb.error();

        hc.enabled = true;

        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind == TokenKind::RBrace) {
                advance();
                return {};
            }
            if (tok.kind != TokenKind::Word) {
                return error_at(tok, "unexpected token '" + tok.text +
                                         "' in health_check block");
            }

            const Token dir = advance();
            auto args_res = read_directive_args();
            if (!args_res) return args_res.error();
            const auto& args = args_res.value();

            if (dir.text == "interval") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto d = parse_duration(args[0].text);
                if (!d) return error_at(args[0], d.error().message);
                hc.interval = d.value();
            } else if (dir.text == "timeout") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto d = parse_duration(args[0].text);
                if (!d) return error_at(args[0], d.error().message);
                hc.timeout = d.value();
            } else if (dir.text == "rise") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                hc.rise = v.value();
            } else if (dir.text == "fall") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                hc.fall = v.value();
            } else if (dir.text == "send") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                hc.send = args[0].text;
            } else if (dir.text == "expect") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                hc.expect = args[0].text;
            } else {
                return error_at(dir, "unknown directive '" + dir.text +
                                         "' in health_check block");
            }
        }
        return error_at(peek(), "unterminated 'health_check' block (missing '}')");
    }

    Result<void> parse_server_block(Config& cfg) {
        auto lb = expect_lbrace("'server'");
        if (!lb) return lb.error();

        ListenerConfig lc;
        bool has_listen = false;

        while (!at_end()) {
            const Token& tok = peek();
            if (tok.kind == TokenKind::RBrace) {
                advance();
                if (!has_listen) {
                    return error_at(tok, "server block is missing required 'listen' directive");
                }
                if (lc.name.empty()) {
                    lc.name = lc.listen.to_string();
                }
                cfg.listeners.push_back(std::move(lc));
                return {};
            }
            if (tok.kind != TokenKind::Word) {
                return error_at(tok, "unexpected token '" + tok.text + "' in server block");
            }

            const Token dir = advance();
            auto args_res = read_directive_args();
            if (!args_res) return args_res.error();
            const auto& args = args_res.value();

            if (dir.text == "server_name") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                lc.name = args[0].text;
            } else if (dir.text == "listen") {
                if (args.empty()) {
                    return error_at(dir, "'listen' requires an endpoint address");
                }
                auto ep = Endpoint::parse(args[0].text);
                if (!ep) return error_at(args[0], ep.error().message);
                lc.listen = std::move(ep.value());
                has_listen = true;

                for (std::size_t i = 1; i < args.size(); ++i) {
                    const std::string low = to_lower(args[i].text);
                    if (low == "udp") {
                        lc.protocol = Protocol::UDP;
                    } else if (low == "tcp") {
                        lc.protocol = Protocol::TCP;
                    } else if (low == "reuseport") {
                        lc.reuseport = true;
                    } else if (low == "noreuseport") {
                        lc.reuseport = false;
                    } else if (low == "proxy_protocol") {
                        lc.proxy_protocol_accept = true;
                    } else {
                        return error_at(args[i], "unknown listen option '" + args[i].text + "'");
                    }
                }
            } else if (dir.text == "proxy_pass") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                lc.proxy_pass = args[0].text;
            } else if (dir.text == "proxy_protocol") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto b = parse_bool(args[0].text);
                if (!b) return error_at(args[0], b.error().message);
                lc.proxy_protocol = b.value();
            } else if (dir.text == "proxy_protocol_accept") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto b = parse_bool(args[0].text);
                if (!b) return error_at(args[0], b.error().message);
                lc.proxy_protocol_accept = b.value();
            } else if (dir.text == "ssl_preread") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto b = parse_bool(args[0].text);
                if (!b) return error_at(args[0], b.error().message);
                lc.ssl_preread = b.value();
            } else if (dir.text == "sni_route") {
                auto c = require_arg_count(dir, args, 2);
                if (!c) return c.error();
                lc.sni_routes.push_back(SniRoute{args[0].text, args[1].text});
            } else if (dir.text == "proxy_connect_timeout") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto d = parse_duration(args[0].text);
                if (!d) return error_at(args[0], d.error().message);
                lc.proxy_connect_timeout = d.value();
            } else if (dir.text == "proxy_timeout") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto d = parse_duration(args[0].text);
                if (!d) return error_at(args[0], d.error().message);
                lc.proxy_timeout = d.value();
            } else if (dir.text == "allow") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto r = parse_cidr(CidrRule::Action::Allow, args[0].text);
                if (!r) return error_at(args[0], r.error().message);
                lc.acl_rules.push_back(std::move(r.value()));
            } else if (dir.text == "deny") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto r = parse_cidr(CidrRule::Action::Deny, args[0].text);
                if (!r) return error_at(args[0], r.error().message);
                lc.acl_rules.push_back(std::move(r.value()));
            } else if (dir.text == "limit_conn") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                lc.limits.max_conns_per_ip = v.value();
            } else if (dir.text == "udp_session_limit") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto v = parse_uint32(args[0].text);
                if (!v) return error_at(args[0], v.error().message);
                lc.limits.udp_session_limit = v.value();
            } else if (dir.text == "buffer_size") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto sz = parse_size(args[0].text);
                if (!sz) return error_at(args[0], sz.error().message);
                lc.buffer_size = sz.value();
            } else if (dir.text == "reuseport") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto b = parse_bool(args[0].text);
                if (!b) return error_at(args[0], b.error().message);
                lc.reuseport = b.value();
            } else if (dir.text == "tcp_nodelay") {
                auto c = require_arg_count(dir, args, 1);
                if (!c) return c.error();
                auto b = parse_bool(args[0].text);
                if (!b) return error_at(args[0], b.error().message);
                lc.tcp_nodelay = b.value();
            } else {
                return error_at(dir, "unknown directive '" + dir.text + "' in server block");
            }
        }
        return error_at(peek(), "unterminated 'server' block (missing '}')");
    }

    std::vector<Token> tokens_;
    std::string source_;
    std::size_t idx_ = 0;
};

}  // namespace

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------
const UpstreamConfig* Config::find_upstream(std::string_view name) const noexcept {
    for (const auto& up : upstreams) {
        if (up.name == name) {
            return &up;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Duration & size parsers
// ---------------------------------------------------------------------------
Result<Milliseconds> parse_duration(std::string_view s) {
    if (s.empty()) {
        return Error("empty duration");
    }

    std::size_t num_end = 0;
    while (num_end < s.size() && std::isdigit(static_cast<unsigned char>(s[num_end]))) {
        ++num_end;
    }
    if (num_end == 0) {
        return Error("invalid duration '" + std::string(s) + "'");
    }

    auto num_res = parse_uint64(s.substr(0, num_end));
    if (!num_res) {
        return Error("invalid duration '" + std::string(s) + "': " + num_res.error().message);
    }

    const std::string suffix = to_lower(s.substr(num_end));
    uint64_t mult = 0;
    if (suffix.empty() || suffix == "s") {
        mult = 1000ULL;
    } else if (suffix == "ms") {
        mult = 1ULL;
    } else if (suffix == "m") {
        mult = 60ULL * 1000ULL;
    } else if (suffix == "h") {
        mult = 3600ULL * 1000ULL;
    } else if (suffix == "d") {
        mult = 86400ULL * 1000ULL;
    } else {
        return Error("unknown duration unit '" + suffix + "' in '" + std::string(s) + "'");
    }

    constexpr uint64_t kMaxDurationMs = 365ULL * 24ULL * 3600ULL * 1000ULL;
    if (num_res.value() > kMaxDurationMs / mult) {
        return Error("duration exceeds maximum allowed value (365d) in '" +
                     std::string(s) + "'");
    }

    return Milliseconds(static_cast<Milliseconds::rep>(num_res.value() * mult));
}

Result<std::size_t> parse_size(std::string_view s) {
    if (s.empty()) {
        return Error("empty size");
    }

    std::size_t num_end = 0;
    while (num_end < s.size() && std::isdigit(static_cast<unsigned char>(s[num_end]))) {
        ++num_end;
    }
    if (num_end == 0) {
        return Error("invalid size '" + std::string(s) + "'");
    }

    auto num_res = parse_uint64(s.substr(0, num_end));
    if (!num_res) {
        return Error("invalid size '" + std::string(s) + "': " + num_res.error().message);
    }

    const std::string suffix = to_lower(s.substr(num_end));
    uint64_t mult = 0;
    if (suffix.empty() || suffix == "b") {
        mult = 1ULL;
    } else if (suffix == "k" || suffix == "kb") {
        mult = 1024ULL;
    } else if (suffix == "m" || suffix == "mb") {
        mult = 1024ULL * 1024ULL;
    } else if (suffix == "g" || suffix == "gb") {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else {
        return Error("unknown size unit '" + suffix + "' in '" + std::string(s) + "'");
    }

    constexpr uint64_t kMaxSize = std::numeric_limits<std::size_t>::max();
    if (num_res.value() > kMaxSize / mult) {
        return Error("size overflow in '" + std::string(s) + "'");
    }

    return static_cast<std::size_t>(num_res.value() * mult);
}

// ---------------------------------------------------------------------------
// ConfigParser
// ---------------------------------------------------------------------------
Result<Config> ConfigParser::parse_file(const std::string& path) {
    if (path.empty() || path.find('\0') != std::string::npos) {
        return Error("invalid config file path");
    }

    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        const int err = errno;
        return Error("failed to open config file '" + path + "': " +
                         std::strerror(err),
                     err);
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        const int err = errno;
        ::close(fd);
        return Error("failed to stat config file '" + path + "': " +
                         std::strerror(err),
                     err);
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return Error("config file '" + path + "' is not a regular file");
    }

    constexpr std::size_t kMaxConfigBytes = 16u * 1024u * 1024u;  // 16 MiB
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > kMaxConfigBytes) {
        ::close(fd);
        return Error("config file '" + path + "' exceeds maximum size (16 MiB)");
    }

    std::string content;
    content.reserve(static_cast<std::size_t>(st.st_size));
    char buf[8192];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (content.size() + static_cast<std::size_t>(n) > kMaxConfigBytes) {
                ::close(fd);
                return Error("config file '" + path + "' exceeds maximum size (16 MiB)");
            }
            content.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            const int err = errno;
            ::close(fd);
            return Error("failed to read config file '" + path + "': " +
                             std::strerror(err),
                         err);
        }
    }
    ::close(fd);

    return parse_string(content, path);
}

Result<Config> ConfigParser::parse_string(std::string_view content,
                                          std::string_view source_name) {
    Lexer lexer(content, source_name);
    auto tokens = lexer.tokenize();
    if (!tokens) {
        return tokens.error();
    }

    Parser parser(std::move(tokens.value()), source_name);
    return parser.parse();
}

namespace {

bool has_control_or_nul(std::string_view sv) noexcept {
    for (unsigned char c : sv) {
        if (c < 0x20 || c == 0x7f) {
            return true;
        }
    }
    return false;
}

}  // namespace

Result<void> ConfigParser::validate(const Config& cfg) {
    constexpr uint32_t kMaxWorkers = 1024;
    constexpr std::size_t kMaxBufferSize = 64u * 1024u * 1024u;  // 64 MB

    if (cfg.global.worker_processes > kMaxWorkers) {
        return Error("global worker_processes must be <= " +
                     std::to_string(kMaxWorkers));
    }
    if (cfg.global.max_connections == 0) {
        return Error("global max_connections must be greater than 0");
    }
    if (has_control_or_nul(cfg.global.log_file)) {
        return Error("global log_file must not contain control or NUL characters");
    }
    if (cfg.global.admin_listen && !cfg.global.admin_listen->valid()) {
        return Error("invalid admin_listen endpoint");
    }

    std::unordered_set<std::string> upstream_names;
    for (const auto& up : cfg.upstreams) {
        if (up.name.empty()) {
            return Error("upstream name cannot be empty");
        }
        if (has_control_or_nul(up.name)) {
            return Error("upstream name must not contain control or NUL characters");
        }
        if (!upstream_names.insert(up.name).second) {
            return Error("duplicate upstream name '" + up.name + "'");
        }
        if (up.servers.empty()) {
            return Error("upstream '" + up.name + "' has no servers defined");
        }
        if (up.algorithm == LbAlgorithm::ConsistentHash && up.virtual_nodes == 0) {
            return Error("upstream '" + up.name + "' virtual_nodes must be > 0");
        }
        for (const auto& srv : up.servers) {
            if (!srv.endpoint.valid()) {
                return Error("upstream '" + up.name + "' has invalid server endpoint '" +
                             srv.endpoint.to_string() + "'");
            }
            if (srv.weight == 0) {
                return Error("upstream '" + up.name + "' server '" +
                             srv.endpoint.to_string() + "' weight must be > 0");
            }
        }
        if (up.health_check.enabled) {
            if (up.health_check.interval.count() <= 0) {
                return Error("upstream '" + up.name +
                             "' health_check interval must be > 0");
            }
            if (up.health_check.timeout.count() <= 0) {
                return Error("upstream '" + up.name +
                             "' health_check timeout must be > 0");
            }
            if (up.health_check.timeout > up.health_check.interval) {
                return Error("upstream '" + up.name +
                             "' health_check timeout must be <= interval");
            }
            if (up.health_check.rise == 0) {
                return Error("upstream '" + up.name +
                             "' health_check rise must be > 0");
            }
            if (up.health_check.fall == 0) {
                return Error("upstream '" + up.name +
                             "' health_check fall must be > 0");
            }
        }
    }

    if (cfg.listeners.empty()) {
        return Error("configuration must define at least one 'server' listener");
    }

    std::set<std::tuple<std::string, uint16_t, int>> seen_listeners;
    for (const auto& lc : cfg.listeners) {
        if (has_control_or_nul(lc.name)) {
            return Error("listener name must not contain control or NUL characters");
        }
        if (lc.proxy_protocol_accept) {
            return Error("listener '" + lc.name +
                         "': proxy_protocol_accept / listen proxy_protocol is not yet supported");
        }
        if (!lc.listen.valid()) {
            return Error("listener '" + lc.name + "' has invalid listen endpoint '" +
                         lc.listen.to_string() + "'");
        }
        std::string canonical_host = to_lower(lc.listen.host);
        if (auto parsed_ip = IpAddress::parse(lc.listen.host)) {
            canonical_host = parsed_ip->to_string();
        }
        const auto key = std::make_tuple(
            std::move(canonical_host), lc.listen.port, static_cast<int>(lc.protocol));
        if (!seen_listeners.insert(key).second) {
            return Error("duplicate listener on " + lc.listen.to_string() + " (" +
                         std::string(to_string(lc.protocol)) + ")");
        }

        if (lc.proxy_pass.empty() && lc.sni_routes.empty()) {
            return Error("listener '" + lc.name +
                         "' must specify 'proxy_pass' or at least one 'sni_route'");
        }
        if (!lc.proxy_pass.empty() && !upstream_names.contains(lc.proxy_pass)) {
            return Error("listener '" + lc.name + "' references unknown upstream '" +
                         lc.proxy_pass + "'");
        }
        for (const auto& route : lc.sni_routes) {
            if (route.pattern.empty()) {
                return Error("listener '" + lc.name + "' has empty sni_route pattern");
            }
            if (has_control_or_nul(route.pattern)) {
                return Error("listener '" + lc.name +
                             "' sni_route pattern must not contain control or NUL characters");
            }
            if (!upstream_names.contains(route.upstream)) {
                return Error("listener '" + lc.name + "' sni_route '" + route.pattern +
                             "' references unknown upstream '" + route.upstream + "'");
            }
        }
        if (lc.proxy_connect_timeout.count() <= 0) {
            return Error("listener '" + lc.name +
                         "' proxy_connect_timeout must be > 0");
        }
        if (lc.proxy_timeout.count() <= 0) {
            return Error("listener '" + lc.name + "' proxy_timeout must be > 0");
        }
        if (lc.buffer_size == 0) {
            return Error("listener '" + lc.name + "' buffer_size must be > 0");
        }
        if (lc.buffer_size > kMaxBufferSize) {
            return Error("listener '" + lc.name + "' buffer_size must be <= 64m");
        }
    }

    return {};
}

}  // namespace l4lb
