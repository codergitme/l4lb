#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace l4lb_test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& test_registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct TestRegistrar {
    TestRegistrar(const char* name, std::function<void()> fn) {
        test_registry().push_back(TestCase{name, std::move(fn)});
    }
};

struct TestFailure : std::runtime_error {
    explicit TestFailure(const std::string& msg) : std::runtime_error(msg) {}
};

inline std::string make_fail_msg(const char* file, int line, const std::string& detail) {
    std::ostringstream oss;
    oss << file << ":" << line << ": " << detail;
    return oss.str();
}

template <typename A, typename B>
inline std::string format_cmp_failure(const char* op,
                                      const char* expr_a,
                                      const char* expr_b,
                                      const A& a,
                                      const B& b) {
    std::ostringstream oss;
    oss << "Expected (" << expr_a << ") " << op << " (" << expr_b << "), got ("
        << a << ") vs (" << b << ")";
    return oss.str();
}

// Helper to build a synthetic TLS ClientHello packet with optional SNI hostname.
inline std::vector<uint8_t> build_tls_client_hello(std::string_view sni) {
    std::vector<uint8_t> extensions;
    if (!sni.empty()) {
        // server_name extension (type 0x0000)
        const std::size_t name_len = sni.size();
        const std::size_t list_len = 1 + 2 + name_len;
        const std::size_t ext_data_len = 2 + list_len;

        extensions.push_back(0x00);
        extensions.push_back(0x00);
        extensions.push_back(static_cast<uint8_t>((ext_data_len >> 8) & 0xFF));
        extensions.push_back(static_cast<uint8_t>(ext_data_len & 0xFF));

        extensions.push_back(static_cast<uint8_t>((list_len >> 8) & 0xFF));
        extensions.push_back(static_cast<uint8_t>(list_len & 0xFF));

        extensions.push_back(0x00);  // host_name type
        extensions.push_back(static_cast<uint8_t>((name_len >> 8) & 0xFF));
        extensions.push_back(static_cast<uint8_t>(name_len & 0xFF));
        for (char c : sni) {
            extensions.push_back(static_cast<uint8_t>(c));
        }
    }

    // ClientHello body
    std::vector<uint8_t> ch;
    // legacy_version TLS 1.2 (0x0303)
    ch.push_back(0x03);
    ch.push_back(0x03);
    // 32-byte random
    for (int i = 0; i < 32; ++i) {
        ch.push_back(static_cast<uint8_t>(i));
    }
    // session_id length = 0
    ch.push_back(0x00);
    // cipher_suites length = 2 (TLS_AES_128_GCM_SHA256 = 0x1301)
    ch.push_back(0x00);
    ch.push_back(0x02);
    ch.push_back(0x13);
    ch.push_back(0x01);
    // compression_methods length = 1 (null)
    ch.push_back(0x01);
    ch.push_back(0x00);
    // extensions length + bytes
    ch.push_back(static_cast<uint8_t>((extensions.size() >> 8) & 0xFF));
    ch.push_back(static_cast<uint8_t>(extensions.size() & 0xFF));
    ch.insert(ch.end(), extensions.begin(), extensions.end());

    // Handshake header: ClientHello (0x01) + 24-bit length
    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    hs.push_back(static_cast<uint8_t>((ch.size() >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((ch.size() >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(ch.size() & 0xFF));
    hs.insert(hs.end(), ch.begin(), ch.end());

    // TLS record header: Handshake (0x16), legacy version 0x0301, 16-bit length
    std::vector<uint8_t> rec;
    rec.push_back(0x16);
    rec.push_back(0x03);
    rec.push_back(0x01);
    rec.push_back(static_cast<uint8_t>((hs.size() >> 8) & 0xFF));
    rec.push_back(static_cast<uint8_t>(hs.size() & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

}  // namespace l4lb_test

#define L4LB_TEST_CAT_IMPL(a, b) a##b
#define L4LB_TEST_CAT(a, b) L4LB_TEST_CAT_IMPL(a, b)

#define TEST(test_name)                                                               \
    static void L4LB_TEST_CAT(test_fn_, __LINE__)();                                  \
    static ::l4lb_test::TestRegistrar L4LB_TEST_CAT(test_reg_, __LINE__)(             \
        #test_name, L4LB_TEST_CAT(test_fn_, __LINE__));                               \
    static void L4LB_TEST_CAT(test_fn_, __LINE__)()

#define ASSERT_TRUE(cond)                                                             \
    do {                                                                              \
        if (!(cond)) {                                                                \
            throw ::l4lb_test::TestFailure(                                           \
                ::l4lb_test::make_fail_msg(__FILE__, __LINE__,                        \
                                           std::string("Expected true: ") + #cond));  \
        }                                                                             \
    } while (false)

#define ASSERT_FALSE(cond)                                                            \
    do {                                                                              \
        if (cond) {                                                                   \
            throw ::l4lb_test::TestFailure(                                           \
                ::l4lb_test::make_fail_msg(__FILE__, __LINE__,                        \
                                           std::string("Expected false: ") + #cond)); \
        }                                                                             \
    } while (false)

#define ASSERT_EQ(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a == _val_b)) {                                                    \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure("==", #a, #b, _val_a, _val_b)));      \
        }                                                                             \
    } while (false)

#define ASSERT_NE(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a != _val_b)) {                                                    \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure("!=", #a, #b, _val_a, _val_b)));      \
        }                                                                             \
    } while (false)

#define ASSERT_GT(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a > _val_b)) {                                                     \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure(">", #a, #b, _val_a, _val_b)));       \
        }                                                                             \
    } while (false)

#define ASSERT_GE(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a >= _val_b)) {                                                    \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure(">=", #a, #b, _val_a, _val_b)));      \
        }                                                                             \
    } while (false)

#define ASSERT_LT(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a < _val_b)) {                                                     \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure("<", #a, #b, _val_a, _val_b)));       \
        }                                                                             \
    } while (false)

#define ASSERT_LE(a, b)                                                               \
    do {                                                                              \
        const auto& _val_a = (a);                                                     \
        const auto& _val_b = (b);                                                     \
        if (!(_val_a <= _val_b)) {                                                    \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                ::l4lb_test::format_cmp_failure("<=", #a, #b, _val_a, _val_b)));      \
        }                                                                             \
    } while (false)

#define ASSERT_CONTAINS(haystack, needle)                                             \
    do {                                                                              \
        const std::string _h(haystack);                                               \
        const std::string _n(needle);                                                 \
        if (_h.find(_n) == std::string::npos) {                                       \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                "Expected substring \"" + _n + "\" not found in \"" + _h + "\""));    \
        }                                                                             \
    } while (false)

#define ASSERT_NOT_CONTAINS(haystack, needle)                                         \
    do {                                                                              \
        const std::string _h(haystack);                                               \
        const std::string _n(needle);                                                 \
        if (_h.find(_n) != std::string::npos) {                                       \
            throw ::l4lb_test::TestFailure(::l4lb_test::make_fail_msg(                \
                __FILE__, __LINE__,                                                   \
                "Unexpected substring \"" + _n + "\" found in \"" + _h + "\""));      \
        }                                                                             \
    } while (false)
