#include "test_harness.hpp"

#include "l4lb/logger.hpp"

#include <chrono>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (!std::getenv("L4LB_TEST_VERBOSE")) {
        l4lb::Logger::instance().set_level(l4lb::LogLevel::Error);
    }

    const std::string filter = (argc > 1) ? std::string(argv[1]) : std::string();
    const auto& tests = l4lb_test::test_registry();

    int passed = 0;
    int failed = 0;
    int skipped = 0;

    std::cout << "Running l4lb tests (" << tests.size() << " registered)...\n";

    for (const auto& tc : tests) {
        if (!filter.empty() && tc.name.find(filter) == std::string::npos) {
            ++skipped;
            continue;
        }

        const auto start = std::chrono::steady_clock::now();
        try {
            tc.fn();
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - start)
                                        .count();
            std::cout << "  [PASS] " << tc.name << " (" << elapsed_ms << " ms)\n";
            ++passed;
        } catch (const std::exception& ex) {
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - start)
                                        .count();
            std::cout << "  [FAIL] " << tc.name << " (" << elapsed_ms << " ms)\n"
                      << "         " << ex.what() << "\n";
            ++failed;
        } catch (...) {
            std::cout << "  [FAIL] " << tc.name << " (unknown exception)\n";
            ++failed;
        }
    }

    std::cout << "\nSummary: " << passed << " passed, " << failed << " failed";
    if (skipped > 0) {
        std::cout << ", " << skipped << " filtered";
    }
    std::cout << ".\n";

    return failed == 0 ? 0 : 1;
}
