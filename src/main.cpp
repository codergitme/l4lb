#include "l4lb/config.hpp"
#include "l4lb/logger.hpp"
#include "l4lb/proxy.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view kVersion = "1.0.0";

void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "\nOptions:\n"
              << "  -c <path>   Path to configuration file (required)\n"
              << "  -t          Test configuration and exit\n"
              << "  -v          Print version and exit\n"
              << "  -h          Print this help message and exit\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string config_path;
    bool test_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        }
        if (arg == "-v" || arg == "--version") {
            std::cout << "l4lb " << kVersion << "\n";
            return EXIT_SUCCESS;
        }
        if (arg == "-t" || arg == "--test") {
            test_only = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires a file path argument\n";
                return EXIT_FAILURE;
            }
            config_path = argv[++i];
            continue;
        }
        std::cerr << "Error: unknown option '" << arg << "'\n";
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (config_path.empty()) {
        std::cerr << "Error: configuration file not specified (use -c <path>)\n";
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    auto parsed = l4lb::ConfigParser::parse_file(config_path);
    if (!parsed) {
        std::cerr << "Error: failed to parse config '" << config_path
                  << "': " << parsed.error().message << "\n";
        return EXIT_FAILURE;
    }

    auto valid = l4lb::ConfigParser::validate(parsed.value());
    if (!valid) {
        std::cerr << "Error: invalid config '" << config_path
                  << "': " << valid.error().message << "\n";
        return EXIT_FAILURE;
    }

    if (test_only) {
        std::cout << "Configuration file " << config_path << " syntax is ok\n";
        return EXIT_SUCCESS;
    }

    const auto& global = parsed.value().global;
    l4lb::Logger::instance().set_level(global.log_level);
    l4lb::Logger::instance().set_json(global.log_json);
    if (!global.log_file.empty()) {
        auto log_res = l4lb::Logger::instance().set_output_file(global.log_file);
        if (!log_res) {
            std::cerr << "Error: failed to open log file '" << global.log_file
                      << "': " << log_res.error().message << "\n";
            return EXIT_FAILURE;
        }
    }

    l4lb::LoadBalancerServer::install_signal_handlers();

    l4lb::LoadBalancerServer server(std::move(parsed.value()), config_path);
    auto start_res = server.start();
    if (!start_res) {
        l4lb::log_error("main", "Failed to start server: " + start_res.error().message);
        return EXIT_FAILURE;
    }

    l4lb::log_info("main", "l4lb " + std::string(kVersion) + " started (config=" + config_path + ")");
    server.run_until_stopped();
    l4lb::log_info("main", "l4lb stopped cleanly");
    return EXIT_SUCCESS;
}
