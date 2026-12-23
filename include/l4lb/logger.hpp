#pragma once

#include "l4lb/types.hpp"

#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <string_view>

namespace l4lb {

// Thread-safe structured leveled logger.
// Supports writing to stderr or a file path, with optional ISO-8601 UTC timestamps
// and key=value structured context fields.
class Logger {
public:
    Logger();
    ~Logger();

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    // Global default logger instance.
    static Logger& instance();

    void set_level(LogLevel level) noexcept {
        level_.store(static_cast<int>(level), std::memory_order_relaxed);
    }

    [[nodiscard]] LogLevel level() const noexcept {
        return static_cast<LogLevel>(level_.load(std::memory_order_relaxed));
    }

    [[nodiscard]] bool should_log(LogLevel lvl) const noexcept {
        return static_cast<int>(lvl) >= level_.load(std::memory_order_relaxed);
    }

    // Redirect output to a file path ("" or "stderr" writes to stderr, "stdout" to stdout).
    Result<void> set_output_file(const std::string& path);

    // Enable/disable JSON-formatted log lines.
    void set_json(bool enabled) noexcept {
        json_.store(enabled, std::memory_order_relaxed);
    }

    void log(LogLevel lvl, std::string_view component, std::string_view message);

    void debug(std::string_view component, std::string_view message) {
        log(LogLevel::Debug, component, message);
    }
    void info(std::string_view component, std::string_view message) {
        log(LogLevel::Info, component, message);
    }
    void warn(std::string_view component, std::string_view message) {
        log(LogLevel::Warn, component, message);
    }
    void error(std::string_view component, std::string_view message) {
        log(LogLevel::Error, component, message);
    }

private:
    std::atomic<int> level_{static_cast<int>(LogLevel::Info)};
    std::atomic<bool> json_{false};
    std::mutex mu_;
    FILE* out_ = stderr;
    bool owns_file_ = false;
};

// Convenience macros/inline helpers
inline void log_debug(std::string_view comp, std::string_view msg) {
    Logger::instance().debug(comp, msg);
}
inline void log_info(std::string_view comp, std::string_view msg) {
    Logger::instance().info(comp, msg);
}
inline void log_warn(std::string_view comp, std::string_view msg) {
    Logger::instance().warn(comp, msg);
}
inline void log_error(std::string_view comp, std::string_view msg) {
    Logger::instance().error(comp, msg);
}

}  // namespace l4lb
