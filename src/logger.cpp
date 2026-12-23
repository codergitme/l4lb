#include "l4lb/logger.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>

namespace l4lb {

namespace {

std::string format_timestamp() {
    const auto now = SystemClock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
    const std::time_t tt = SystemClock::to_time_t(secs);

    std::tm utc{};
    ::gmtime_r(&tt, &utc);

    char buf[128];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ",
                  utc.tm_year + 1900,
                  utc.tm_mon + 1,
                  utc.tm_mday,
                  utc.tm_hour,
                  utc.tm_min,
                  utc.tm_sec,
                  static_cast<long long>(ms));
    return std::string(buf);
}

void append_json_escaped(std::string& out, std::string_view sv) {
    for (unsigned char c : sv) {
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b");  break;
            case '\f': out.append("\\f");  break;
            case '\n': out.append("\\n");  break;
            case '\r': out.append("\\r");  break;
            case '\t': out.append("\\t");  break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", c);
                    out.append(esc);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
}

void append_sanitized_plain(std::string& out, std::string_view sv) {
    for (unsigned char c : sv) {
        if (c < 0x20 || c == 0x7f) {
            out.push_back(' ');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
}

std::string_view level_upper(LogLevel lvl) noexcept {
    switch (lvl) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";
}

}  // namespace

Logger::Logger() = default;

Logger::~Logger() {
    std::lock_guard<std::mutex> lock(mu_);
    if (owns_file_ && out_ != nullptr) {
        std::fclose(out_);
        out_ = stderr;
        owns_file_ = false;
    }
}

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

Result<void> Logger::set_output_file(const std::string& path) {
    FILE* next = nullptr;
    bool next_owns = false;

    if (path.empty() || path == "stderr") {
        next = stderr;
    } else if (path == "stdout") {
        next = stdout;
    } else {
        if (path.find('\0') != std::string::npos) {
            return Error("log file path contains NUL byte");
        }
        const int fd = ::open(path.c_str(),
                              O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW,
                              0640);
        if (fd < 0) {
            const int err = errno;
            return Error("failed to open log file '" + path + "': " +
                             std::strerror(err),
                         err);
        }
        next = ::fdopen(fd, "a");
        if (next == nullptr) {
            const int err = errno;
            ::close(fd);
            return Error("failed to open log file stream '" + path + "': " +
                             std::strerror(err),
                         err);
        }
        next_owns = true;
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (owns_file_ && out_ != nullptr) {
        std::fclose(out_);
    }
    out_ = next;
    owns_file_ = next_owns;
    return {};
}

void Logger::log(LogLevel lvl, std::string_view component, std::string_view message) {
    if (!should_log(lvl)) {
        return;
    }

    const std::string ts = format_timestamp();
    std::string line;
    line.reserve(ts.size() + component.size() + message.size() + 64);

    if (json_.load(std::memory_order_relaxed)) {
        line.append("{\"ts\":\"");
        line.append(ts);
        line.append("\",\"level\":\"");
        line.append(to_string(lvl));
        line.append("\",\"component\":\"");
        append_json_escaped(line, component);
        line.append("\",\"msg\":\"");
        append_json_escaped(line, message);
        line.append("\"}\n");
    } else {
        line.append(ts);
        line.append(" [");
        line.append(level_upper(lvl));
        line.append("] [");
        append_sanitized_plain(line, component);
        line.append("] ");
        append_sanitized_plain(line, message);
        line.push_back('\n');
    }

    std::lock_guard<std::mutex> lock(mu_);
    FILE* target = (out_ != nullptr) ? out_ : stderr;
    std::fwrite(line.data(), 1, line.size(), target);
    std::fflush(target);
}

}  // namespace l4lb
