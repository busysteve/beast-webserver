#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string_view>

struct LogConfig {
    std::filesystem::path path;
    std::uint64_t max_bytes = 10ULL * 1024 * 1024;
    unsigned max_files = 5;
};

class Logger {
public:
    static Logger& instance();

    void configure(const LogConfig& config);
    void write(std::string_view message);
    void close();

private:
    Logger() = default;
    void rotate_locked();
    bool reopen_locked(bool truncate);

    std::mutex mutex_;
    LogConfig config_;
    bool file_enabled_ = false;
    std::ofstream file_;
    std::uint64_t current_size_ = 0;
};

void log_line(std::string_view message);
