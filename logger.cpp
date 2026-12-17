#include "logger.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

Logger& Logger::instance() {
    static Logger logger;
    return logger;
}

bool Logger::reopen_locked(bool truncate) {
    if (file_.is_open()) file_.close();
    file_.clear();
    auto mode = std::ios::binary | (truncate ? std::ios::trunc : std::ios::app);
    file_.open(config_.path, mode);
    if (!file_) return false;
    if (truncate) {
        current_size_ = 0;
    } else {
        std::error_code ec;
        auto size = fs::file_size(config_.path, ec);
        current_size_ = ec ? 0 : static_cast<std::uint64_t>(size);
    }
    return true;
}

void Logger::configure(const LogConfig& config) {
    std::lock_guard lock(mutex_);
    if (file_.is_open()) file_.close();
    file_.clear();
    file_enabled_ = false;
    current_size_ = 0;
    config_ = config;

    if (config_.path.empty()) return;

    std::error_code ec;
    if (fs::is_directory(config_.path, ec))
        throw std::runtime_error("Cannot open log file " + config_.path.string() + ": is a directory");

    if (config_.path.has_parent_path() && !config_.path.parent_path().empty()) {
        fs::create_directories(config_.path.parent_path(), ec);
        if (ec)
            throw std::runtime_error(
                "Cannot create log directory " + config_.path.parent_path().string() + ": " + ec.message());
    }

    if (!reopen_locked(false))
        throw std::runtime_error("Cannot open log file " + config_.path.string());

    file_enabled_ = true;
}

void Logger::rotate_locked() {
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
    file_.clear();

    if (config_.max_files == 0) {
        reopen_locked(true);
        return;
    }

    const auto base = config_.path.string();
    std::error_code ec;
    fs::remove(fs::path(base + "." + std::to_string(config_.max_files)), ec);
    for (unsigned i = config_.max_files - 1; i >= 1; --i) {
        fs::path src(base + "." + std::to_string(i));
        fs::path dst(base + "." + std::to_string(i + 1));
        if (fs::exists(src, ec)) {
            fs::rename(src, dst, ec);
        }
    }
    if (fs::exists(config_.path, ec)) {
        fs::rename(config_.path, fs::path(base + ".1"), ec);
    }
    reopen_locked(true);
}

void Logger::write(std::string_view message) {
    const bool needs_newline = message.empty() || message.back() != '\n';
    const std::uint64_t bytes = static_cast<std::uint64_t>(message.size() + (needs_newline ? 1 : 0));

    std::lock_guard lock(mutex_);
    if (!file_enabled_) {
        std::cerr.write(message.data(), static_cast<std::streamsize>(message.size()));
        if (needs_newline) std::cerr.put('\n');
        std::cerr.flush();
        return;
    }

    if (!file_.is_open() || !file_.good()) {
        reopen_locked(false);
    }

    if (file_.is_open() && current_size_ > 0 && config_.max_bytes > 0 &&
        current_size_ + bytes > config_.max_bytes) {
        rotate_locked();
    }

    if (file_.is_open()) {
        file_.write(message.data(), static_cast<std::streamsize>(message.size()));
        if (needs_newline) file_.put('\n');
        file_.flush();
        if (file_.good()) {
            current_size_ += bytes;
            return;
        }
    }

    // Fallback to stderr if the log file cannot be written.
    std::cerr.write(message.data(), static_cast<std::streamsize>(message.size()));
    if (needs_newline) std::cerr.put('\n');
    std::cerr.flush();
}

void Logger::close() {
    std::lock_guard lock(mutex_);
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
    file_enabled_ = false;
    current_size_ = 0;
}

void log_line(std::string_view message) {
    Logger::instance().write(message);
}
