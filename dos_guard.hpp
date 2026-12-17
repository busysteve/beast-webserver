#pragma once

#include <boost/asio/ip/address.hpp>
#include <chrono>
#include <cstddef>
#include <map>
#include <mutex>

struct DosConfig {
    unsigned threads = 8;
    std::size_t max_connections = 128;
    std::size_t max_connections_per_ip = 16;
    std::chrono::seconds read_timeout{10};
    bool rate_limit_enabled = false;
    unsigned rate_limit_requests = 0;
    std::chrono::seconds rate_limit_window{0};
};

class DosGuard;

class ConnectionLease {
public:
    ConnectionLease() = default;
    ConnectionLease(DosGuard* guard, boost::asio::ip::address ip) noexcept
        : guard_(guard), ip_(std::move(ip)) {}
    ~ConnectionLease();

    ConnectionLease(const ConnectionLease&) = delete;
    ConnectionLease& operator=(const ConnectionLease&) = delete;

    ConnectionLease(ConnectionLease&& other) noexcept
        : guard_(other.guard_), ip_(std::move(other.ip_)) {
        other.guard_ = nullptr;
    }
    ConnectionLease& operator=(ConnectionLease&& other) noexcept;

    explicit operator bool() const noexcept { return guard_ != nullptr; }

private:
    DosGuard* guard_ = nullptr;
    boost::asio::ip::address ip_;
};

class DosGuard {
public:
    void configure(const DosConfig& config);

    ConnectionLease try_acquire_connection(const boost::asio::ip::address& address);
    bool allow_request(const boost::asio::ip::address& address, long long& retry_after_seconds);
    void prune();

    bool rate_limit_enabled() const;

private:
    friend class ConnectionLease;
    void release_connection(const boost::asio::ip::address& normalized) noexcept;

    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t max_rate_limit_entries = 65536;

    struct Bucket {
        double tokens = 0.0;
        Clock::time_point last_refill{};
    };

    DosConfig config_;

    std::mutex conn_mutex_;
    std::size_t active_connections_ = 0;
    std::map<boost::asio::ip::address, std::size_t> per_ip_connections_;

    std::mutex rate_mutex_;
    std::map<boost::asio::ip::address, Bucket> rate_buckets_;
};
