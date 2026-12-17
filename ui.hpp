#pragma once

#include "ip_filter.hpp"

#include <array>
#include <boost/beast/http.hpp>
#include <chrono>
#include <cstdint>
#include <mutex>

struct HitCounts {
    std::uint64_t good = 0;
    std::uint64_t bad = 0;
};

struct MetricsSnapshot {
    long long server_uptime_seconds = 0;
    std::chrono::system_clock::time_point server_started_at{};
    long long system_uptime_seconds = 0;
    HitCounts last_hour;
    HitCounts last_24h;
};

class ServerMetrics {
public:
    ServerMetrics();

    void record_hit(unsigned status);
    MetricsSnapshot snapshot() const;

private:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t minutes_per_day = 24 * 60;

    struct MinuteBucket {
        std::int64_t minute = -1;
        std::uint64_t good = 0;
        std::uint64_t bad = 0;
    };

    Clock::time_point started_steady_;
    std::chrono::system_clock::time_point started_wall_;
    mutable std::mutex mutex_;
    std::array<MinuteBucket, minutes_per_day> buckets_{};
};

boost::beast::http::response<boost::beast::http::string_body> handle_ui_request(
    const boost::beast::http::request<boost::beast::http::string_body>& request,
    const IpFilter& ip_filter,
    const ServerMetrics& metrics,
    std::chrono::seconds reload_interval);
