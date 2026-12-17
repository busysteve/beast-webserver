#include "dos_guard.hpp"

#include <algorithm>
#include <cmath>

namespace net = boost::asio;

namespace {

net::ip::address normalize_address(const net::ip::address& address) {
    if (address.is_v6()) {
        auto v6 = address.to_v6();
        if (v6.is_v4_mapped())
            return net::ip::make_address_v4(net::ip::v4_mapped, v6);
    }
    return address;
}

} // namespace

ConnectionLease::~ConnectionLease() {
    if (guard_) guard_->release_connection(ip_);
}

ConnectionLease& ConnectionLease::operator=(ConnectionLease&& other) noexcept {
    if (this != &other) {
        if (guard_) guard_->release_connection(ip_);
        guard_ = other.guard_;
        ip_ = std::move(other.ip_);
        other.guard_ = nullptr;
    }
    return *this;
}

void DosGuard::configure(const DosConfig& config) {
    {
        std::lock_guard lock(conn_mutex_);
        config_ = config;
        active_connections_ = 0;
        per_ip_connections_.clear();
    }
    {
        std::lock_guard lock(rate_mutex_);
        rate_buckets_.clear();
    }
}

ConnectionLease DosGuard::try_acquire_connection(const net::ip::address& address) {
    auto normalized = normalize_address(address);
    std::lock_guard lock(conn_mutex_);
    if (active_connections_ >= config_.max_connections) return {};
    auto& count = per_ip_connections_[normalized];
    if (count >= config_.max_connections_per_ip) {
        if (count == 0) per_ip_connections_.erase(normalized);
        return {};
    }
    ++active_connections_;
    ++count;
    return ConnectionLease(this, normalized);
}

void DosGuard::release_connection(const net::ip::address& normalized) noexcept {
    std::lock_guard lock(conn_mutex_);
    if (active_connections_ > 0) --active_connections_;
    auto it = per_ip_connections_.find(normalized);
    if (it != per_ip_connections_.end()) {
        if (it->second <= 1)
            per_ip_connections_.erase(it);
        else
            --it->second;
    }
}

bool DosGuard::rate_limit_enabled() const {
    return config_.rate_limit_enabled;
}

bool DosGuard::allow_request(const net::ip::address& address, long long& retry_after_seconds) {
    retry_after_seconds = 0;
    if (!config_.rate_limit_enabled) return true;

    auto normalized = normalize_address(address);
    const auto now = Clock::now();
    const double capacity = static_cast<double>(config_.rate_limit_requests);
    const double window_s = static_cast<double>(config_.rate_limit_window.count());
    const double rate = capacity / window_s;

    std::lock_guard lock(rate_mutex_);
    auto it = rate_buckets_.find(normalized);
    if (it == rate_buckets_.end()) {
        if (rate_buckets_.size() >= max_rate_limit_entries) {
            std::erase_if(rate_buckets_, [&](const auto& entry) {
                return now - entry.second.last_refill >= config_.rate_limit_window;
            });
        }
        if (rate_buckets_.size() >= max_rate_limit_entries) {
            auto victim = std::min_element(
                rate_buckets_.begin(), rate_buckets_.end(),
                [](const auto& a, const auto& b) {
                    return a.second.last_refill < b.second.last_refill;
                });
            if (victim != rate_buckets_.end()) rate_buckets_.erase(victim);
        }
        rate_buckets_.emplace(normalized, Bucket{capacity - 1.0, now});
        return true;
    }

    auto& bucket = it->second;
    double elapsed_s = std::chrono::duration<double>(now - bucket.last_refill).count();
    if (elapsed_s > 0.0) {
        bucket.tokens = std::min(capacity, bucket.tokens + elapsed_s * rate);
        bucket.last_refill = now;
    }

    if (bucket.tokens >= 1.0) {
        bucket.tokens -= 1.0;
        return true;
    }

    double needed = 1.0 - bucket.tokens;
    retry_after_seconds = std::max(1LL, static_cast<long long>(std::ceil(needed / rate)));
    return false;
}

void DosGuard::prune() {
    if (!config_.rate_limit_enabled) return;
    const auto now = Clock::now();
    std::lock_guard lock(rate_mutex_);
    std::erase_if(rate_buckets_, [&](const auto& entry) {
        return now - entry.second.last_refill >= config_.rate_limit_window;
    });
}
