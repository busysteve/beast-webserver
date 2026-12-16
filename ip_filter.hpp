#pragma once

#include <array>
#include <boost/asio/ip/address.hpp>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <unordered_set>
#include <utility>
#include <vector>

struct AutoBlacklistConfig {
    bool enabled = false;
    unsigned max_count = 0;
    std::chrono::seconds age{0};
    std::chrono::seconds block_duration{0};
};

class IpFilter {
public:
    struct Ipv4Cidr {
        std::uint32_t network;
        std::uint32_t mask;
    };

    struct Ipv6Cidr {
        std::array<unsigned char, 16> network;
        std::array<unsigned char, 16> mask;
    };

    struct IpList {
        std::unordered_set<std::uint32_t> v4_exact;
        std::vector<Ipv4Cidr> v4_cidrs;
        std::vector<std::array<unsigned char, 16>> v6_exact;
        std::vector<Ipv6Cidr> v6_cidrs;

        bool contains(const boost::asio::ip::address& address) const;
    };

    void configure(const std::filesystem::path& whitelist_path,
                   const std::filesystem::path& blacklist_path);
    void configure_auto_blacklist(const AutoBlacklistConfig& config);
    void reload();

    bool enabled() const;
    bool auto_blacklist_enabled() const;
    bool is_allowed(const boost::asio::ip::address& address);
    void record_offense(const boost::asio::ip::address& address);
    void prune_auto_blacklist();

    static IpList parse_file(const std::filesystem::path& path);

private:
    using Clock = std::chrono::steady_clock;

    std::filesystem::path whitelist_path_;
    std::filesystem::path blacklist_path_;
    bool whitelist_enabled_ = false;
    bool blacklist_enabled_ = false;
    mutable std::shared_mutex mutex_;
    IpList whitelist_;
    IpList blacklist_;

    AutoBlacklistConfig auto_config_;
    mutable std::mutex auto_mutex_;
    std::map<boost::asio::ip::address, std::pair<unsigned, Clock::time_point>> auto_blacklist_;
};
