#pragma once

#include <array>
#include <boost/asio/ip/address.hpp>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

enum class IpDecision {
    allow,
    blacklisted,
    auto_blacklisted,
    subnet_blacklisted,
    not_whitelisted
};

struct AutoBlacklistConfig {
    bool enabled = false;
    unsigned max_count = 0;
    std::chrono::seconds age{0};
    std::chrono::seconds block_duration{0};
    unsigned permanent_after = 0;
};

struct SubnetBlacklistConfig {
    bool enabled = false;
    unsigned ipv4_prefix = 24;
    unsigned ipv6_prefix = 64;
    unsigned max_count = 0;
    std::chrono::seconds age{0};
    std::chrono::seconds block_duration{0};
    unsigned permanent_after = 0;
};

struct AutoBlacklistEntryState {
    std::string ip;
    unsigned count = 0;
    unsigned block_count = 0;
    bool blocked = false;
    long long seconds_since_last = 0;
    long long seconds_remaining = 0;
};

struct IpFilterState {
    bool whitelist_enabled = false;
    std::string whitelist_path;
    std::vector<std::string> whitelist_entries;
    std::chrono::system_clock::time_point whitelist_loaded_at{};
    std::string whitelist_last_error;

    bool blacklist_enabled = false;
    std::string blacklist_path;
    std::vector<std::string> blacklist_entries;
    std::chrono::system_clock::time_point blacklist_loaded_at{};
    std::string blacklist_last_error;

    std::chrono::seconds reload_interval{0};

    AutoBlacklistConfig auto_config;
    std::vector<AutoBlacklistEntryState> auto_entries;

    SubnetBlacklistConfig subnet_config;
    std::vector<AutoBlacklistEntryState> subnet_entries;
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
        std::vector<std::string> entries;

        bool contains(const boost::asio::ip::address& address) const;
    };

    void configure(const std::filesystem::path& whitelist_path,
                   const std::filesystem::path& blacklist_path);
    void configure_auto_blacklist(const AutoBlacklistConfig& config);
    void configure_subnet_blacklist(const SubnetBlacklistConfig& config);
    void reload();

    bool enabled() const;
    bool auto_blacklist_enabled() const;
    bool subnet_blacklist_enabled() const;
    bool is_whitelisted(const boost::asio::ip::address& address) const;
    IpDecision check(const boost::asio::ip::address& address);
    bool is_allowed(const boost::asio::ip::address& address);
    void record_offense(const boost::asio::ip::address& address);
    void prune_auto_blacklist();
    IpFilterState snapshot(std::chrono::seconds reload_interval) const;

    static IpList parse_file(const std::filesystem::path& path);

private:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t max_auto_blacklist_entries = 65536;

    void promote_to_permanent_blacklist(const boost::asio::ip::address& normalized,
                                        unsigned times_blocked);
    void promote_subnet_to_permanent_blacklist(const boost::asio::ip::address& network,
                                               unsigned prefix,
                                               unsigned times_blocked);

    std::filesystem::path whitelist_path_;
    std::filesystem::path blacklist_path_;
    bool whitelist_enabled_ = false;
    bool blacklist_enabled_ = false;
    mutable std::shared_mutex mutex_;
    std::mutex blacklist_file_mutex_;
    IpList whitelist_;
    IpList blacklist_;
    std::chrono::system_clock::time_point whitelist_loaded_at_{};
    std::chrono::system_clock::time_point blacklist_loaded_at_{};
    std::string whitelist_last_error_;
    std::string blacklist_last_error_;

    AutoBlacklistConfig auto_config_;
    SubnetBlacklistConfig subnet_config_;
    mutable std::mutex auto_mutex_;
    std::map<boost::asio::ip::address, std::pair<unsigned, Clock::time_point>> auto_blacklist_;
    std::map<boost::asio::ip::address, std::pair<unsigned, Clock::time_point>> auto_block_counts_;
    std::map<boost::asio::ip::address, std::pair<unsigned, Clock::time_point>> subnet_blacklist_;
    std::map<boost::asio::ip::address, std::pair<unsigned, Clock::time_point>> subnet_block_counts_;
};
