#pragma once

#include <array>
#include <boost/asio/ip/address.hpp>
#include <cstdint>
#include <filesystem>
#include <shared_mutex>
#include <unordered_set>
#include <vector>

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
    void reload();

    bool enabled() const;
    bool is_allowed(const boost::asio::ip::address& address) const;

    static IpList parse_file(const std::filesystem::path& path);

private:
    std::filesystem::path whitelist_path_;
    std::filesystem::path blacklist_path_;
    bool whitelist_enabled_ = false;
    bool blacklist_enabled_ = false;
    mutable std::shared_mutex mutex_;
    IpList whitelist_;
    IpList blacklist_;
};
