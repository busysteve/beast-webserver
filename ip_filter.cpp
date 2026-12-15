#include "ip_filter.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <syncstream>

namespace net = boost::asio;
namespace fs = std::filesystem;

namespace {

net::ip::address normalize_address(const net::ip::address& address) {
    if (address.is_v6()) {
        auto v6 = address.to_v6();
        if (v6.is_v4_mapped())
            return net::ip::make_address_v4(net::ip::v4_mapped, v6);
    }
    return address;
}

std::string_view trim_entry(std::string_view line) {
    if (auto comment = line.find('#'); comment != line.npos)
        line = line.substr(0, comment);
    constexpr std::string_view whitespace = " \t\r\n";
    auto start = line.find_first_not_of(whitespace);
    if (start == line.npos) return {};
    auto end = line.find_last_not_of(whitespace);
    return line.substr(start, end - start + 1);
}

unsigned parse_prefix(std::string_view text, unsigned max_prefix) {
    if (text.empty()) throw std::runtime_error("Missing CIDR prefix length");
    unsigned value = 0;
    for (char c : text) {
        if (c < '0' || c > '9')
            throw std::runtime_error("Invalid CIDR prefix length");
        value = value * 10 + static_cast<unsigned>(c - '0');
        if (value > max_prefix)
            throw std::runtime_error("CIDR prefix length out of range");
    }
    return value;
}

void add_v4_entry(IpFilter::IpList& list, std::uint32_t value, unsigned prefix) {
    if (prefix == 32) {
        list.v4_exact.insert(value);
    } else {
        std::uint32_t mask = prefix == 0 ? 0u : (~std::uint32_t{0} << (32 - prefix));
        list.v4_cidrs.push_back({value & mask, mask});
    }
}

void add_v6_entry(IpFilter::IpList& list, const std::array<unsigned char, 16>& bytes, unsigned prefix) {
    if (prefix == 128) {
        list.v6_exact.push_back(bytes);
    } else {
        IpFilter::Ipv6Cidr cidr{};
        unsigned full_bytes = prefix / 8;
        unsigned remaining_bits = prefix % 8;
        for (unsigned i = 0; i < full_bytes; ++i) cidr.mask[i] = 0xFFu;
        if (remaining_bits > 0)
            cidr.mask[full_bytes] = static_cast<unsigned char>(0xFFu << (8 - remaining_bits));
        for (std::size_t i = 0; i < 16; ++i)
            cidr.network[i] = static_cast<unsigned char>(bytes[i] & cidr.mask[i]);
        list.v6_cidrs.push_back(cidr);
    }
}

} // namespace

bool IpFilter::IpList::contains(const net::ip::address& address) const {
    if (address.is_v4()) {
        auto value = address.to_v4().to_uint();
        if (v4_exact.contains(value)) return true;
        for (const auto& cidr : v4_cidrs) {
            if ((value & cidr.mask) == cidr.network) return true;
        }
        return false;
    }

    auto bytes = address.to_v6().to_bytes();
    if (std::binary_search(v6_exact.begin(), v6_exact.end(), bytes)) return true;
    for (const auto& cidr : v6_cidrs) {
        bool match = true;
        for (std::size_t i = 0; i < 16; ++i) {
            if ((bytes[i] & cidr.mask[i]) != cidr.network[i]) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

IpFilter::IpList IpFilter::parse_file(const fs::path& path) {
    std::error_code fs_ec;
    if (fs::is_directory(path, fs_ec))
        throw std::runtime_error("Cannot open " + path.string() + ": is a directory");

    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open " + path.string());

    IpList list;
    std::string line;
    unsigned number = 0;
    while (std::getline(input, line)) {
        ++number;
        auto token = trim_entry(line);
        if (token.empty()) continue;

        try {
            if (token.find_first_of(" \t\r") != token.npos)
                throw std::runtime_error("Unexpected trailing field");

            auto slash = token.find('/');
            std::string_view address_part = slash == token.npos ? token : token.substr(0, slash);
            if (address_part.empty())
                throw std::runtime_error("Invalid IP address");
            if (address_part.find('%') != address_part.npos)
                throw std::runtime_error("Scoped IPv6 addresses are not supported");

            boost::system::error_code ec;
            auto address = net::ip::make_address(std::string(address_part), ec);
            if (ec) throw std::runtime_error("Invalid IP address: " + std::string(address_part));

            if (slash == token.npos) {
                address = normalize_address(address);
                if (address.is_v4()) {
                    add_v4_entry(list, address.to_v4().to_uint(), 32);
                } else {
                    add_v6_entry(list, address.to_v6().to_bytes(), 128);
                }
            } else {
                auto prefix_part = token.substr(slash + 1);
                if (prefix_part.find('/') != prefix_part.npos)
                    throw std::runtime_error("Invalid CIDR entry");
                if (address.is_v4()) {
                    auto prefix = parse_prefix(prefix_part, 32);
                    add_v4_entry(list, address.to_v4().to_uint(), prefix);
                } else {
                    auto v6 = address.to_v6();
                    auto prefix = parse_prefix(prefix_part, 128);
                    if (v6.is_v4_mapped() && prefix >= 96) {
                        auto v4 = net::ip::make_address_v4(net::ip::v4_mapped, v6);
                        add_v4_entry(list, v4.to_uint(), prefix - 96);
                    } else {
                        add_v6_entry(list, v6.to_bytes(), prefix);
                    }
                }
            }
        } catch (const std::exception& error) {
            throw std::runtime_error(path.string() + ":" + std::to_string(number) + ": " + error.what());
        }
    }

    if (input.bad())
        throw std::runtime_error("Error reading " + path.string());

    std::sort(list.v6_exact.begin(), list.v6_exact.end());
    list.v6_exact.erase(std::unique(list.v6_exact.begin(), list.v6_exact.end()), list.v6_exact.end());
    return list;
}

void IpFilter::configure(const fs::path& whitelist_path, const fs::path& blacklist_path) {
    IpList new_whitelist;
    IpList new_blacklist;
    bool has_whitelist = !whitelist_path.empty();
    bool has_blacklist = !blacklist_path.empty();

    if (has_whitelist) new_whitelist = parse_file(whitelist_path);
    if (has_blacklist) new_blacklist = parse_file(blacklist_path);

    std::unique_lock lock(mutex_);
    whitelist_path_ = whitelist_path;
    blacklist_path_ = blacklist_path;
    whitelist_enabled_ = has_whitelist;
    blacklist_enabled_ = has_blacklist;
    whitelist_ = std::move(new_whitelist);
    blacklist_ = std::move(new_blacklist);
}

void IpFilter::reload() {
    if (whitelist_enabled_) {
        try {
            auto updated = parse_file(whitelist_path_);
            std::unique_lock lock(mutex_);
            whitelist_ = std::move(updated);
        } catch (const std::exception& error) {
            std::osyncstream(std::cerr)
                << "IP whitelist reload failed (" << error.what() << "); keeping previous list\n";
        }
    }
    if (blacklist_enabled_) {
        try {
            auto updated = parse_file(blacklist_path_);
            std::unique_lock lock(mutex_);
            blacklist_ = std::move(updated);
        } catch (const std::exception& error) {
            std::osyncstream(std::cerr)
                << "IP blacklist reload failed (" << error.what() << "); keeping previous list\n";
        }
    }
}

bool IpFilter::enabled() const {
    return whitelist_enabled_ || blacklist_enabled_;
}

bool IpFilter::is_allowed(const net::ip::address& address) const {
    if (!whitelist_enabled_ && !blacklist_enabled_) return true;
    auto normalized = normalize_address(address);
    std::shared_lock lock(mutex_);
    if (blacklist_enabled_ && blacklist_.contains(normalized)) return false;
    if (whitelist_enabled_ && !whitelist_.contains(normalized)) return false;
    return true;
}
