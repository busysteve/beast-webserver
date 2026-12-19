#include "ip_filter.hpp"
#include "logger.hpp"

#include <algorithm>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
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

std::string current_utc_iso() {
    auto now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    std::ostringstream out;
    out << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

net::ip::address mask_to_subnet(
    const net::ip::address& normalized, unsigned v4_prefix, unsigned v6_prefix) {
    if (normalized.is_v4()) {
        std::uint32_t mask = v4_prefix == 0 ? 0u : (~std::uint32_t{0} << (32 - v4_prefix));
        return net::ip::address_v4(normalized.to_v4().to_uint() & mask);
    }
    auto bytes = normalized.to_v6().to_bytes();
    unsigned full_bytes = v6_prefix / 8;
    unsigned remaining_bits = v6_prefix % 8;
    for (unsigned i = full_bytes; i < 16; ++i) {
        if (i == full_bytes && remaining_bits > 0) {
            auto mask = static_cast<unsigned char>(0xFFu << (8 - remaining_bits));
            bytes[i] = static_cast<unsigned char>(bytes[i] & mask);
        } else {
            bytes[i] = 0;
        }
    }
    return net::ip::address_v6(bytes);
}

std::string format_subnet(
    const net::ip::address& network, unsigned v4_prefix, unsigned v6_prefix) {
    unsigned prefix = network.is_v4() ? v4_prefix : v6_prefix;
    return network.to_string() + "/" + std::to_string(prefix);
}

struct OffenseUpdate {
    bool newly_blocked = false;
    bool promote_permanent = false;
    unsigned times_blocked = 0;
};

template<class Clock>
OffenseUpdate update_offense_map(
    std::map<net::ip::address, std::pair<unsigned, typename Clock::time_point>>& active_map,
    std::map<net::ip::address, std::pair<unsigned, typename Clock::time_point>>& block_counts,
    const net::ip::address& key,
    typename Clock::time_point now,
    unsigned max_count,
    std::chrono::seconds age,
    std::chrono::seconds block_duration,
    unsigned permanent_after,
    bool blacklist_enabled,
    std::size_t max_entries) {
    OffenseUpdate result;
    auto it = active_map.find(key);
    if (it == active_map.end()) {
        if (active_map.size() >= max_entries) {
            std::erase_if(active_map, [&](const auto& entry) {
                const auto& [cnt, ts] = entry.second;
                return cnt >= max_count ? (now - ts >= block_duration) : (now - ts >= age);
            });
        }
        if (active_map.size() >= max_entries) {
            auto victim = active_map.end();
            for (auto cand = active_map.begin(); cand != active_map.end(); ++cand) {
                bool cand_blocked = cand->second.first >= max_count;
                if (victim == active_map.end()) {
                    victim = cand;
                    continue;
                }
                bool victim_blocked = victim->second.first >= max_count;
                if (!cand_blocked && victim_blocked) {
                    victim = cand;
                } else if (cand_blocked == victim_blocked &&
                           cand->second.second < victim->second.second) {
                    victim = cand;
                }
            }
            if (victim != active_map.end()) active_map.erase(victim);
        }
        active_map.emplace(key, std::make_pair(1u, now));
        result.newly_blocked = (max_count == 1);
    } else {
        auto& [count, last_time] = it->second;
        if (count >= max_count) {
            if (now - last_time >= block_duration) {
                count = 1;
                last_time = now;
                result.newly_blocked = (max_count == 1);
            }
        } else if (now - last_time >= age) {
            count = 1;
            last_time = now;
            result.newly_blocked = (max_count == 1);
        } else {
            ++count;
            last_time = now;
            result.newly_blocked = (count == max_count);
        }
    }

    if (result.newly_blocked) {
        auto count_it = block_counts.find(key);
        if (count_it == block_counts.end()) {
            if (block_counts.size() >= max_entries) {
                auto victim = std::min_element(
                    block_counts.begin(), block_counts.end(),
                    [](const auto& a, const auto& b) {
                        return a.second.second < b.second.second;
                    });
                if (victim != block_counts.end()) block_counts.erase(victim);
            }
            result.times_blocked = 1;
            block_counts.emplace(key, std::make_pair(1u, now));
        } else {
            ++count_it->second.first;
            count_it->second.second = now;
            result.times_blocked = count_it->second.first;
        }
        if (permanent_after > 0 && blacklist_enabled && result.times_blocked >= permanent_after) {
            result.promote_permanent = true;
            active_map.erase(key);
            block_counts.erase(key);
        }
    }
    return result;
}

void append_blacklist_entry(
    const fs::path& path, const std::string& entry, const std::string& comment_tag,
    unsigned times_blocked) {
    bool need_leading_newline = false;
    {
        std::ifstream check(path, std::ios::binary | std::ios::ate);
        if (check && check.tellg() > 0) {
            check.seekg(-1, std::ios::end);
            char last = '\0';
            if (check.get(last) && last != '\n') need_leading_newline = true;
        }
    }
    std::ofstream out(path, std::ios::app);
    if (!out)
        throw std::runtime_error("Cannot open " + path.string() + " for appending");
    if (need_leading_newline) out << '\n';
    out << entry << " # " << comment_tag << " " << current_utc_iso()
        << " (" << times_blocked << (times_blocked == 1 ? " block" : " blocks") << ")\n";
    out.flush();
    if (!out)
        throw std::runtime_error("Failed writing to " + path.string());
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
    constexpr std::uintmax_t max_list_file_bytes = 16 * 1024 * 1024;
    auto size = fs::file_size(path, fs_ec);
    if (!fs_ec && size > max_list_file_bytes)
        throw std::runtime_error("IP list file " + path.string() + " exceeds 16 MiB limit");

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
            list.entries.emplace_back(token);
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
    auto now = std::chrono::system_clock::now();

    std::unique_lock lock(mutex_);
    whitelist_path_ = whitelist_path;
    blacklist_path_ = blacklist_path;
    whitelist_enabled_ = has_whitelist;
    blacklist_enabled_ = has_blacklist;
    whitelist_ = std::move(new_whitelist);
    blacklist_ = std::move(new_blacklist);
    whitelist_loaded_at_ = has_whitelist ? now : std::chrono::system_clock::time_point{};
    blacklist_loaded_at_ = has_blacklist ? now : std::chrono::system_clock::time_point{};
    whitelist_last_error_.clear();
    blacklist_last_error_.clear();
}

void IpFilter::configure_auto_blacklist(const AutoBlacklistConfig& config) {
    std::lock_guard lock(auto_mutex_);
    auto_config_ = config;
    auto_blacklist_.clear();
    auto_block_counts_.clear();
}

void IpFilter::configure_subnet_blacklist(const SubnetBlacklistConfig& config) {
    std::lock_guard lock(auto_mutex_);
    subnet_config_ = config;
    subnet_blacklist_.clear();
    subnet_block_counts_.clear();
}

void IpFilter::promote_to_permanent_blacklist(const net::ip::address& normalized,
                                              unsigned times_blocked) {
    if (!blacklist_enabled_ || blacklist_path_.empty()) return;
    const auto ip_str = normalized.to_string();
    std::lock_guard file_lock(blacklist_file_mutex_);

    bool already_blacklisted = false;
    {
        std::unique_lock lock(mutex_);
        if (blacklist_.contains(normalized)) {
            already_blacklisted = true;
        } else {
            if (normalized.is_v4()) {
                blacklist_.v4_exact.insert(normalized.to_v4().to_uint());
            } else {
                auto bytes = normalized.to_v6().to_bytes();
                auto pos = std::lower_bound(
                    blacklist_.v6_exact.begin(), blacklist_.v6_exact.end(), bytes);
                if (pos == blacklist_.v6_exact.end() || *pos != bytes)
                    blacklist_.v6_exact.insert(pos, bytes);
            }
            blacklist_.entries.push_back(ip_str);
            blacklist_loaded_at_ = std::chrono::system_clock::now();
        }
    }
    if (already_blacklisted) return;

    try {
        append_blacklist_entry(blacklist_path_, ip_str, "auto-blacklisted", times_blocked);
        log_line("Auto-blacklist: permanently blacklisted " + ip_str +
                 " in " + blacklist_path_.string() + " after " + std::to_string(times_blocked) +
                 (times_blocked == 1 ? " auto-block" : " auto-blocks"));
    } catch (const std::exception& error) {
        log_line("Auto-blacklist: failed to persist " + ip_str +
                 " (" + error.what() + "); blocked in memory");
    }
}

void IpFilter::promote_subnet_to_permanent_blacklist(const net::ip::address& network,
                                                     unsigned prefix,
                                                     unsigned times_blocked) {
    if (!blacklist_enabled_ || blacklist_path_.empty()) return;
    const auto cidr_str = network.to_string() + "/" + std::to_string(prefix);
    std::lock_guard file_lock(blacklist_file_mutex_);

    bool already_present = false;
    {
        std::unique_lock lock(mutex_);
        if (std::find(blacklist_.entries.begin(), blacklist_.entries.end(), cidr_str) !=
            blacklist_.entries.end()) {
            already_present = true;
        } else {
            if (network.is_v4()) {
                add_v4_entry(blacklist_, network.to_v4().to_uint(), prefix);
            } else {
                add_v6_entry(blacklist_, network.to_v6().to_bytes(), prefix);
            }
            blacklist_.entries.push_back(cidr_str);
            blacklist_loaded_at_ = std::chrono::system_clock::now();
        }
    }
    if (already_present) return;

    try {
        append_blacklist_entry(blacklist_path_, cidr_str, "subnet-blacklisted", times_blocked);
        log_line("Subnet-blacklist: permanently blacklisted " + cidr_str +
                 " in " + blacklist_path_.string() + " after " + std::to_string(times_blocked) +
                 (times_blocked == 1 ? " subnet-block" : " subnet-blocks"));
    } catch (const std::exception& error) {
        log_line("Subnet-blacklist: failed to persist " + cidr_str +
                 " (" + error.what() + "); blocked in memory");
    }
}

void IpFilter::reload() {
    if (whitelist_enabled_) {
        try {
            auto updated = parse_file(whitelist_path_);
            auto now = std::chrono::system_clock::now();
            std::unique_lock lock(mutex_);
            whitelist_ = std::move(updated);
            whitelist_loaded_at_ = now;
            whitelist_last_error_.clear();
        } catch (const std::exception& error) {
            {
                std::unique_lock lock(mutex_);
                whitelist_last_error_ = error.what();
            }
            log_line(std::string("IP whitelist reload failed (") + error.what() + "); keeping previous list");
        }
    }
    if (blacklist_enabled_) {
        std::lock_guard file_lock(blacklist_file_mutex_);
        try {
            auto updated = parse_file(blacklist_path_);
            auto now = std::chrono::system_clock::now();
            std::unique_lock lock(mutex_);
            blacklist_ = std::move(updated);
            blacklist_loaded_at_ = now;
            blacklist_last_error_.clear();
        } catch (const std::exception& error) {
            {
                std::unique_lock lock(mutex_);
                blacklist_last_error_ = error.what();
            }
            log_line(std::string("IP blacklist reload failed (") + error.what() + "); keeping previous list");
        }
    }
}

bool IpFilter::enabled() const {
    return whitelist_enabled_ || blacklist_enabled_;
}

bool IpFilter::auto_blacklist_enabled() const {
    return auto_config_.enabled;
}

bool IpFilter::subnet_blacklist_enabled() const {
    return subnet_config_.enabled;
}

bool IpFilter::is_whitelisted(const net::ip::address& address) const {
    if (!whitelist_enabled_) return false;
    auto normalized = normalize_address(address);
    std::shared_lock lock(mutex_);
    return whitelist_.contains(normalized);
}

IpDecision IpFilter::check(const net::ip::address& address) {
    if (!whitelist_enabled_ && !blacklist_enabled_ &&
        !auto_config_.enabled && !subnet_config_.enabled)
        return IpDecision::allow;
    auto normalized = normalize_address(address);
    if (whitelist_enabled_ || blacklist_enabled_) {
        std::shared_lock lock(mutex_);
        if (blacklist_enabled_ && blacklist_.contains(normalized))
            return IpDecision::blacklisted;
        if (whitelist_enabled_)
            return whitelist_.contains(normalized) ? IpDecision::allow : IpDecision::not_whitelisted;
    }
    if (!auto_config_.enabled && !subnet_config_.enabled) return IpDecision::allow;

    auto now = Clock::now();
    std::lock_guard lock(auto_mutex_);
    if (auto_config_.enabled) {
        auto it = auto_blacklist_.find(normalized);
        if (it != auto_blacklist_.end()) {
            const auto& [count, last_time] = it->second;
            if (count >= auto_config_.max_count) {
                if (now - last_time < auto_config_.block_duration)
                    return IpDecision::auto_blacklisted;
                auto_blacklist_.erase(it);
            } else if (now - last_time >= auto_config_.age) {
                auto_blacklist_.erase(it);
            }
        }
    }
    if (subnet_config_.enabled) {
        auto subnet = mask_to_subnet(
            normalized, subnet_config_.ipv4_prefix, subnet_config_.ipv6_prefix);
        auto it = subnet_blacklist_.find(subnet);
        if (it != subnet_blacklist_.end()) {
            const auto& [count, last_time] = it->second;
            if (count >= subnet_config_.max_count) {
                if (now - last_time < subnet_config_.block_duration)
                    return IpDecision::subnet_blacklisted;
                subnet_blacklist_.erase(it);
            } else if (now - last_time >= subnet_config_.age) {
                subnet_blacklist_.erase(it);
            }
        }
    }
    return IpDecision::allow;
}

bool IpFilter::is_allowed(const net::ip::address& address) {
    return check(address) == IpDecision::allow;
}

void IpFilter::record_offense(const net::ip::address& address) {
    if (!auto_config_.enabled && !subnet_config_.enabled) return;
    auto normalized = normalize_address(address);
    if (whitelist_enabled_) {
        std::shared_lock lock(mutex_);
        if (whitelist_.contains(normalized)) return;
    }

    auto now = Clock::now();
    OffenseUpdate ip_update;
    OffenseUpdate subnet_update;
    net::ip::address subnet_key;
    unsigned subnet_prefix = 0;

    {
        std::lock_guard lock(auto_mutex_);
        if (auto_config_.enabled) {
            ip_update = update_offense_map<Clock>(
                auto_blacklist_, auto_block_counts_, normalized, now,
                auto_config_.max_count, auto_config_.age, auto_config_.block_duration,
                auto_config_.permanent_after, blacklist_enabled_, max_auto_blacklist_entries);
        }
        if (subnet_config_.enabled) {
            subnet_key = mask_to_subnet(
                normalized, subnet_config_.ipv4_prefix, subnet_config_.ipv6_prefix);
            subnet_prefix = normalized.is_v4()
                ? subnet_config_.ipv4_prefix : subnet_config_.ipv6_prefix;
            subnet_update = update_offense_map<Clock>(
                subnet_blacklist_, subnet_block_counts_, subnet_key, now,
                subnet_config_.max_count, subnet_config_.age, subnet_config_.block_duration,
                subnet_config_.permanent_after, blacklist_enabled_, max_auto_blacklist_entries);
        }
    }

    if (ip_update.promote_permanent) {
        promote_to_permanent_blacklist(normalized, ip_update.times_blocked);
    } else if (ip_update.newly_blocked) {
        log_line("Auto-blacklist: blocking " + normalized.to_string() +
                 " for " + std::to_string(auto_config_.block_duration.count()) +
                 "s after " + std::to_string(auto_config_.max_count) + " error responses");
    }

    if (subnet_update.promote_permanent) {
        promote_subnet_to_permanent_blacklist(subnet_key, subnet_prefix, subnet_update.times_blocked);
    } else if (subnet_update.newly_blocked) {
        log_line("Subnet-blacklist: blocking " +
                 format_subnet(subnet_key, subnet_config_.ipv4_prefix, subnet_config_.ipv6_prefix) +
                 " for " + std::to_string(subnet_config_.block_duration.count()) +
                 "s after " + std::to_string(subnet_config_.max_count) + " error responses");
    }
}

void IpFilter::prune_auto_blacklist() {
    if (!auto_config_.enabled && !subnet_config_.enabled) return;
    auto now = Clock::now();
    std::lock_guard lock(auto_mutex_);
    if (auto_config_.enabled) {
        std::erase_if(auto_blacklist_, [&](const auto& entry) {
            const auto& [count, last_time] = entry.second;
            return count >= auto_config_.max_count
                ? (now - last_time >= auto_config_.block_duration)
                : (now - last_time >= auto_config_.age);
        });
    }
    if (subnet_config_.enabled) {
        std::erase_if(subnet_blacklist_, [&](const auto& entry) {
            const auto& [count, last_time] = entry.second;
            return count >= subnet_config_.max_count
                ? (now - last_time >= subnet_config_.block_duration)
                : (now - last_time >= subnet_config_.age);
        });
    }
}

IpFilterState IpFilter::snapshot(std::chrono::seconds reload_interval) const {
    IpFilterState state;
    state.reload_interval = reload_interval;
    {
        std::shared_lock lock(mutex_);
        state.whitelist_enabled = whitelist_enabled_;
        state.whitelist_path = whitelist_path_.string();
        state.whitelist_entries = whitelist_.entries;
        state.whitelist_loaded_at = whitelist_loaded_at_;
        state.whitelist_last_error = whitelist_last_error_;

        state.blacklist_enabled = blacklist_enabled_;
        state.blacklist_path = blacklist_path_.string();
        state.blacklist_entries = blacklist_.entries;
        state.blacklist_loaded_at = blacklist_loaded_at_;
        state.blacklist_last_error = blacklist_last_error_;
    }
    {
        auto now = Clock::now();
        std::lock_guard lock(auto_mutex_);
        state.auto_config = auto_config_;
        state.subnet_config = subnet_config_;
        if (auto_config_.enabled) {
            for (const auto& [ip, record] : auto_blacklist_) {
                const auto& [count, last_time] = record;
                auto elapsed = now - last_time;
                bool blocked = count >= auto_config_.max_count;
                auto limit = blocked ? auto_config_.block_duration : auto_config_.age;
                if (elapsed >= limit) continue;
                auto elapsed_s = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
                auto remaining_s = std::chrono::duration_cast<std::chrono::seconds>(limit - elapsed).count();
                unsigned block_count = 0;
                if (auto bc = auto_block_counts_.find(ip); bc != auto_block_counts_.end())
                    block_count = bc->second.first;
                state.auto_entries.push_back({
                    ip.to_string(),
                    count,
                    block_count,
                    blocked,
                    elapsed_s < 0 ? 0 : elapsed_s,
                    remaining_s < 0 ? 0 : remaining_s
                });
            }
        }
        if (subnet_config_.enabled) {
            for (const auto& [subnet, record] : subnet_blacklist_) {
                const auto& [count, last_time] = record;
                auto elapsed = now - last_time;
                bool blocked = count >= subnet_config_.max_count;
                auto limit = blocked ? subnet_config_.block_duration : subnet_config_.age;
                if (elapsed >= limit) continue;
                auto elapsed_s = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
                auto remaining_s = std::chrono::duration_cast<std::chrono::seconds>(limit - elapsed).count();
                unsigned block_count = 0;
                if (auto bc = subnet_block_counts_.find(subnet); bc != subnet_block_counts_.end())
                    block_count = bc->second.first;
                state.subnet_entries.push_back({
                    format_subnet(subnet, subnet_config_.ipv4_prefix, subnet_config_.ipv6_prefix),
                    count,
                    block_count,
                    blocked,
                    elapsed_s < 0 ? 0 : elapsed_s,
                    remaining_s < 0 ? 0 : remaining_s
                });
            }
        }
    }
    auto entry_cmp = [](const AutoBlacklistEntryState& a, const AutoBlacklistEntryState& b) {
        if (a.blocked != b.blocked) return a.blocked > b.blocked;
        if (a.count != b.count) return a.count > b.count;
        if (a.seconds_since_last != b.seconds_since_last)
            return a.seconds_since_last < b.seconds_since_last;
        return a.ip < b.ip;
    };
    std::sort(state.auto_entries.begin(), state.auto_entries.end(), entry_cmp);
    std::sort(state.subnet_entries.begin(), state.subnet_entries.end(), entry_cmp);
    return state;
}
