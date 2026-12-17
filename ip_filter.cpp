#include "ip_filter.hpp"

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
        bool need_leading_newline = false;
        {
            std::ifstream check(blacklist_path_, std::ios::binary | std::ios::ate);
            if (check && check.tellg() > 0) {
                check.seekg(-1, std::ios::end);
                char last = '\0';
                if (check.get(last) && last != '\n') need_leading_newline = true;
            }
        }
        std::ofstream out(blacklist_path_, std::ios::app);
        if (!out)
            throw std::runtime_error("Cannot open " + blacklist_path_.string() + " for appending");
        if (need_leading_newline) out << '\n';
        out << ip_str << " # auto-blacklisted " << current_utc_iso()
            << " (" << times_blocked << (times_blocked == 1 ? " block" : " blocks") << ")\n";
        out.flush();
        if (!out)
            throw std::runtime_error("Failed writing to " + blacklist_path_.string());
        std::osyncstream(std::cerr)
            << "Auto-blacklist: permanently blacklisted " << ip_str
            << " in " << blacklist_path_.string()
            << " after " << times_blocked
            << (times_blocked == 1 ? " auto-block\n" : " auto-blocks\n");
    } catch (const std::exception& error) {
        std::osyncstream(std::cerr)
            << "Auto-blacklist: failed to persist " << ip_str
            << " (" << error.what() << "); blocked in memory\n";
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
            std::osyncstream(std::cerr)
                << "IP whitelist reload failed (" << error.what() << "); keeping previous list\n";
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
            std::osyncstream(std::cerr)
                << "IP blacklist reload failed (" << error.what() << "); keeping previous list\n";
        }
    }
}

bool IpFilter::enabled() const {
    return whitelist_enabled_ || blacklist_enabled_;
}

bool IpFilter::auto_blacklist_enabled() const {
    return auto_config_.enabled;
}

bool IpFilter::is_whitelisted(const net::ip::address& address) const {
    if (!whitelist_enabled_) return false;
    auto normalized = normalize_address(address);
    std::shared_lock lock(mutex_);
    return whitelist_.contains(normalized);
}

IpDecision IpFilter::check(const net::ip::address& address) {
    if (!whitelist_enabled_ && !blacklist_enabled_ && !auto_config_.enabled)
        return IpDecision::allow;
    auto normalized = normalize_address(address);
    if (whitelist_enabled_ || blacklist_enabled_) {
        std::shared_lock lock(mutex_);
        if (blacklist_enabled_ && blacklist_.contains(normalized))
            return IpDecision::blacklisted;
        if (whitelist_enabled_)
            return whitelist_.contains(normalized) ? IpDecision::allow : IpDecision::not_whitelisted;
    }
    if (!auto_config_.enabled) return IpDecision::allow;

    auto now = Clock::now();
    std::lock_guard lock(auto_mutex_);
    auto it = auto_blacklist_.find(normalized);
    if (it == auto_blacklist_.end()) return IpDecision::allow;

    const auto& [count, last_time] = it->second;
    if (count >= auto_config_.max_count) {
        if (now - last_time < auto_config_.block_duration)
            return IpDecision::auto_blacklisted;
        auto_blacklist_.erase(it);
        return IpDecision::allow;
    }
    if (now - last_time >= auto_config_.age) {
        auto_blacklist_.erase(it);
    }
    return IpDecision::allow;
}

bool IpFilter::is_allowed(const net::ip::address& address) {
    return check(address) == IpDecision::allow;
}

void IpFilter::record_offense(const net::ip::address& address) {
    if (!auto_config_.enabled) return;
    auto normalized = normalize_address(address);
    if (whitelist_enabled_) {
        std::shared_lock lock(mutex_);
        if (whitelist_.contains(normalized)) return;
    }

    auto now = Clock::now();
    bool newly_blocked = false;
    bool promote_permanent = false;
    unsigned times_blocked = 0;
    {
        std::lock_guard lock(auto_mutex_);
        auto it = auto_blacklist_.find(normalized);
        if (it == auto_blacklist_.end()) {
            if (auto_blacklist_.size() >= max_auto_blacklist_entries) {
                std::erase_if(auto_blacklist_, [&](const auto& entry) {
                    const auto& [cnt, ts] = entry.second;
                    return cnt >= auto_config_.max_count
                        ? (now - ts >= auto_config_.block_duration)
                        : (now - ts >= auto_config_.age);
                });
            }
            if (auto_blacklist_.size() >= max_auto_blacklist_entries) {
                auto victim = auto_blacklist_.end();
                for (auto cand = auto_blacklist_.begin(); cand != auto_blacklist_.end(); ++cand) {
                    bool cand_blocked = cand->second.first >= auto_config_.max_count;
                    if (victim == auto_blacklist_.end()) {
                        victim = cand;
                        continue;
                    }
                    bool victim_blocked = victim->second.first >= auto_config_.max_count;
                    if (!cand_blocked && victim_blocked) {
                        victim = cand;
                    } else if (cand_blocked == victim_blocked &&
                               cand->second.second < victim->second.second) {
                        victim = cand;
                    }
                }
                if (victim != auto_blacklist_.end()) auto_blacklist_.erase(victim);
            }
            auto_blacklist_.emplace(normalized, std::make_pair(1u, now));
            newly_blocked = (auto_config_.max_count == 1);
        } else {
            auto& [count, last_time] = it->second;
            if (count >= auto_config_.max_count) {
                if (now - last_time >= auto_config_.block_duration) {
                    count = 1;
                    last_time = now;
                    newly_blocked = (auto_config_.max_count == 1);
                }
            } else if (now - last_time >= auto_config_.age) {
                count = 1;
                last_time = now;
                newly_blocked = (auto_config_.max_count == 1);
            } else {
                ++count;
                last_time = now;
                newly_blocked = (count == auto_config_.max_count);
            }
        }
        if (newly_blocked) {
            auto count_it = auto_block_counts_.find(normalized);
            if (count_it == auto_block_counts_.end()) {
                if (auto_block_counts_.size() >= max_auto_blacklist_entries) {
                    auto victim = std::min_element(
                        auto_block_counts_.begin(), auto_block_counts_.end(),
                        [](const auto& a, const auto& b) {
                            return a.second.second < b.second.second;
                        });
                    if (victim != auto_block_counts_.end()) auto_block_counts_.erase(victim);
                }
                times_blocked = 1;
                auto_block_counts_.emplace(normalized, std::make_pair(1u, now));
            } else {
                ++count_it->second.first;
                count_it->second.second = now;
                times_blocked = count_it->second.first;
            }
            if (auto_config_.permanent_after > 0 && blacklist_enabled_ &&
                times_blocked >= auto_config_.permanent_after) {
                promote_permanent = true;
                auto_blacklist_.erase(normalized);
                auto_block_counts_.erase(normalized);
            }
        }
    }
    if (promote_permanent) {
        promote_to_permanent_blacklist(normalized, times_blocked);
    } else if (newly_blocked) {
        std::osyncstream(std::cerr)
            << "Auto-blacklist: blocking " << normalized.to_string()
            << " for " << auto_config_.block_duration.count()
            << "s after " << auto_config_.max_count << " error responses\n";
    }
}

void IpFilter::prune_auto_blacklist() {
    if (!auto_config_.enabled) return;
    auto now = Clock::now();
    std::lock_guard lock(auto_mutex_);
    std::erase_if(auto_blacklist_, [&](const auto& entry) {
        const auto& [count, last_time] = entry.second;
        return count >= auto_config_.max_count
            ? (now - last_time >= auto_config_.block_duration)
            : (now - last_time >= auto_config_.age);
    });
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
    }
    std::sort(state.auto_entries.begin(), state.auto_entries.end(),
              [](const AutoBlacklistEntryState& a, const AutoBlacklistEntryState& b) {
                  if (a.blocked != b.blocked) return a.blocked > b.blocked;
                  if (a.count != b.count) return a.count > b.count;
                  if (a.seconds_since_last != b.seconds_since_last)
                      return a.seconds_since_last < b.seconds_since_last;
                  return a.ip < b.ip;
              });
    return state;
}
