#pragma once

#include "dos_guard.hpp"
#include "ip_filter.hpp"
#include "logger.hpp"
#include "proxy.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct ProxyRoute {
    std::string prefix;
    std::vector<std::string> segments;
    std::unique_ptr<ProxyUpstream> upstream;
};

struct UploadRoute {
    std::string prefix;
    std::vector<std::string> segments;
    std::filesystem::path directory;
    std::uint64_t max_bytes = 0; // 0 = inherit Config::max_body_size
};

struct Site {
    std::filesystem::path root;
    std::filesystem::path cgi;
    std::unique_ptr<ProxyUpstream> proxy;
    std::vector<ProxyRoute> routes;
    std::vector<UploadRoute> uploads;
    std::unique_ptr<boost::asio::ssl::context> tls;
};

struct BlockAction {
    bool close = false;
    bool ascii = false;
    unsigned status = 403;
};

struct CgiConfig {
    std::uint64_t max_output_bytes = 8ULL * 1024ULL * 1024ULL;
    std::uint64_t max_header_bytes = 16ULL * 1024ULL;
    std::chrono::seconds timeout{10};
    unsigned max_concurrent = 0; // 0 = auto (clamp(threads * 2, 4, 32))
};

struct Config {
    std::map<std::string, Site, std::less<>> sites;
    std::vector<std::pair<boost::asio::ip::tcp::endpoint, bool>> listeners;
    boost::asio::ssl::context* default_tls = nullptr;
    std::string default_tls_name;
    std::chrono::seconds proxy_timeout{15};
    std::uint64_t max_body_size = 1024ULL * 1024ULL;
    std::uint64_t max_allowed_body_size = 1024ULL * 1024ULL;
    CgiConfig cgi;
    std::filesystem::path ip_whitelist;
    std::filesystem::path ip_blacklist;
    std::chrono::seconds ip_list_interval{60};
    AutoBlacklistConfig auto_blacklist;
    SubnetBlacklistConfig subnet_blacklist;
    SubnetAutoDetectConfig subnet_auto_detect;
    BlockAction block_action;
    std::optional<BlockAction> subnet_block_action;
    DosConfig dos;
    LogConfig log;
    std::optional<boost::asio::ip::tcp::endpoint> ui_endpoint;
    bool ui_log = true;
};

std::string lower(std::string_view value);
bool hostname(std::string_view name);
void load_config(Config& config, const std::filesystem::path& path);
