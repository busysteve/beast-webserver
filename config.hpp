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

struct Site {
    std::filesystem::path root;
    std::filesystem::path cgi;
    std::unique_ptr<ProxyUpstream> proxy;
    std::vector<ProxyRoute> routes;
    std::unique_ptr<boost::asio::ssl::context> tls;
};

struct BlockAction {
    bool close = false;
    bool ascii = false;
    unsigned status = 403;
};

struct Config {
    std::map<std::string, Site, std::less<>> sites;
    std::vector<std::pair<boost::asio::ip::tcp::endpoint, bool>> listeners;
    boost::asio::ssl::context* default_tls = nullptr;
    std::string default_tls_name;
    std::chrono::seconds proxy_timeout{15};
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
