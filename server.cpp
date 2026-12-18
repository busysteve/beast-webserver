#include "cgi.hpp"
#include "dos_guard.hpp"
#include "ip_filter.hpp"
#include "logger.hpp"
#include "proxy.hpp"
#include "ui.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <semaphore>
#include <sstream>
#include <stdexcept>
#include <syncstream>
#include <thread>
#include <variant>

namespace net = boost::asio;
namespace ssl = net::ssl;
namespace beast = boost::beast;
namespace fs = std::filesystem;
using net::ip::tcp;
using namespace std::chrono_literals;

using Request = http::request<http::string_body>;
using TextResponse = http::response<http::string_body>;
using FileResponse = http::response<http::file_body>;
using Response = std::variant<std::monostate, TextResponse, FileResponse>;
using TlsStream = beast::ssl_stream<beast::tcp_stream>;

struct ProxyRoute {
    std::string prefix;
    std::vector<std::string> segments;
    std::unique_ptr<ProxyUpstream> upstream;
};

struct Site {
    fs::path root;
    fs::path cgi;
    std::unique_ptr<ProxyUpstream> proxy;
    std::vector<ProxyRoute> routes;
    std::unique_ptr<ssl::context> tls;
};

struct Config {
    std::map<std::string, Site, std::less<>> sites;
    std::vector<std::pair<tcp::endpoint, bool>> listeners;
    ssl::context* default_tls = nullptr;
    std::string default_tls_name;
    std::chrono::seconds proxy_timeout{15};
    fs::path ip_whitelist;
    fs::path ip_blacklist;
    std::chrono::seconds ip_list_interval{60};
    AutoBlacklistConfig auto_blacklist;
    bool block_close = false;
    bool block_ascii = false;
    unsigned block_status = 403;
    DosConfig dos;
    LogConfig log;
    std::optional<tcp::endpoint> ui_endpoint;
    bool ui_log = true;
};

unsigned long long parse_uint_range(
    std::string_view text, unsigned long long min_val, unsigned long long max_val,
    const char* message) {
    if (text.empty()) throw std::runtime_error(message);
    unsigned long long value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') throw std::runtime_error(message);
        if (value > (max_val - static_cast<unsigned long long>(c - '0')) / 10)
            throw std::runtime_error(message);
        value = value * 10 + static_cast<unsigned long long>(c - '0');
    }
    if (value < min_val || value > max_val) throw std::runtime_error(message);
    return value;
}

std::string lower(std::string_view value) {
    std::string result(value);
    for (char& c : result)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}

std::uint64_t parse_log_size(std::string_view text) {
    constexpr const char* msg =
        "Expected logfile max size (1K-10G, e.g. 10, 10M, 512K, 1G, 4096B)";
    if (text.empty()) throw std::runtime_error(msg);
    std::size_t digits_end = 0;
    while (digits_end < text.size() && text[digits_end] >= '0' && text[digits_end] <= '9')
        ++digits_end;
    if (digits_end == 0) throw std::runtime_error(msg);

    auto suffix = lower(text.substr(digits_end));
    std::uint64_t multiplier = 1024ULL * 1024ULL;
    if (suffix == "b") {
        multiplier = 1ULL;
    } else if (suffix == "k" || suffix == "kb") {
        multiplier = 1024ULL;
    } else if (suffix.empty() || suffix == "m" || suffix == "mb") {
        multiplier = 1024ULL * 1024ULL;
    } else if (suffix == "g" || suffix == "gb") {
        multiplier = 1024ULL * 1024ULL * 1024ULL;
    } else {
        throw std::runtime_error(msg);
    }

    constexpr std::uint64_t min_bytes = 1024ULL;
    constexpr std::uint64_t max_bytes = 10ULL * 1024ULL * 1024ULL * 1024ULL;
    auto count = parse_uint_range(text.substr(0, digits_end), 1, max_bytes / multiplier, msg);
    std::uint64_t total = static_cast<std::uint64_t>(count) * multiplier;
    if (total < min_bytes || total > max_bytes) throw std::runtime_error(msg);
    return total;
}

bool hostname(std::string_view name) {
    return !name.empty() && name.size() <= 253 &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") == name.npos;
}

int choose_certificate(SSL* connection, int* alert, void* data) noexcept {
    try {
        const auto& config = *static_cast<const Config*>(data);
        const char* name = SSL_get_servername(connection, TLSEXT_NAMETYPE_host_name);
        if (!name) return SSL_TLSEXT_ERR_OK;
        auto site = config.sites.find(lower(name));
        if (site != config.sites.end() && site->second.tls &&
            SSL_set_SSL_CTX(connection, site->second.tls->native_handle()))
            return SSL_TLSEXT_ERR_OK;
        *alert = SSL_AD_UNRECOGNIZED_NAME;
    } catch (...) {
        *alert = SSL_AD_INTERNAL_ERROR;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

void configure_server_tls(Config& config, Site& site, const std::string& name,
                          const fs::path& base, const std::string& certificate,
                          const std::string& key) {
    if ((certificate == "-") != (key == "-"))
        throw std::runtime_error("A TLS site requires both a certificate and a key");
    if (certificate == "-") return;
    site.tls = std::make_unique<ssl::context>(ssl::context::tls_server);
    auto* context = site.tls->native_handle();
    if (!SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION))
        throw std::runtime_error("Could not set minimum TLS version");
    SSL_CTX_set_options(context, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
    site.tls->use_certificate_chain_file((base / certificate).string());
    site.tls->use_private_key_file((base / key).string(), ssl::context::pem);
    if (SSL_CTX_check_private_key(context) != 1)
        throw std::runtime_error("TLS certificate and key do not match");
    SSL_CTX_set_tlsext_servername_callback(context, choose_certificate);
    SSL_CTX_set_tlsext_servername_arg(context, &config);
    if (!config.default_tls) {
        config.default_tls = site.tls.get();
        config.default_tls_name = name;
    }
}

std::string parse_route_prefix(std::string_view raw, std::vector<std::string>& segments) {
    if (raw.empty() || raw.front() != '/')
        throw std::runtime_error("Route URI prefix must start with /");
    if (raw.find("//") != raw.npos)
        throw std::runtime_error("Invalid segment in route URI prefix");
    for (unsigned char c : raw) {
        if (c < 32 || c == 127 || c == '\\' || c == '?' || c == '#' || c == '%')
            throw std::runtime_error("Invalid character in route URI prefix");
    }
    if (raw.size() > 1 && raw.back() == '/') raw.remove_suffix(1);
    if (raw == "/") return "/";
    std::size_t pos = 1;
    while (pos <= raw.size()) {
        auto end = raw.find('/', pos);
        auto segment = raw.substr(pos, end == raw.npos ? raw.npos : end - pos);
        if (segment.empty() || segment == "." || segment == "..")
            throw std::runtime_error("Invalid segment in route URI prefix");
        segments.emplace_back(segment);
        if (end == raw.npos) break;
        pos = end + 1;
    }
    return std::string(raw);
}

void load_config(Config& config, const fs::path& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open " + path.string());
    auto base = fs::absolute(path).parent_path();
    struct PendingRoute {
        unsigned line;
        std::string host;
        ProxyRoute route;
    };
    std::vector<PendingRoute> pending_routes;
    std::string line;
    unsigned number = 0;
    while (std::getline(input, line)) {
        ++number;
        std::istringstream fields(line);
        std::string directive;
        if (!(fields >> directive) || directive.starts_with('#')) continue;
        try {
            if (directive == "http" || directive == "https") {
                std::string address, port_str;
                if (!(fields >> address >> port_str))
                    throw std::runtime_error("Expected an IP address and a port");
                auto port = static_cast<unsigned short>(
                    parse_uint_range(port_str, 1, 65535, "Expected an IP address and a port"));
                config.listeners.emplace_back(tcp::endpoint(net::ip::make_address(address), port),
                                              directive == "https");
            } else if (directive == "site") {
                std::string name, root, cgi, certificate, key;
                if (!(fields >> name >> std::quoted(root) >> std::quoted(cgi)
                             >> std::quoted(certificate) >> std::quoted(key)))
                    throw std::runtime_error("Expected hostname, document root, CGI root, certificate and key");
                name = lower(name);
                if (!hostname(name)) throw std::runtime_error("Invalid hostname");
                Site site;
                site.root = fs::canonical(base / root);
                if (cgi != "-") site.cgi = fs::canonical(base / cgi);
                if (!fs::is_directory(site.root) || (!site.cgi.empty() && !fs::is_directory(site.cgi)))
                    throw std::runtime_error("Site roots must be directories");
                configure_server_tls(config, site, name, base, certificate, key);
                if (!config.sites.emplace(name, std::move(site)).second)
                    throw std::runtime_error("Duplicate hostname");
            } else if (directive == "proxy") {
                std::string name, upstream, certificate, key, upstream_ca;
                if (!(fields >> name >> std::quoted(upstream)
                             >> std::quoted(certificate) >> std::quoted(key)))
                    throw std::runtime_error("Expected hostname, upstream URL, certificate and key");
                if (fields >> std::ws && !fields.eof()) {
                    if (!(fields >> std::quoted(upstream_ca)))
                        throw std::runtime_error("Invalid upstream CA field");
                }
                name = lower(name);
                if (!hostname(name)) throw std::runtime_error("Invalid hostname");
                Site site;
                fs::path ca_path;
                if (!upstream_ca.empty() && upstream_ca != "-") ca_path = base / upstream_ca;
                site.proxy = std::make_unique<ProxyUpstream>(parse_proxy_upstream(upstream, ca_path));
                configure_server_tls(config, site, name, base, certificate, key);
                if (!config.sites.emplace(name, std::move(site)).second)
                    throw std::runtime_error("Duplicate hostname");
            } else if (directive == "route") {
                std::string name, prefix, upstream, upstream_ca;
                if (!(fields >> name >> std::quoted(prefix) >> std::quoted(upstream)))
                    throw std::runtime_error("Expected hostname, URI prefix and upstream URL");
                if (fields >> std::ws && !fields.eof()) {
                    if (!(fields >> std::quoted(upstream_ca)))
                        throw std::runtime_error("Invalid upstream CA field");
                }
                name = lower(name);
                if (!hostname(name)) throw std::runtime_error("Invalid hostname");
                std::vector<std::string> segments;
                auto normalized_prefix = parse_route_prefix(prefix, segments);
                fs::path ca_path;
                if (!upstream_ca.empty() && upstream_ca != "-") ca_path = base / upstream_ca;
                ProxyRoute entry{
                    std::move(normalized_prefix),
                    std::move(segments),
                    std::make_unique<ProxyUpstream>(parse_proxy_upstream(upstream, ca_path, true))
                };
                pending_routes.push_back({number, std::move(name), std::move(entry)});
            } else if (directive == "proxy_timeout") {
                std::string seconds_str;
                if (!(fields >> seconds_str))
                    throw std::runtime_error("Expected a proxy timeout in seconds (1-3600)");
                auto seconds = parse_uint_range(
                    seconds_str, 1, 3600, "Expected a proxy timeout in seconds (1-3600)");
                config.proxy_timeout = std::chrono::seconds(seconds);
            } else if (directive == "threads") {
                std::string count_str;
                if (!(fields >> count_str))
                    throw std::runtime_error("Expected thread count (1-256)");
                config.dos.threads = static_cast<unsigned>(
                    parse_uint_range(count_str, 1, 256, "Expected thread count (1-256)"));
            } else if (directive == "max_connections") {
                std::string count_str;
                if (!(fields >> count_str))
                    throw std::runtime_error("Expected max_connections (1-10000)");
                config.dos.max_connections = static_cast<std::size_t>(
                    parse_uint_range(count_str, 1, 10000, "Expected max_connections (1-10000)"));
            } else if (directive == "max_connections_per_ip") {
                std::string count_str;
                if (!(fields >> count_str))
                    throw std::runtime_error("Expected max_connections_per_ip (1-1000)");
                config.dos.max_connections_per_ip = static_cast<std::size_t>(
                    parse_uint_range(count_str, 1, 1000, "Expected max_connections_per_ip (1-1000)"));
            } else if (directive == "read_timeout") {
                std::string seconds_str;
                if (!(fields >> seconds_str))
                    throw std::runtime_error("Expected read_timeout in seconds (1-300)");
                config.dos.read_timeout = std::chrono::seconds(
                    parse_uint_range(seconds_str, 1, 300, "Expected read_timeout in seconds (1-300)"));
            } else if (directive == "rate_limit") {
                std::string req_str, win_str;
                if (!(fields >> req_str >> win_str))
                    throw std::runtime_error(
                        "Expected rate_limit MAX_REQUESTS (1-100000) and WINDOW_SECONDS (1-3600)");
                auto reqs = static_cast<unsigned>(parse_uint_range(
                    req_str, 1, 100000,
                    "Expected rate_limit MAX_REQUESTS (1-100000) and WINDOW_SECONDS (1-3600)"));
                auto win = parse_uint_range(
                    win_str, 1, 3600,
                    "Expected rate_limit MAX_REQUESTS (1-100000) and WINDOW_SECONDS (1-3600)");
                config.dos.rate_limit_enabled = true;
                config.dos.rate_limit_requests = reqs;
                config.dos.rate_limit_window = std::chrono::seconds(win);
            } else if (directive == "ip_whitelist") {
                std::string file;
                if (!(fields >> std::quoted(file)) || file.empty())
                    throw std::runtime_error("Expected a whitelist file path");
                config.ip_whitelist = file == "-" ? fs::path{} : (base / file);
            } else if (directive == "ip_blacklist") {
                std::string file;
                if (!(fields >> std::quoted(file)) || file.empty())
                    throw std::runtime_error("Expected a blacklist file path");
                config.ip_blacklist = file == "-" ? fs::path{} : (base / file);
            } else if (directive == "ip_list_interval") {
                std::string seconds_str;
                if (!(fields >> seconds_str))
                    throw std::runtime_error("Expected an IP list reload interval in seconds (1-86400)");
                config.ip_list_interval = std::chrono::seconds(parse_uint_range(
                    seconds_str, 1, 86400, "Expected an IP list reload interval in seconds (1-86400)"));
            } else if (directive == "auto_blacklist") {
                std::string max_str, age_str, block_str, perm_str;
                constexpr const char* auto_msg =
                    "Expected auto_blacklist MAX_COUNT (1-100000), AGE_SECONDS (1-86400), BLOCK_SECONDS (1-604800), and optional PERM_COUNT (1-1000)";
                if (!(fields >> max_str >> age_str >> block_str))
                    throw std::runtime_error(auto_msg);
                auto max_count = static_cast<unsigned>(parse_uint_range(max_str, 1, 100000, auto_msg));
                auto age_seconds = parse_uint_range(age_str, 1, 86400, auto_msg);
                auto block_seconds = parse_uint_range(block_str, 1, 604800, auto_msg);
                unsigned permanent_after = 0;
                if (fields >> perm_str) {
                    if (perm_str != "-") {
                        permanent_after = static_cast<unsigned>(
                            parse_uint_range(perm_str, 1, 1000, auto_msg));
                    }
                }
                config.auto_blacklist = {
                    true,
                    max_count,
                    std::chrono::seconds(age_seconds),
                    std::chrono::seconds(block_seconds),
                    permanent_after
                };
            } else if (directive == "block_response") {
                std::string value;
                constexpr const char* msg =
                    "Expected block_response close, finger [400-599], or HTTP status code (400-599)";
                if (!(fields >> value)) throw std::runtime_error(msg);
                auto mode = lower(value);
                if (mode == "close") {
                    config.block_close = true;
                    config.block_ascii = false;
                } else if (mode == "finger" || mode == "ascii") {
                    config.block_close = false;
                    config.block_ascii = true;
                    config.block_status = 403;
                    std::string code_str;
                    if (fields >> code_str) {
                        config.block_status = static_cast<unsigned>(
                            parse_uint_range(code_str, 400, 599, msg));
                    }
                } else {
                    config.block_status = static_cast<unsigned>(
                        parse_uint_range(value, 400, 599, msg));
                    config.block_close = false;
                    config.block_ascii = false;
                }
            } else if (directive == "ui_port") {
                std::string first, second;
                if (!(fields >> first))
                    throw std::runtime_error("Expected [IP] PORT for ui_port");
                if (first == "-" && !(fields >> second)) {
                    config.ui_endpoint.reset();
                } else {
                    std::string ip_str = "127.0.0.1";
                    std::string port_str = first;
                    if (!second.empty() || (fields >> second)) {
                        ip_str = first;
                        port_str = second;
                    }
                    auto port = static_cast<unsigned short>(
                        parse_uint_range(port_str, 1, 65535, "Expected a port between 1 and 65535"));
                    config.ui_endpoint = tcp::endpoint(net::ip::make_address(ip_str), port);
                }
            } else if (directive == "ui_log") {
                std::string value;
                if (!(fields >> value))
                    throw std::runtime_error("Expected ui_log on|off");
                auto flag = lower(value);
                if (flag == "on" || flag == "true" || flag == "1")
                    config.ui_log = true;
                else if (flag == "off" || flag == "false" || flag == "0")
                    config.ui_log = false;
                else
                    throw std::runtime_error("Expected ui_log on|off");
            } else if (directive == "logfile") {
                std::string file, size_str, count_str;
                if (!(fields >> std::quoted(file)) || file.empty())
                    throw std::runtime_error("Expected logfile PATH [MAX_SIZE [MAX_FILES]]");
                if (file == "-") {
                    config.log = {};
                } else {
                    LogConfig log_cfg;
                    log_cfg.path = base / file;
                    if (fields >> size_str) {
                        log_cfg.max_bytes = parse_log_size(size_str);
                        if (fields >> count_str) {
                            log_cfg.max_files = static_cast<unsigned>(parse_uint_range(
                                count_str, 0, 100, "Expected logfile MAX_FILES (0-100)"));
                        }
                    }
                    config.log = std::move(log_cfg);
                }
            } else {
                throw std::runtime_error("Unknown directive " + directive);
            }
            std::string extra;
            if (fields >> extra) throw std::runtime_error("Unexpected trailing field");
        } catch (const std::exception& error) {
            throw std::runtime_error(path.string() + ":" + std::to_string(number) + ": " + error.what());
        }
    }
    for (auto& pending : pending_routes) {
        auto site = config.sites.find(pending.host);
        if (site == config.sites.end())
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Route references unknown host " + pending.host);
        auto& routes = site->second.routes;
        auto duplicate = std::any_of(routes.begin(), routes.end(), [&](const ProxyRoute& existing) {
            return existing.prefix == pending.route.prefix;
        });
        if (duplicate)
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Duplicate route prefix " + pending.route.prefix);
        routes.push_back(std::move(pending.route));
    }
    for (auto& [name, site] : config.sites) {
        std::sort(site.routes.begin(), site.routes.end(),
                  [](const ProxyRoute& a, const ProxyRoute& b) {
                      if (a.segments.size() != b.segments.size())
                          return a.segments.size() > b.segments.size();
                      return a.prefix.size() > b.prefix.size();
                  });
    }
    if (config.sites.empty() || config.listeners.empty())
        throw std::runtime_error("Configure at least one site and listener");
    for (const auto& [endpoint, tls] : config.listeners)
        if (tls && !config.default_tls)
            throw std::runtime_error("HTTPS requires a site with a certificate");
    if (config.auto_blacklist.permanent_after > 0 && config.ip_blacklist.empty())
        throw std::runtime_error("auto_blacklist permanent ban requires ip_blacklist to be configured");
}

std::string host_name(const Request& request) {
    if (request.count(http::field::host) != 1) return {};
    std::string_view host = request[http::field::host];
    auto colon = host.find(':');
    if (colon != host.npos) {
        auto port = host.substr(colon + 1);
        if (port.empty() || port.find_first_not_of("0123456789") != port.npos) return {};
        host = host.substr(0, colon);
    }
    auto name = lower(host);
    return hostname(name) ? name : std::string{};
}

int hex_digit(char c) {
    constexpr std::string_view digits = "0123456789abcdefABCDEF";
    auto index = digits.find(c);
    if (index == digits.npos) return -1;
    return static_cast<int>(index >= 16 ? index - 6 : index);
}

std::string decode_path(std::string_view raw) {
    if (raw.empty() || raw.front() != '/') return {};
    std::string path;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        unsigned char c = raw[i];
        if (c == '%') {
            if (raw.size() - i < 3) return {};
            int high = hex_digit(raw[i + 1]), low = hex_digit(raw[i + 2]);
            if (high < 0 || low < 0) return {};
            c = static_cast<unsigned char>(16 * high + low);
            i += 2;
        }
        if (c < 32 || c == 127 || c == '\\' || c == '#') return {};
        path += static_cast<char>(c);
    }
    for (const auto& part : fs::path(path))
        if (part == "." || part == "..") return {};
    return path;
}

bool beneath(const fs::path& root, const fs::path& candidate) {
    auto [base, child] = std::mismatch(root.begin(), root.end(), candidate.begin(), candidate.end());
    return base == root.end() && child != candidate.end();
}

std::string_view mime_type(const fs::path& path) {
    static const std::map<std::string_view, std::string_view> types{
        {".htm", "text/html"}, 
        {".mp3", "audio/mpeg; charset=utf-8"}, 
        {".html", "text/html"}, {".css", "text/css; charset=utf-8"},
        {".js", "text/javascript; charset=utf-8"}, {".json", "application/json"},
        {".txt", "text/plain; charset=utf-8"}, {".svg", "image/svg+xml"},
        {".png", "image/png"}, {".jpg", "image/jpeg"}, {".jpeg", "image/jpeg"},
        {".gif", "image/gif"}, {".webp", "image/webp"}, {".ico", "image/x-icon"},
        {".pdf", "application/pdf"}, {".wasm", "application/wasm"}
    };
    auto extension = lower(path.extension().string());
    auto type = types.find(extension);
    return type == types.end() ? "application/octet-stream" : type->second;
}

TextResponse error_response_code(unsigned status_code, unsigned version) {
    TextResponse response;
    response.version(version);
    response.result(status_code);
    response.set(http::field::content_type, "text/plain");
    response.body() = std::string(response.reason()) + "\n";
    response.prepare_payload();
    return response;
}

TextResponse blocked_ascii_response(unsigned status_code, unsigned version) {
    TextResponse response;
    response.version(version);
    response.result(status_code);
    response.set(http::field::content_type, "text/html; charset=utf-8");
    const std::string heading = std::to_string(status_code) + " " + std::string(response.reason());
    constexpr std::string_view art = R"(                   ___
                  /   \
                  |   |
                  |   |
               ___|   |___
             /`   |   |   `\
            |  ___|   |___  |
            | /   |   |   \ |
         ___| |   |   |   | |
        /   | |   |   |   | |
       |    | `---'---'---' |
       |     \             /
        \                 /
         \               /
          \             /
           |           |)";
    std::ostringstream out;
    out << "<!doctype html>\n<html lang=\"en\">\n<head>\n"
        << "<meta charset=\"utf-8\">\n"
        << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        << "<title>" << heading << "</title>\n"
        << "<style>\n"
        << ":root{color-scheme:light dark}\n"
        << "body{margin:0;min-height:100vh;display:grid;place-items:center;"
        << "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        << "background:#111418;color:#e8edf2}\n"
        << "@media(prefers-color-scheme:light){body{background:#f6f7f9;color:#181c20}}\n"
        << "main{text-align:center;padding:24px}\n"
        << "pre{display:inline-block;text-align:left;font-size:16px;line-height:1.15;margin:0 0 16px}\n"
        << "h1{margin:0;font-size:1.15rem;font-weight:700}\n"
        << "</style>\n</head>\n<body>\n<main>\n<pre>\n"
        << art << "\n</pre>\n<h1>" << heading << "</h1>\n</main>\n</body>\n</html>\n";
    response.body() = out.str();
    response.prepare_payload();
    return response;
}

TextResponse error_response(http::status status, unsigned version) {
    return error_response_code(static_cast<unsigned>(status), version);
}

bool is_blacklist_decision(IpDecision decision) {
    return decision == IpDecision::blacklisted || decision == IpDecision::auto_blacklisted;
}

struct ConnectionInfo {
    std::string tls_name;
    std::string server_port;
    std::string remote_address;
    net::ip::address remote_ip;
};

std::string log_field(std::string_view value) {
    if (value.empty()) return "-";
    constexpr std::size_t max_length = 512;
    std::string field(value.substr(0, max_length));
    for (char& c : field)
        if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) >= 127)
            c = '?';
    if (value.size() > max_length) field += "...";
    return field;
}

void log_closed(const std::string& remote_address, bool tls) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    std::ostringstream out;
    out << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ")
        << " client=" << remote_address
        << " protocol=" << (tls ? "https" : "http")
        << " host=\"-\" method=\"-\" path=\"-\" status=close";
    log_line(out.str());
}

void log_response(const Request& request, const ConnectionInfo& info, unsigned status) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    const std::string_view target = request.target();
    const auto path = target.substr(0, target.find('?'));
    std::ostringstream out;
    out << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ")
        << " client=" << info.remote_address
        << " protocol=" << (info.tls_name.empty() ? "http" : "https")
        << " host=" << std::quoted(log_field(request[http::field::host]))
        << " method=" << std::quoted(log_field(request.method_string()))
        << " path=" << std::quoted(log_field(path))
        << " status=" << status;
    log_line(out.str());
}

bool valid_proxy_target(std::string_view target, http::verb method) {
    if (target.empty()) return false;
    if (target.front() != '/' && !(method == http::verb::options && target == "*"))
        return false;
    for (unsigned char c : target)
        if (c <= 32 || c == 127 || c == '#') return false;
    return true;
}

std::string decode_segment(std::string_view raw) {
    std::string decoded;
    decoded.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        unsigned char c = raw[i];
        if (c == '%' && raw.size() - i >= 3) {
            int high = hex_digit(raw[i + 1]), low = hex_digit(raw[i + 2]);
            if (high >= 0 && low >= 0) {
                c = static_cast<unsigned char>(16 * high + low);
                i += 2;
            }
        }
        decoded += static_cast<char>(c);
    }
    return decoded;
}

bool match_route_prefix(std::string_view raw_path, const ProxyRoute& entry,
                        std::string_view& suffix) {
    if (entry.segments.empty()) {
        suffix = raw_path;
        return true;
    }
    std::size_t pos = 0;
    for (const auto& expected : entry.segments) {
        if (pos >= raw_path.size() || raw_path[pos] != '/') return false;
        ++pos;
        auto end = raw_path.find('/', pos);
        if (end == raw_path.npos) end = raw_path.size();
        if (decode_segment(raw_path.substr(pos, end - pos)) != expected) return false;
        pos = end;
    }
    suffix = raw_path.substr(pos);
    return true;
}

std::string build_route_target(const ProxyUpstream& upstream, std::string_view raw_target,
                               std::string_view suffix, std::string_view raw_query) {
    if (upstream.base_path.empty()) return std::string(raw_target);
    std::string target = upstream.base_path;
    if (target.ends_with('/') && suffix.starts_with('/'))
        target.append(suffix.substr(1));
    else
        target.append(suffix);
    target.append(raw_query);
    return target;
}

struct CgiRunner {
    net::thread_pool pool;
    std::mutex mutex;
    unsigned active = 0;
    unsigned limit;

    explicit CgiRunner(unsigned threads)
        : pool(std::max(1u, std::min(threads, 16u))),
          limit(std::max(4u, std::min(threads * 2, 32u))) {}

    std::shared_ptr<CgiRunner> try_acquire() {
        std::lock_guard lock(mutex);
        if (active >= limit) return {};
        ++active;
        return std::shared_ptr<CgiRunner>(this, [](CgiRunner* runner) {
            std::lock_guard release_lock(runner->mutex);
            if (runner->active > 0) --runner->active;
        });
    }

    void stop_and_join() {
        pool.stop();
        pool.join();
    }
};

template<class Stream>
net::awaitable<Response> route(
    Stream& stream, beast::flat_buffer& buffer,
    const Config& config, CgiRunner& cgi_runner, ServerMetrics& metrics,
    const Request& request, const ConnectionInfo& connection) {
    const auto error = [&](http::status status) { return error_response(status, request.version()); };
    const auto on_upgrade = [&](unsigned status) {
        metrics.record_hit(status);
        log_response(request, connection, status);
    };
    auto host = host_name(request);
    if (host.empty()) co_return error(http::status::bad_request);
    auto site = config.sites.find(host);
    if (!connection.tls_name.empty() && host != connection.tls_name)
        co_return error(http::status::misdirected_request);
    if (site == config.sites.end()) co_return error(http::status::not_found);

    if (request.method() == http::verb::connect && site->second.proxy)
        co_return error(http::status::method_not_allowed);

    if (!site->second.routes.empty() &&
        !(site->second.proxy && request.method() == http::verb::options && request.target() == "*")) {
        std::string_view raw_target = request.target();
        auto query_start = raw_target.find('?');
        auto raw_path = raw_target.substr(0, query_start);
        auto decoded = decode_path(raw_path);
        if (decoded.empty() || raw_target.find('#') != raw_target.npos)
            co_return error(http::status::bad_request);

        for (const auto& entry : site->second.routes) {
            std::string_view suffix;
            if (match_route_prefix(raw_path, entry, suffix)) {
                if (request.method() == http::verb::connect)
                    co_return error(http::status::method_not_allowed);
                if (!valid_proxy_target(raw_target, request.method()))
                    co_return error(http::status::bad_request);
                auto raw_query = query_start == raw_target.npos
                    ? std::string_view{} : raw_target.substr(query_start);
                auto upstream_target = build_route_target(
                    *entry.upstream, raw_target, suffix, raw_query);
                auto result = co_await run_proxy(
                    stream, buffer, *entry.upstream, request,
                    {std::string(request[http::field::host]), connection.server_port,
                     connection.remote_address, !connection.tls_name.empty(),
                     std::move(upstream_target), config.proxy_timeout},
                    on_upgrade);
                if (result.upgraded) co_return std::monostate{};
                co_return std::move(result.response);
            }
        }
    }

    if (site->second.proxy) {
        if (!valid_proxy_target(request.target(), request.method()))
            co_return error(http::status::bad_request);
        auto result = co_await run_proxy(
            stream, buffer, *site->second.proxy, request,
            {std::string(request[http::field::host]), connection.server_port,
             connection.remote_address, !connection.tls_name.empty(), {},
             config.proxy_timeout},
            on_upgrade);
        if (result.upgraded) co_return std::monostate{};
        co_return std::move(result.response);
    }

    std::string_view target = request.target();
    auto query_start = target.find('?');
    auto path = decode_path(target.substr(0, query_start));
    if (path.empty() || target.find('#') != target.npos) co_return error(http::status::bad_request);
    auto query = query_start == target.npos ? std::string{} : std::string(target.substr(query_start + 1));

    const auto& root = site->second.root;
    const auto& cgi = site->second.cgi;
    constexpr std::string_view cgi_prefix = "/cgi-bin/";
    if (path.starts_with(cgi_prefix) || path == "/cgi-bin") {
        auto script = std::string_view(path).substr(std::min(path.size(), cgi_prefix.size()));
        if (cgi.empty() || script.empty() || script.find('/') != script.npos)
            co_return error(http::status::not_found);
        std::error_code ec;
        auto file = fs::canonical(cgi / script, ec);
        if (ec || !beneath(cgi, file) || !fs::is_regular_file(file, ec))
            co_return error(http::status::not_found);
        auto cgi_lease = cgi_runner.try_acquire();
        if (!cgi_lease) co_return error(http::status::service_unavailable);
        auto cgi_req = std::make_shared<CgiRequest>(CgiRequest{
            file, std::string(target.substr(0, query_start)), std::move(query),
            host, connection.server_port, connection.remote_address,
            !connection.tls_name.empty()});
        auto req_copy = std::make_shared<Request>(request);
        co_return co_await net::co_spawn(
            cgi_runner.pool.get_executor(),
            [cgi_lease = std::move(cgi_lease), cgi_req = std::move(cgi_req),
             req_copy = std::move(req_copy)]() -> net::awaitable<TextResponse> {
                co_return run_cgi(*cgi_req, *req_copy);
            },
            net::use_awaitable);
    }

    if (request.method() != http::verb::get && request.method() != http::verb::head) {
        auto response = error(http::status::method_not_allowed);
        response.set(http::field::allow, "GET, HEAD");
        co_return response;
    }

    std::error_code ec;
    auto relative = fs::path(path).relative_path();
    auto candidate = root / relative;
    if (fs::is_directory(candidate, ec)) candidate /= "index.html";
    auto file = fs::canonical(candidate, ec);
    if (ec || !beneath(root, file) || !fs::is_regular_file(file, ec))
        co_return error(http::status::not_found);

    FileResponse response{http::status::ok, request.version()};
    beast::error_code open_error;
    response.body().open(file.c_str(), beast::file_mode::scan, open_error);
    if (open_error) co_return error(http::status::not_found);
    response.set(http::field::content_type, mime_type(file));
    response.content_length(response.body().size());
    co_return response;
}

template<class Stream, class Body>
net::awaitable<void> send(Stream& stream, http::response<Body>& response,
                          const Request& request, const ConnectionInfo& info,
                          ServerMetrics* metrics = nullptr, bool log = true) {
    response.set(http::field::server, "beast-webserver");
    response.keep_alive(false);
    beast::get_lowest_layer(stream).expires_after(15s);
    if (request.method() == http::verb::head) {
        http::response_serializer<Body> serializer{response};
        co_await http::async_write_header(stream, serializer, net::use_awaitable);
    } else {
        co_await http::async_write(stream, response, net::use_awaitable);
    }
    if (metrics) metrics->record_hit(response.result_int());
    if (log) log_response(request, info, response.result_int());
}

template<class Stream>
net::awaitable<void> serve_http(Stream& stream, const Config& config,
                                IpFilter& ip_filter, DosGuard& dos_guard,
                                CgiRunner& cgi_runner, ServerMetrics& metrics,
                                const ConnectionInfo& info,
                                std::chrono::steady_clock::time_point read_deadline) {
    auto& transport = beast::get_lowest_layer(stream);
    constexpr std::size_t max_header = 16 * 1024;
    constexpr std::size_t max_body = 1024 * 1024;
    beast::flat_buffer buffer{max_header + max_body + 64 * 1024};
    http::request_parser<http::string_body> parser;
    parser.header_limit(max_header);
    parser.body_limit(max_body);
    transport.expires_at(read_deadline);
    beast::error_code ec;
    auto token = net::redirect_error(net::use_awaitable, ec);
    co_await http::async_read_header(stream, buffer, parser, token);

    auto version = parser.get().version();
    if (!ec) {
        auto decision = ip_filter.check(info.remote_ip);
        if (decision != IpDecision::allow) {
            bool blacklisted = is_blacklist_decision(decision);
            if (blacklisted && config.block_close) {
                metrics.record_hit(403);
                log_closed(info.remote_address, !info.tls_name.empty());
                co_return;
            }
            unsigned code = blacklisted ? config.block_status : 403u;
            unsigned http_ver = version == 10 ? 10 : 11;
            auto response = (blacklisted && config.block_ascii)
                ? blocked_ascii_response(code, http_ver)
                : error_response_code(code, http_ver);
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
    }
    if (!ec && dos_guard.rate_limit_enabled() && !ip_filter.is_whitelisted(info.remote_ip)) {
        long long retry_after = 0;
        if (!dos_guard.allow_request(info.remote_ip, retry_after)) {
            auto response = error_response(http::status::too_many_requests, version == 10 ? 10 : 11);
            response.set(http::field::retry_after, std::to_string(retry_after));
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
    }
    if (!ec && parser.get().count(http::field::expect)) {
        if (version != 11 || !beast::iequals(parser.get()[http::field::expect], "100-continue")) {
            auto response = error_response(http::status::expectation_failed, version);
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
        http::response<http::empty_body> interim{http::status::continue_, version};
        co_await http::async_write(stream, interim, token);
    }
    if (!ec && !parser.is_done())
        co_await http::async_read(stream, buffer, parser, token);

    if (ec) {
        if (ec.category() == make_error_code(http::error::bad_method).category() &&
            ec != http::error::end_of_stream && ec != http::error::partial_message) {
            auto decision = ip_filter.check(info.remote_ip);
            bool blacklisted = is_blacklist_decision(decision);
            if (blacklisted && config.block_close) {
                metrics.record_hit(403);
                log_closed(info.remote_address, !info.tls_name.empty());
                co_return;
            }
            unsigned code = decision != IpDecision::allow
                ? (blacklisted ? config.block_status : 403u)
                : (ec == http::error::body_limit ? 413u
                   : ec == http::error::header_limit ? 431u
                   : 400u);
            if (decision == IpDecision::allow && code == 400u)
                ip_filter.record_offense(info.remote_ip);
            unsigned http_ver = version == 10 ? 10 : 11;
            auto response = (blacklisted && config.block_ascii)
                ? blocked_ascii_response(code, http_ver)
                : error_response_code(code, http_ver);
            co_await send(stream, response, parser.get(), info, &metrics);
        }
        co_return;
    }

    transport.expires_never();
    auto response = co_await route(stream, buffer, config, cgi_runner, metrics, parser.get(), info);
    if (auto* file = std::get_if<FileResponse>(&response))
        co_await send(stream, *file, parser.get(), info, &metrics);
    else if (auto* text = std::get_if<TextResponse>(&response)) {
        auto status = text->result();
	auto status_class = http::to_status_class( status ); 
        if ( status_class == http::status_class::client_error 
		|| status_class == http::status_class::server_error 
		|| status_class == http::status_class::unknown )
            ip_filter.record_offense(info.remote_ip);
        co_await send(stream, *text, parser.get(), info, &metrics);
    }
}

net::awaitable<void> serve(tcp::socket socket, const Config& config,
                           IpFilter& ip_filter, DosGuard& dos_guard,
                           CgiRunner& cgi_runner, ServerMetrics& metrics, bool tls) {
    beast::error_code ep_ec;
    auto local_ep = socket.local_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ep = socket.remote_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ip = remote_ep.address();
    ConnectionInfo info{"", std::to_string(local_ep.port()),
                        remote_ip.to_string(), remote_ip};
    auto read_deadline = std::chrono::steady_clock::now() + config.dos.read_timeout;
    if (tls) {
        TlsStream stream(std::move(socket), *config.default_tls);
        beast::get_lowest_layer(stream).expires_at(read_deadline);
        co_await stream.async_handshake(ssl::stream_base::server, net::use_awaitable);
        const auto* name = SSL_get_servername(stream.native_handle(), TLSEXT_NAMETYPE_host_name);
        info.tls_name = name ? lower(name) : config.default_tls_name;
        co_await serve_http(stream, config, ip_filter, dos_guard, cgi_runner, metrics, info, read_deadline);
        beast::get_lowest_layer(stream).expires_after(2s);
        beast::error_code ignored;
        co_await stream.async_shutdown(net::redirect_error(net::use_awaitable, ignored));
    } else {
        beast::tcp_stream stream(std::move(socket));
        co_await serve_http(stream, config, ip_filter, dos_guard, cgi_runner, metrics, info, read_deadline);
        beast::error_code ignored;
        stream.socket().shutdown(tcp::socket::shutdown_send, ignored);
    }
}

net::awaitable<void> serve_ui(tcp::socket socket, const Config& config,
                              const IpFilter& ip_filter, const ServerMetrics& metrics) {
    beast::error_code ep_ec;
    auto local_ep = socket.local_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ep = socket.remote_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ip = remote_ep.address();
    ConnectionInfo info{"", std::to_string(local_ep.port()),
                        remote_ip.to_string(), remote_ip};
    beast::tcp_stream stream(std::move(socket));
    constexpr std::size_t max_header = 16 * 1024;
    constexpr std::size_t max_body = 64 * 1024;
    beast::flat_buffer buffer{max_header + max_body + 16 * 1024};
    http::request_parser<http::string_body> parser;
    parser.header_limit(max_header);
    parser.body_limit(max_body);
    stream.expires_after(config.dos.read_timeout);
    beast::error_code ec;
    co_await http::async_read(stream, buffer, parser, net::redirect_error(net::use_awaitable, ec));
    if (ec) {
        if (ec.category() == make_error_code(http::error::bad_method).category() &&
            ec != http::error::end_of_stream && ec != http::error::partial_message) {
            auto version = parser.get().version();
            auto status = ec == http::error::body_limit ? http::status::payload_too_large :
                ec == http::error::header_limit ? http::status::request_header_fields_too_large :
                http::status::bad_request;
            auto response = error_response(status, version == 10 ? 10 : 11);
            co_await send(stream, response, parser.get(), info, nullptr, config.ui_log);
        }
    } else {
        auto response = handle_ui_request(parser.get(), ip_filter, metrics, config.ip_list_interval);
        co_await send(stream, response, parser.get(), info, nullptr, config.ui_log);
    }
    beast::error_code ignored;
    stream.socket().shutdown(tcp::socket::shutdown_send, ignored);
}

class Server {
    enum class ListenerKind { http, https, ui };

    const Config& config_;
    IpFilter ip_filter_;
    DosGuard dos_guard_;
    CgiRunner cgi_runner_;
    ServerMetrics metrics_;
    std::counting_semaphore<8> ui_slots_{8};
    net::io_context work_context_;
    net::io_context accept_context_;
    net::signal_set signals_{accept_context_, SIGINT, SIGTERM};
    net::steady_timer ip_list_timer_{accept_context_};
    net::steady_timer auto_blacklist_timer_{accept_context_};
    net::steady_timer dos_prune_timer_{accept_context_};
    std::vector<std::unique_ptr<tcp::acceptor>> listeners_;

    void schedule_ip_reload() {
        if (!ip_filter_.enabled()) return;
        ip_list_timer_.expires_after(config_.ip_list_interval);
        ip_list_timer_.async_wait([this](beast::error_code ec) {
            if (ec) return;
            ip_filter_.reload();
            schedule_ip_reload();
        });
    }

    void schedule_auto_blacklist_prune() {
        if (!ip_filter_.auto_blacklist_enabled()) return;
        auto interval = std::clamp(
            std::min(config_.auto_blacklist.age, config_.auto_blacklist.block_duration),
            1s, 60s);
        auto_blacklist_timer_.expires_after(interval);
        auto_blacklist_timer_.async_wait([this](beast::error_code ec) {
            if (ec) return;
            ip_filter_.prune_auto_blacklist();
            schedule_auto_blacklist_prune();
        });
    }

    void schedule_dos_prune() {
        if (!dos_guard_.rate_limit_enabled()) return;
        auto interval = std::clamp(config_.dos.rate_limit_window, 1s, 60s);
        dos_prune_timer_.expires_after(interval);
        dos_prune_timer_.async_wait([this](beast::error_code ec) {
            if (ec) return;
            dos_guard_.prune();
            schedule_dos_prune();
        });
    }

    void accept(tcp::acceptor& listener, ListenerKind kind) {
        auto strand = net::make_strand(work_context_);
        auto socket = std::make_shared<tcp::socket>(strand);
        listener.async_accept(*socket, [this, &listener, kind, strand, socket](beast::error_code ec) {
            if (!ec) {
                auto log_error = [](std::exception_ptr error) {
                    if (!error) return;
                    try {
                        std::rethrow_exception(error);
                    } catch (const boost::system::system_error&) {
                        // Peer disconnects, TLS errors and timeouts end this session.
                    } catch (const std::exception& failure) {
                        log_line(std::string("Session: ") + failure.what());
                    }
                };
                if (kind == ListenerKind::ui) {
                    if (ui_slots_.try_acquire()) {
                        auto ui_lease = std::shared_ptr<void>(
                            nullptr, [this](void*) { ui_slots_.release(); });
                        net::co_spawn(
                            strand,
                            serve_ui(std::move(*socket), config_, ip_filter_, metrics_),
                            [log_error, ui_lease = std::move(ui_lease)](std::exception_ptr error) {
                                log_error(error);
                            });
                    } else {
                        beast::error_code ignored;
                        socket->close(ignored);
                    }
                } else {
                    beast::error_code ep_ec;
                    auto remote_ep = socket->remote_endpoint(ep_ec);
                    if (!ep_ec) {
                        if (config_.block_close &&
                            is_blacklist_decision(ip_filter_.check(remote_ep.address()))) {
                            beast::error_code ignored;
                            socket->close(ignored);
                            metrics_.record_hit(403);
                            log_closed(remote_ep.address().to_string(), kind == ListenerKind::https);
                        } else {
                            auto lease = std::make_shared<ConnectionLease>(
                                dos_guard_.try_acquire_connection(remote_ep.address()));
                            if (*lease) {
                                net::co_spawn(
                                    strand,
                                    serve(std::move(*socket), config_, ip_filter_, dos_guard_,
                                          cgi_runner_, metrics_, kind == ListenerKind::https),
                                    [log_error, lease = std::move(lease)](std::exception_ptr error) {
                                        log_error(error);
                                    });
                            } else {
                                beast::error_code ignored;
                                socket->close(ignored);
                            }
                        }
                    } else {
                        beast::error_code ignored;
                        socket->close(ignored);
                    }
                }
            } else {
                if (ec == net::error::operation_aborted) return;
                log_line("Accept: " + ec.message());
                auto timer = std::make_shared<net::steady_timer>(accept_context_, 1s);
                timer->async_wait([this, &listener, kind, timer](beast::error_code timer_error) {
                    if (!timer_error) accept(listener, kind);
                });
                return;
            }
            accept(listener, kind);
        });
    }

public:
    explicit Server(const Config& config)
        : config_(config),
          cgi_runner_(config.dos.threads),
          work_context_(static_cast<int>(config.dos.threads)) {
        Logger::instance().configure(config_.log);
        ip_filter_.configure(config_.ip_whitelist, config_.ip_blacklist);
        ip_filter_.configure_auto_blacklist(config_.auto_blacklist);
        dos_guard_.configure(config_.dos);
        for (const auto& [endpoint, tls] : config.listeners) {
            auto listener = std::make_unique<tcp::acceptor>(accept_context_);
            listener->open(endpoint.protocol());
            listener->set_option(tcp::acceptor::reuse_address(true));
            listener->bind(endpoint);
            listener->listen();
            accept(*listener, tls ? ListenerKind::https : ListenerKind::http);
            listeners_.push_back(std::move(listener));
            std::ostringstream out;
            out << (tls ? "HTTPS " : "HTTP ") << endpoint;
            log_line(out.str());
        }
        if (config_.ui_endpoint) {
            const auto& endpoint = *config_.ui_endpoint;
            auto listener = std::make_unique<tcp::acceptor>(accept_context_);
            listener->open(endpoint.protocol());
            listener->set_option(tcp::acceptor::reuse_address(true));
            listener->bind(endpoint);
            listener->listen();
            accept(*listener, ListenerKind::ui);
            listeners_.push_back(std::move(listener));
            std::ostringstream out;
            out << "UI " << endpoint;
            log_line(out.str());
        }
        schedule_ip_reload();
        schedule_auto_blacklist_prune();
        schedule_dos_prune();
    }

    void run() {
        auto work_guard = net::make_work_guard(work_context_);
        std::vector<std::thread> workers;
        workers.reserve(config_.dos.threads);
        struct ShutdownGuard {
            Server& self;
            decltype(work_guard)& guard;
            std::vector<std::thread>& threads;
            ~ShutdownGuard() {
                self.ip_list_timer_.cancel();
                self.auto_blacklist_timer_.cancel();
                self.dos_prune_timer_.cancel();
                for (auto& listener : self.listeners_) listener->close();
                guard.reset();
                self.work_context_.stop();
                for (auto& worker : threads)
                    if (worker.joinable()) worker.join();
                self.cgi_runner_.stop_and_join();
                Logger::instance().close();
            }
        } shutdown{*this, work_guard, workers};

        for (unsigned i = 0; i < config_.dos.threads; ++i) {
            workers.emplace_back([this] {
                for (;;) {
                    try {
                        work_context_.run();
                        break;
                    } catch (const std::exception& failure) {
                        log_line(std::string("Worker: ") + failure.what());
                    }
                }
            });
        }
        signals_.async_wait([this](beast::error_code ec, int) {
            if (!ec) accept_context_.stop();
        });
        accept_context_.run();
    }
};

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: beast-webserver CONFIG\n";
        return 2;
    }
    try {
        Config config;
        load_config(config, argv[1]);
        Server(config).run();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
