#include "config.hpp"

#include <boost/asio/ip/address.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace net = boost::asio;
namespace ssl = net::ssl;
namespace fs = std::filesystem;
using net::ip::tcp;

namespace {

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

std::uint64_t parse_byte_size(
    std::string_view text, std::uint64_t min_bytes, std::uint64_t max_bytes, const char* msg) {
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

    auto count = parse_uint_range(text.substr(0, digits_end), 1, max_bytes / multiplier, msg);
    std::uint64_t total = static_cast<std::uint64_t>(count) * multiplier;
    if (total < min_bytes || total > max_bytes) throw std::runtime_error(msg);
    return total;
}

std::uint64_t parse_log_size(std::string_view text) {
    return parse_byte_size(
        text, 1024ULL, 10ULL * 1024ULL * 1024ULL * 1024ULL,
        "Expected logfile max size (1K-10G, e.g. 10, 10M, 512K, 1G, 4096B)");
}

std::uint64_t parse_body_size(std::string_view text, const char* msg) {
    return parse_byte_size(text, 1024ULL, 100ULL * 1024ULL * 1024ULL, msg);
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

BlockAction parse_block_action(std::istringstream& fields, const char* directive_name) {
    std::string msg = std::string("Expected ") + directive_name +
                      " close, finger [400-599], or HTTP status code (400-599)";
    std::string value;
    if (!(fields >> value)) throw std::runtime_error(msg);
    auto mode = lower(value);
    if (mode == "close") {
        return {true, false, 403};
    }
    if (mode == "finger" || mode == "ascii") {
        unsigned status = 403;
        std::string code_str;
        if (fields >> code_str) {
            status = static_cast<unsigned>(parse_uint_range(code_str, 400, 599, msg.c_str()));
        }
        return {false, true, status};
    }
    unsigned status = static_cast<unsigned>(parse_uint_range(value, 400, 599, msg.c_str()));
    return {false, false, status};
}

} // namespace

std::string lower(std::string_view value) {
    std::string result(value);
    for (char& c : result)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}

bool hostname(std::string_view name) {
    return !name.empty() && name.size() <= 253 &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") == name.npos;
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
    struct PendingUpload {
        unsigned line;
        std::string host;
        UploadRoute upload;
    };
    std::vector<PendingRoute> pending_routes;
    std::vector<PendingUpload> pending_uploads;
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
            } else if (directive == "upload") {
                std::string name, prefix, dir, max_size_str;
                if (!(fields >> name >> std::quoted(prefix) >> std::quoted(dir)))
                    throw std::runtime_error("Expected upload HOST URI_PREFIX DIRECTORY [MAX_SIZE]");
                name = lower(name);
                if (!hostname(name)) throw std::runtime_error("Invalid hostname");
                std::vector<std::string> segments;
                auto normalized_prefix = parse_route_prefix(prefix, segments);
                if (normalized_prefix == "/cgi-bin" || normalized_prefix.starts_with("/cgi-bin/"))
                    throw std::runtime_error("Upload URI prefix cannot overlap /cgi-bin");
                auto canonical_dir = fs::canonical(base / dir);
                if (!fs::is_directory(canonical_dir))
                    throw std::runtime_error("Upload directory must be a directory");
                std::uint64_t max_bytes = 0;
                if (fields >> max_size_str) {
                    if (max_size_str != "-") {
                        max_bytes = parse_body_size(
                            max_size_str,
                            "Expected upload MAX_SIZE (1K-100M, e.g. 5M, 512K, or -)");
                    }
                }
                pending_uploads.push_back({
                    number,
                    std::move(name),
                    UploadRoute{std::move(normalized_prefix), std::move(segments),
                                std::move(canonical_dir), max_bytes}
                });
            } else if (directive == "max_body_size") {
                std::string size_str;
                constexpr const char* body_msg =
                    "Expected max_body_size (1K-100M, e.g. 1M, 10M, 512K)";
                if (!(fields >> size_str)) throw std::runtime_error(body_msg);
                config.max_body_size = parse_body_size(size_str, body_msg);
            } else if (directive == "cgi_max_output") {
                std::string size_str;
                constexpr const char* msg =
                    "Expected cgi_max_output (1K-2G, e.g. 8M, 64M, 2G)";
                if (!(fields >> size_str)) throw std::runtime_error(msg);
                config.cgi.max_output_bytes =
                    parse_byte_size(size_str, 1024ULL, 2ULL * 1024ULL * 1024ULL * 1024ULL, msg);
            } else if (directive == "cgi_max_header") {
                std::string size_str;
                constexpr const char* msg =
                    "Expected cgi_max_header (1K-1M, e.g. 16K, 64K)";
                if (!(fields >> size_str)) throw std::runtime_error(msg);
                config.cgi.max_header_bytes =
                    parse_byte_size(size_str, 1024ULL, 1024ULL * 1024ULL, msg);
            } else if (directive == "cgi_timeout") {
                std::string seconds_str;
                constexpr const char* msg = "Expected cgi_timeout in seconds (1-3600)";
                if (!(fields >> seconds_str)) throw std::runtime_error(msg);
                config.cgi.timeout =
                    std::chrono::seconds(parse_uint_range(seconds_str, 1, 3600, msg));
            } else if (directive == "cgi_max_concurrent") {
                std::string count_str;
                constexpr const char* msg = "Expected cgi_max_concurrent (1-256)";
                if (!(fields >> count_str)) throw std::runtime_error(msg);
                config.cgi.max_concurrent =
                    static_cast<unsigned>(parse_uint_range(count_str, 1, 256, msg));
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
            } else if (directive == "subnet_blacklist") {
                std::string v4_str, v6_str, max_str, age_str, block_str, perm_str;
                constexpr const char* subnet_msg =
                    "Expected subnet_blacklist IPV4_PREFIX (8-31), IPV6_PREFIX (16-127), MAX_COUNT (1-100000), AGE_SECONDS (1-86400), BLOCK_SECONDS (1-604800), and optional PERM_COUNT (1-1000)";
                if (!(fields >> v4_str >> v6_str >> max_str >> age_str >> block_str))
                    throw std::runtime_error(subnet_msg);
                auto v4_prefix = static_cast<unsigned>(parse_uint_range(v4_str, 8, 31, subnet_msg));
                auto v6_prefix = static_cast<unsigned>(parse_uint_range(v6_str, 16, 127, subnet_msg));
                auto max_count = static_cast<unsigned>(parse_uint_range(max_str, 1, 100000, subnet_msg));
                auto age_seconds = parse_uint_range(age_str, 1, 86400, subnet_msg);
                auto block_seconds = parse_uint_range(block_str, 1, 604800, subnet_msg);
                unsigned permanent_after = 0;
                if (fields >> perm_str) {
                    if (perm_str != "-") {
                        permanent_after = static_cast<unsigned>(
                            parse_uint_range(perm_str, 1, 1000, subnet_msg));
                    }
                }
                config.subnet_blacklist = {
                    true,
                    v4_prefix,
                    v6_prefix,
                    max_count,
                    std::chrono::seconds(age_seconds),
                    std::chrono::seconds(block_seconds),
                    permanent_after
                };
            } else if (directive == "subnet_auto_detect") {
                std::string min_ips_str, age_str, block_str, perm_str;
                constexpr const char* detect_msg =
                    "Expected subnet_auto_detect MIN_DISTINCT_IPS (2-10000), AGE_SECONDS (1-86400), BLOCK_SECONDS (1-604800), and optional PERM_COUNT (1-1000)";
                if (!(fields >> min_ips_str))
                    throw std::runtime_error(detect_msg);
                if (min_ips_str == "-") {
                    config.subnet_auto_detect.enabled = false;
                    config.subnet_auto_detect.min_distinct_ips = 0;
                    config.subnet_auto_detect.age = std::chrono::seconds{0};
                    config.subnet_auto_detect.block_duration = std::chrono::seconds{0};
                    config.subnet_auto_detect.permanent_after = 0;
                } else {
                    if (!(fields >> age_str >> block_str))
                        throw std::runtime_error(detect_msg);
                    auto min_ips = static_cast<unsigned>(parse_uint_range(min_ips_str, 2, 10000, detect_msg));
                    auto age_seconds = parse_uint_range(age_str, 1, 86400, detect_msg);
                    auto block_seconds = parse_uint_range(block_str, 1, 604800, detect_msg);
                    unsigned permanent_after = 0;
                    if (fields >> perm_str) {
                        if (perm_str != "-") {
                            permanent_after = static_cast<unsigned>(
                                parse_uint_range(perm_str, 1, 1000, detect_msg));
                        }
                    }
                    config.subnet_auto_detect.enabled = true;
                    config.subnet_auto_detect.min_distinct_ips = min_ips;
                    config.subnet_auto_detect.age = std::chrono::seconds(age_seconds);
                    config.subnet_auto_detect.block_duration = std::chrono::seconds(block_seconds);
                    config.subnet_auto_detect.permanent_after = permanent_after;
                }
            } else if (directive == "subnet_auto_bounds") {
                std::string v4_min_str, v4_max_str, v6_min_str, v6_max_str;
                constexpr const char* bounds_msg =
                    "Expected subnet_auto_bounds IPV4_MIN (8-31) IPV4_MAX (8-31) IPV6_MIN (16-127) IPV6_MAX (16-127)";
                if (!(fields >> v4_min_str >> v4_max_str >> v6_min_str >> v6_max_str))
                    throw std::runtime_error(bounds_msg);
                auto v4_min = static_cast<unsigned>(parse_uint_range(v4_min_str, 8, 31, bounds_msg));
                auto v4_max = static_cast<unsigned>(parse_uint_range(v4_max_str, 8, 31, bounds_msg));
                auto v6_min = static_cast<unsigned>(parse_uint_range(v6_min_str, 16, 127, bounds_msg));
                auto v6_max = static_cast<unsigned>(parse_uint_range(v6_max_str, 16, 127, bounds_msg));
                if (v4_min > v4_max)
                    throw std::runtime_error("subnet_auto_bounds IPV4_MIN must be <= IPV4_MAX");
                if (v6_min > v6_max)
                    throw std::runtime_error("subnet_auto_bounds IPV6_MIN must be <= IPV6_MAX");
                config.subnet_auto_detect.ipv4_min_prefix = v4_min;
                config.subnet_auto_detect.ipv4_max_prefix = v4_max;
                config.subnet_auto_detect.ipv6_min_prefix = v6_min;
                config.subnet_auto_detect.ipv6_max_prefix = v6_max;
            } else if (directive == "block_response") {
                config.block_action = parse_block_action(fields, "block_response");
            } else if (directive == "subnet_block_response") {
                config.subnet_block_action = parse_block_action(fields, "subnet_block_response");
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
    for (auto& pending : pending_uploads) {
        auto site = config.sites.find(pending.host);
        if (site == config.sites.end())
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Upload references unknown host " + pending.host);
        if (site->second.proxy)
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Upload cannot be attached to a full-site proxy host " + pending.host);
        auto& routes = site->second.routes;
        if (std::any_of(routes.begin(), routes.end(), [&](const ProxyRoute& existing) {
                return existing.prefix == pending.upload.prefix;
            }))
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Upload prefix conflicts with route prefix " + pending.upload.prefix);
        auto& uploads = site->second.uploads;
        if (std::any_of(uploads.begin(), uploads.end(), [&](const UploadRoute& existing) {
                return existing.prefix == pending.upload.prefix;
            }))
            throw std::runtime_error(
                path.string() + ":" + std::to_string(pending.line) +
                ": Duplicate upload prefix " + pending.upload.prefix);
        uploads.push_back(std::move(pending.upload));
    }
    config.max_allowed_body_size = config.max_body_size;
    for (auto& [name, site] : config.sites) {
        std::sort(site.routes.begin(), site.routes.end(),
                  [](const ProxyRoute& a, const ProxyRoute& b) {
                      if (a.segments.size() != b.segments.size())
                          return a.segments.size() > b.segments.size();
                      return a.prefix.size() > b.prefix.size();
                  });
        std::sort(site.uploads.begin(), site.uploads.end(),
                  [](const UploadRoute& a, const UploadRoute& b) {
                      if (a.segments.size() != b.segments.size())
                          return a.segments.size() > b.segments.size();
                      return a.prefix.size() > b.prefix.size();
                  });
        for (const auto& upload : site.uploads) {
            if (upload.max_bytes > config.max_allowed_body_size)
                config.max_allowed_body_size = upload.max_bytes;
        }
    }
    if (config.sites.empty() || config.listeners.empty())
        throw std::runtime_error("Configure at least one site and listener");
    for (const auto& [endpoint, tls] : config.listeners)
        if (tls && !config.default_tls)
            throw std::runtime_error("HTTPS requires a site with a certificate");
    if (config.auto_blacklist.permanent_after > 0 && config.ip_blacklist.empty())
        throw std::runtime_error("auto_blacklist permanent ban requires ip_blacklist to be configured");
    if (config.subnet_blacklist.permanent_after > 0 && config.ip_blacklist.empty())
        throw std::runtime_error("subnet_blacklist permanent ban requires ip_blacklist to be configured");
    if (config.subnet_auto_detect.permanent_after > 0 && config.ip_blacklist.empty())
        throw std::runtime_error("subnet_auto_detect permanent ban requires ip_blacklist to be configured");
}
