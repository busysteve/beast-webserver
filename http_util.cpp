#include "http_util.hpp"
#include "logger.hpp"

#include <algorithm>
#include <ctime>
#include <iomanip>
#include <map>
#include <sstream>

namespace fs = std::filesystem;

namespace {

int hex_digit(char c) {
    constexpr std::string_view digits = "0123456789abcdefABCDEF";
    auto index = digits.find(c);
    if (index == digits.npos) return -1;
    return static_cast<int>(index >= 16 ? index - 6 : index);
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

} // namespace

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
    constexpr std::string_view art = R"(
	               /´¯/)
                    ,/¯../
                   /..../
             /´¯/'...'/´¯¯`·¸
          /'/.../..../......./¨¯\
        ('(...´...´.... ¯~/'...')
         \.................'..../
          ''...\.......... _.·´
            \..............(
             \.............\
        )";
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
    return decision == IpDecision::blacklisted ||
           decision == IpDecision::auto_blacklisted ||
           decision == IpDecision::subnet_blacklisted;
}

BlockAction block_action_for(const Config& config, IpDecision decision) {
    if (decision == IpDecision::subnet_blacklisted && config.subnet_block_action)
        return *config.subnet_block_action;
    if (is_blacklist_decision(decision))
        return config.block_action;
    return {false, false, 403};
}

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
