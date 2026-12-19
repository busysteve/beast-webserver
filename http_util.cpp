#include "http_util.hpp"
#include "logger.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <iomanip>
#include <map>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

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

bool match_prefix_segments(std::string_view raw_path,
                           const std::vector<std::string>& segments,
                           std::string_view& suffix) {
    if (segments.empty()) {
        suffix = raw_path;
        return true;
    }
    std::size_t pos = 0;
    for (const auto& expected : segments) {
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

bool valid_upload_filename(std::string_view name) {
    if (name.empty() || name.size() > 255 || name.front() == '.') return false;
    for (unsigned char c : name) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string_view extension_for_content_type(std::string_view header_val) {
    auto semi = header_val.find(';');
    auto media = header_val.substr(0, semi);
    while (!media.empty() && (media.front() == ' ' || media.front() == '\t')) media.remove_prefix(1);
    while (!media.empty() && (media.back() == ' ' || media.back() == '\t')) media.remove_suffix(1);
    auto normalized = lower(media);
    if (normalized == "text/plain") return ".txt";
    if (normalized == "application/json") return ".json";
    if (normalized == "text/html") return ".html";
    if (normalized == "text/csv") return ".csv";
    if (normalized == "application/xml" || normalized == "text/xml") return ".xml";
    if (normalized == "image/png") return ".png";
    if (normalized == "image/jpeg") return ".jpg";
    if (normalized == "image/gif") return ".gif";
    if (normalized == "image/webp") return ".webp";
    if (normalized == "application/pdf") return ".pdf";
    if (normalized == "application/x-www-form-urlencoded") return ".form";
    return ".bin";
}

std::string generate_upload_filename(std::string_view content_type) {
    static std::atomic<std::uint64_t> counter{0};
    auto seq = ++counter;
    auto now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    std::ostringstream out;
    out << "upload-" << std::put_time(&utc, "%Y%m%dT%H%M%SZ")
        << "-" << seq << extension_for_content_type(content_type);
    return out.str();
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
    return match_prefix_segments(raw_path, entry.segments, suffix);
}

bool match_upload_prefix(std::string_view raw_path, const UploadRoute& entry,
                         std::string_view& suffix) {
    return match_prefix_segments(raw_path, entry.segments, suffix);
}

std::uint64_t body_limit_for_request(const Config& config, const Request& request) {
    auto host = host_name(request);
    if (host.empty()) return config.max_body_size;
    auto site = config.sites.find(host);
    if (site == config.sites.end() || site->second.proxy || site->second.uploads.empty())
        return config.max_body_size;
    std::string_view raw_target = request.target();
    auto raw_path = raw_target.substr(0, raw_target.find('?'));
    std::string_view suffix;
    for (const auto& entry : site->second.routes) {
        if (match_route_prefix(raw_path, entry, suffix))
            return config.max_body_size;
    }
    for (const auto& entry : site->second.uploads) {
        if (match_upload_prefix(raw_path, entry, suffix))
            return entry.max_bytes > 0 ? entry.max_bytes : config.max_body_size;
    }
    return config.max_body_size;
}

TextResponse handle_upload_request(const UploadRoute& upload, std::string_view suffix,
                                   const Request& request) {
    if (request.method() != http::verb::post) {
        auto response = error_response(http::status::method_not_allowed, request.version());
        response.set(http::field::allow, "POST");
        return response;
    }

    std::string filename;
    if (suffix.empty() || suffix == "/") {
        if (request.count("X-Filename") > 0) {
            auto header_name = std::string_view(request["X-Filename"]);
            if (!valid_upload_filename(header_name))
                return error_response(http::status::bad_request, request.version());
            filename.assign(header_name);
        } else {
            filename = generate_upload_filename(request[http::field::content_type]);
        }
    } else {
        auto decoded = decode_path(suffix);
        if (decoded.empty() || decoded.front() != '/')
            return error_response(http::status::bad_request, request.version());
        auto name = std::string_view(decoded).substr(1);
        if (name.find('/') != name.npos || !valid_upload_filename(name))
            return error_response(http::status::bad_request, request.version());
        filename.assign(name);
    }

    const auto target_path = upload.directory / filename;
    struct stat st{};
    if (lstat(target_path.c_str(), &st) == 0 && !S_ISREG(st.st_mode))
        return error_response(http::status::conflict, request.version());

    static std::atomic<std::uint64_t> tmp_counter{0};
    const auto tmp_name = ".tmp-upload-" + std::to_string(getpid()) + "-" +
                          std::to_string(++tmp_counter);
    const auto tmp_path = upload.directory / tmp_name;

    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (fd < 0)
        return error_response(http::status::internal_server_error, request.version());

    const auto& body = request.body();
    std::size_t written = 0;
    bool write_ok = true;
    while (written < body.size()) {
        auto n = write(fd, body.data() + written, body.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            write_ok = false;
            break;
        }
        written += static_cast<std::size_t>(n);
    }
    if (close(fd) != 0) write_ok = false;

    if (!write_ok || rename(tmp_path.c_str(), target_path.c_str()) != 0) {
        unlink(tmp_path.c_str());
        return error_response(http::status::internal_server_error, request.version());
    }

    TextResponse response{http::status::created, request.version()};
    response.set(http::field::content_type, "application/json");
    std::string location = (upload.prefix == "/" ? std::string{} : upload.prefix) + "/" + filename;
    response.set(http::field::location, location);
    response.body() = "{\"status\":\"created\",\"filename\":\"" + filename +
                      "\",\"bytes\":" + std::to_string(body.size()) + "}\n";
    response.prepare_payload();
    return response;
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
