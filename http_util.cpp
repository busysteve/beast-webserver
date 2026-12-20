#include "http_util.hpp"
#include "logger.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <iomanip>
#include <map>
#include <optional>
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

std::string_view trim_ows(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
    return v;
}

std::string_view trim_ascii_ws(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t' || v.front() == '\r' || v.front() == '\n'))
        v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r' || v.back() == '\n'))
        v.remove_suffix(1);
    return v;
}

std::string media_type_of(std::string_view header_val) {
    auto semi = header_val.find(';');
    return lower(trim_ows(header_val.substr(0, semi)));
}

std::optional<std::string> extract_header_param(std::string_view header_val,
                                                std::string_view wanted_lower) {
    auto pos = header_val.find(';');
    if (pos == header_val.npos) return std::nullopt;
    ++pos;
    while (pos < header_val.size()) {
        while (pos < header_val.size() &&
               (header_val[pos] == ' ' || header_val[pos] == '\t' || header_val[pos] == ';')) {
            ++pos;
        }
        if (pos >= header_val.size()) break;

        auto key_start = pos;
        while (pos < header_val.size() && header_val[pos] != '=' && header_val[pos] != ';') {
            ++pos;
        }
        auto key = lower(trim_ows(header_val.substr(key_start, pos - key_start)));
        if (pos >= header_val.size() || header_val[pos] == ';') {
            if (pos < header_val.size()) ++pos;
            continue;
        }
        ++pos; // skip '='
        while (pos < header_val.size() && (header_val[pos] == ' ' || header_val[pos] == '\t')) {
            ++pos;
        }

        std::string value;
        if (pos < header_val.size() && header_val[pos] == '"') {
            ++pos;
            bool closed = false;
            while (pos < header_val.size()) {
                char c = header_val[pos++];
                if (c == '\\' && pos < header_val.size() &&
                    (header_val[pos] == '"' || header_val[pos] == '\\')) {
                    value += header_val[pos++];
                } else if (c == '"') {
                    closed = true;
                    break;
                } else {
                    value += c;
                }
            }
            if (!closed) return std::nullopt;
            auto next_semi = header_val.find(';', pos);
            pos = next_semi == header_val.npos ? header_val.size() : next_semi + 1;
        } else {
            auto val_start = pos;
            auto next_semi = header_val.find(';', pos);
            auto val_end = next_semi == header_val.npos ? header_val.size() : next_semi;
            value.assign(trim_ows(header_val.substr(val_start, val_end - val_start)));
            pos = next_semi == header_val.npos ? header_val.size() : next_semi + 1;
        }

        if (key == wanted_lower) return value;
    }
    return std::nullopt;
}

std::string sanitize_multipart_filename(std::string_view raw) {
    auto slash = raw.find_last_of("/\\");
    if (slash != raw.npos) raw.remove_prefix(slash + 1);

    std::string clean;
    clean.reserve(raw.size());
    for (unsigned char c : raw) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        clean += ok ? static_cast<char>(c) : '_';
    }
    std::size_t first_non_dot = clean.find_first_not_of('.');
    if (first_non_dot == std::string::npos) return {};
    if (first_non_dot > 0) clean.erase(0, first_non_dot);

    if (clean.size() > 255) {
        auto dot = clean.rfind('.');
        if (dot != std::string::npos && dot > 0 && clean.size() - dot <= 20) {
            auto ext = clean.substr(dot);
            clean = clean.substr(0, 255 - ext.size()) + ext;
        } else {
            clean.resize(255);
        }
    }
    return valid_upload_filename(clean) ? clean : std::string{};
}

struct MultipartUpload {
    std::string_view data;
    std::string content_type;
    std::string disposition_filename;
    std::string x_filename_field;
    bool has_x_filename_field = false;
};

std::optional<MultipartUpload> parse_multipart_upload(std::string_view content_type_header,
                                                      std::string_view body) {
    auto boundary_opt = extract_header_param(content_type_header, "boundary");
    if (!boundary_opt || boundary_opt->empty() || boundary_opt->size() > 200)
        return std::nullopt;
    for (unsigned char c : *boundary_opt) {
        if (c < 32 || c == 127) return std::nullopt;
    }

    const std::string delim = "--" + *boundary_opt;
    const std::string crlf_delim = "\r\n" + delim;

    std::size_t pos = 0;
    if (body.starts_with(delim)) {
        pos = delim.size();
    } else {
        auto found = body.find(crlf_delim);
        if (found == body.npos) return std::nullopt;
        pos = found + crlf_delim.size();
    }

    MultipartUpload result;
    bool found_file_part = false;
    bool found_fallback_file = false;
    std::string_view fallback_data;
    std::string fallback_content_type;

    constexpr std::size_t max_parts = 64;
    bool closed = false;
    for (std::size_t part_count = 0; part_count < max_parts; ++part_count) {
        if (body.substr(pos).starts_with("--")) {
            closed = true;
            break;
        }
        while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t')) ++pos;
        if (!body.substr(pos).starts_with("\r\n")) return std::nullopt;
        pos += 2;

        std::string_view headers_block;
        std::size_t part_start = 0;
        if (body.substr(pos).starts_with("\r\n")) {
            part_start = pos + 2;
        } else {
            auto hdr_end = body.find("\r\n\r\n", pos);
            if (hdr_end == body.npos) return std::nullopt;
            headers_block = body.substr(pos, hdr_end - pos);
            part_start = hdr_end + 4;
        }

        auto next_delim = body.find(crlf_delim, part_start);
        if (next_delim == body.npos) return std::nullopt;
        auto part_body = body.substr(part_start, next_delim - part_start);
        pos = next_delim + crlf_delim.size();

        std::optional<std::string> part_name;
        std::optional<std::string> part_filename;
        std::string part_content_type;
        bool is_form_data = false;

        std::size_t hpos = 0;
        while (hpos < headers_block.size()) {
            auto line_end = headers_block.find("\r\n", hpos);
            auto line = headers_block.substr(
                hpos, line_end == headers_block.npos ? headers_block.npos : line_end - hpos);
            hpos = line_end == headers_block.npos ? headers_block.size() : line_end + 2;

            auto colon = line.find(':');
            if (colon == line.npos) continue;
            auto hname = lower(trim_ows(line.substr(0, colon)));
            auto hval = trim_ows(line.substr(colon + 1));

            if (hname == "content-disposition") {
                auto disp_type = lower(trim_ows(hval.substr(0, hval.find(';'))));
                if (disp_type == "form-data") {
                    is_form_data = true;
                    part_name = extract_header_param(hval, "name");
                    part_filename = extract_header_param(hval, "filename");
                }
            } else if (hname == "content-type") {
                part_content_type.assign(hval);
            }
        }

        if (!is_form_data) continue;

        if (part_name && lower(*part_name) == "x-filename" && !part_filename) {
            auto trimmed = trim_ascii_ws(part_body);
            if (!trimmed.empty()) {
                result.x_filename_field.assign(trimmed);
                result.has_x_filename_field = true;
            }
        } else if (part_filename) {
            if (!found_file_part) {
                result.data = part_body;
                result.content_type = std::move(part_content_type);
                result.disposition_filename = std::move(*part_filename);
                found_file_part = true;
            }
        } else if (part_name && lower(*part_name) == "file") {
            if (!found_fallback_file) {
                fallback_data = part_body;
                fallback_content_type = std::move(part_content_type);
                found_fallback_file = true;
            }
        }
    }

    if (!closed) return std::nullopt;
    if (!found_file_part) {
        if (!found_fallback_file) return std::nullopt;
        result.data = fallback_data;
        result.content_type = std::move(fallback_content_type);
    }
    return result;
}

std::string_view extension_for_content_type(std::string_view header_val) {
    auto normalized = media_type_of(header_val);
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

    std::optional<MultipartUpload> multipart;
    std::string_view payload = request.body();
    if (media_type_of(request[http::field::content_type]) == "multipart/form-data") {
        multipart = parse_multipart_upload(request[http::field::content_type], request.body());
        if (!multipart)
            return error_response(http::status::bad_request, request.version());
        payload = multipart->data;
    }

    std::string filename;
    if (suffix.empty() || suffix == "/") {
        if (request.count("X-Filename") > 0) {
            if (request.count("X-Filename") != 1)
                return error_response(http::status::bad_request, request.version());
            auto header_name = std::string_view(request["X-Filename"]);
            if (!valid_upload_filename(header_name))
                return error_response(http::status::bad_request, request.version());
            filename.assign(header_name);
        } else if (multipart && multipart->has_x_filename_field) {
            if (!valid_upload_filename(multipart->x_filename_field))
                return error_response(http::status::bad_request, request.version());
            filename = multipart->x_filename_field;
        } else if (multipart && !multipart->disposition_filename.empty()) {
            filename = sanitize_multipart_filename(multipart->disposition_filename);
            if (filename.empty())
                filename = generate_upload_filename(multipart->content_type);
        } else {
            auto ct = multipart ? std::string_view(multipart->content_type)
                                : std::string_view(request[http::field::content_type]);
            filename = generate_upload_filename(ct);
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

    std::size_t written = 0;
    bool write_ok = true;
    while (written < payload.size()) {
        auto n = write(fd, payload.data() + written, payload.size() - written);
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
                      "\",\"bytes\":" + std::to_string(payload.size()) + "}\n";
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
