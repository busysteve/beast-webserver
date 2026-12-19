#pragma once

#include "config.hpp"
#include "ip_filter.hpp"

#include <boost/asio/ip/address.hpp>
#include <boost/beast/http.hpp>

#include <filesystem>
#include <string>
#include <string_view>

namespace http = boost::beast::http;

using Request = http::request<http::string_body>;
using TextResponse = http::response<http::string_body>;
using FileResponse = http::response<http::file_body>;

struct ConnectionInfo {
    std::string tls_name;
    std::string server_port;
    std::string remote_address;
    boost::asio::ip::address remote_ip;
};

std::string host_name(const Request& request);
std::string decode_path(std::string_view raw);
bool beneath(const std::filesystem::path& root, const std::filesystem::path& candidate);
std::string_view mime_type(const std::filesystem::path& path);

TextResponse error_response_code(unsigned status_code, unsigned version);
TextResponse error_response(http::status status, unsigned version);
TextResponse blocked_ascii_response(unsigned status_code, unsigned version);
bool is_blacklist_decision(IpDecision decision);
BlockAction block_action_for(const Config& config, IpDecision decision);

std::string log_field(std::string_view value);
void log_closed(const std::string& remote_address, bool tls);
void log_response(const Request& request, const ConnectionInfo& info, unsigned status);

bool valid_proxy_target(std::string_view target, http::verb method);
bool match_route_prefix(std::string_view raw_path, const ProxyRoute& entry,
                        std::string_view& suffix);
bool match_upload_prefix(std::string_view raw_path, const UploadRoute& entry,
                         std::string_view& suffix);
std::uint64_t body_limit_for_request(const Config& config, const Request& request);
TextResponse handle_upload_request(const UploadRoute& upload, std::string_view suffix,
                                   const Request& request);
std::string build_route_target(const ProxyUpstream& upstream, std::string_view raw_target,
                               std::string_view suffix, std::string_view raw_query);
