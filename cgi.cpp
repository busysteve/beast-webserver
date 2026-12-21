#include "cgi.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <map>
#include <memory>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdexcept>
#include <string_view>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

struct Timeout {};
struct Pipe {
    int fd[2]{-1, -1};

    Pipe() {
        if (pipe2(fd, O_CLOEXEC) != 0)
            throw std::system_error(errno, std::generic_category(), "pipe2");
    }
    ~Pipe() {
        for (int descriptor : fd)
            if (descriptor >= 0) close(descriptor);
    }
    void close_writer() {
        close(fd[1]);
        fd[1] = -1;
    }
};

void check(int error) {
    if (error) throw std::system_error(error, std::generic_category(), "CGI process");
}

struct SpawnSettings {
    posix_spawn_file_actions_t files;
    posix_spawnattr_t attributes;

    SpawnSettings() {
        check(posix_spawn_file_actions_init(&files));
        if (int error = posix_spawnattr_init(&attributes)) {
            posix_spawn_file_actions_destroy(&files);
            check(error);
        }
    }
    ~SpawnSettings() {
        posix_spawnattr_destroy(&attributes);
        posix_spawn_file_actions_destroy(&files);
    }
};

struct Child {
    pid_t pid = -1;

    ~Child() {
        if (pid <= 0) return;
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }

    void wait(Clock::time_point deadline) {
        while (Clock::now() < deadline) {
            int status;
            auto result = waitpid(pid, &status, WNOHANG);
            if (result == pid) {
                pid = -1;
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
                    throw std::runtime_error("CGI exited unsuccessfully");
                return;
            }
            if (result < 0 && errno != EINTR) check(errno);
            std::this_thread::sleep_for(5ms);
        }
        throw Timeout{};
    }
};

std::string capture(const CgiRequest& cgi, const http::request<http::string_body>& req) {
    auto close_input = [](FILE* file) { fclose(file); };
    std::unique_ptr<FILE, decltype(close_input)> input(tmpfile(), close_input);
    if (!input || fwrite(req.body().data(), 1, req.body().size(), input.get()) != req.body().size()
        || fflush(input.get()) != 0 || fseek(input.get(), 0, SEEK_SET) != 0)
        throw std::runtime_error("CGI request body could not be staged");

    std::vector<std::string> env{
        "PATH=/usr/bin:/bin", "GATEWAY_INTERFACE=CGI/1.1",
        "SERVER_SOFTWARE=beast-webserver", "SERVER_PROTOCOL=HTTP/1." + std::to_string(req.version() % 10),
        "REQUEST_METHOD=" + std::string(req.method_string()), "SCRIPT_NAME=" + cgi.script_name,
        "SCRIPT_FILENAME=" + cgi.script.string(), "QUERY_STRING=" + cgi.query,
        "REQUEST_URI=" + std::string(req.target()), "SERVER_NAME=" + cgi.server_name,
        "SERVER_PORT=" + cgi.server_port, "REMOTE_ADDR=" + cgi.remote_address,
        "CONTENT_LENGTH=" + std::to_string(req.body().size()),
        "CONTENT_TYPE=" + std::string(req[http::field::content_type]),
        "HTTP_HOST=" + std::string(req[http::field::host]),
        "BEAST_CGI_MAX_OUTPUT=" + std::to_string(cgi.max_output_bytes)
    };
    if (cgi.tls) env.emplace_back("HTTPS=on");
    for (const auto& [name, field] : std::array{
             std::pair{"HTTP_ACCEPT", http::field::accept},
             std::pair{"HTTP_ACCEPT_ENCODING", http::field::accept_encoding},
             std::pair{"HTTP_ACCEPT_LANGUAGE", http::field::accept_language},
             std::pair{"HTTP_CONTENT_ENCODING", http::field::content_encoding},
             std::pair{"HTTP_COOKIE", http::field::cookie},
             std::pair{"HTTP_ORIGIN", http::field::origin},
             std::pair{"HTTP_REFERER", http::field::referer},
             std::pair{"HTTP_USER_AGENT", http::field::user_agent}}) {
        if (req.count(field)) env.emplace_back(std::string(name) + "=" + std::string(req[field]));
    }
    // Forward safe custom X-* request headers (e.g. X-CSRF-Token, X-Requested-With) as HTTP_X_*
    // while strictly excluding Authorization and Proxy (httpoxy).
    std::map<std::string, std::string> custom_headers;
    constexpr std::size_t max_custom_headers = 32;
    constexpr std::size_t max_custom_header_value = 4096;
    for (const auto& field : req) {
        auto raw_name = field.name_string();
        if (raw_name.size() < 3 ||
            !((raw_name[0] == 'X' || raw_name[0] == 'x') && raw_name[1] == '-'))
            continue;
        if (raw_name.size() > 64) continue;
        std::string env_name = "HTTP_";
        env_name.reserve(5 + raw_name.size());
        bool valid_name = true;
        for (char c : raw_name) {
            if (c >= 'a' && c <= 'z') {
                env_name.push_back(static_cast<char>(c - ('a' - 'A')));
            } else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                env_name.push_back(c);
            } else if (c == '-') {
                env_name.push_back('_');
            } else {
                valid_name = false;
                break;
            }
        }
        if (!valid_name) continue;
        auto val = field.value();
        if (val.find('\0') != val.npos || val.find('\r') != val.npos || val.find('\n') != val.npos)
            continue;
        auto it = custom_headers.find(env_name);
        if (it == custom_headers.end()) {
            if (custom_headers.size() >= max_custom_headers) continue;
            if (val.size() <= max_custom_header_value)
                custom_headers.emplace(std::move(env_name), std::string(val));
        } else if (it->second.size() + 2 + val.size() <= max_custom_header_value) {
            it->second += ", ";
            it->second.append(val.data(), val.size());
        }
    }
    for (const auto& [name, value] : custom_headers)
        env.emplace_back(name + "=" + value);
    std::vector<char*> environment;
    for (auto& entry : env) environment.push_back(entry.data());
    environment.push_back(nullptr);

    int input_fd = fileno(input.get());
    int dup_input_fd = -1;
    auto close_dup_input = [&] {
        if (dup_input_fd >= 0) close(dup_input_fd);
    };
    struct FdGuard {
        int& fd;
        ~FdGuard() { if (fd >= 0) close(fd); }
    } input_guard{dup_input_fd};
    if (input_fd < 3) {
        dup_input_fd = fcntl(input_fd, F_DUPFD_CLOEXEC, 3);
        if (dup_input_fd < 0)
            throw std::system_error(errno, std::generic_category(), "fcntl");
        input_fd = dup_input_fd;
    }

    Pipe output;
    int dup_output_fd = -1;
    FdGuard output_guard{dup_output_fd};
    int write_fd = output.fd[1];
    if (write_fd < 3) {
        dup_output_fd = fcntl(write_fd, F_DUPFD_CLOEXEC, 3);
        if (dup_output_fd < 0)
            throw std::system_error(errno, std::generic_category(), "fcntl");
        write_fd = dup_output_fd;
    }

    SpawnSettings settings;
    check(posix_spawn_file_actions_adddup2(&settings.files, input_fd, STDIN_FILENO));
    check(posix_spawn_file_actions_adddup2(&settings.files, write_fd, STDOUT_FILENO));
    check(posix_spawn_file_actions_addchdir_np(&settings.files, cgi.script.parent_path().c_str()));
    check(posix_spawn_file_actions_addclosefrom_np(&settings.files, 3));
    check(posix_spawnattr_setpgroup(&settings.attributes, 0));
    check(posix_spawnattr_setflags(&settings.attributes, POSIX_SPAWN_SETPGROUP));

    auto executable = cgi.script.string();
    char* args[]{executable.data(), nullptr};
    Child child;
    pid_t pid;
    check(posix_spawn(&pid, executable.c_str(), &settings.files, &settings.attributes,
                     args, environment.data()));
    child.pid = pid;
    if (dup_output_fd >= 0) {
        close(dup_output_fd);
        dup_output_fd = -1;
    }
    close_dup_input();
    dup_input_fd = -1;
    output.close_writer();

    const auto deadline = Clock::now() + cgi.timeout;
    std::string result;
    std::array<char, 8192> buffer;
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms) throw Timeout{};
        pollfd reader{output.fd[0], POLLIN, 0};
        int ready = poll(&reader, 1, static_cast<int>(remaining.count()));
        if (ready == 0) throw Timeout{};
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) check(errno);
        auto size = read(reader.fd, buffer.data(), buffer.size());
        if (size == 0) break;
        if (size < 0 && errno == EINTR) continue;
        if (size < 0) check(errno);
        result.append(buffer.data(), static_cast<std::size_t>(size));
        if (static_cast<std::uint64_t>(result.size()) > cgi.max_output_bytes)
            throw std::runtime_error("CGI output limit exceeded");
    }
    child.wait(deadline);
    return result;
}

bool header_token(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || std::string_view("!#$%&'*+-.^`_|~").find(c) != std::string_view::npos;
}

http::response<http::string_body> parse_output(
    std::string output, unsigned version, std::uint64_t max_header_bytes) {
    auto header_end = output.find("\n\n");
    std::size_t delimiter_size = 2;
    auto crlf_end = output.find("\r\n\r\n");
    if (crlf_end < header_end) {
        header_end = crlf_end;
        delimiter_size = 4;
    }
    if (header_end == output.npos ||
        static_cast<std::uint64_t>(header_end) > max_header_bytes ||
        header_end + delimiter_size > output.size())
        throw std::runtime_error("Invalid CGI headers");

    http::response<http::string_body> response{http::status::ok, version};
    std::string_view headers(output.data(), header_end);
    bool has_status = false;
    while (!headers.empty()) {
        auto end = headers.find('\n');
        auto line = headers.substr(0, end);
        headers.remove_prefix(end == headers.npos ? headers.size() : end + 1);
        if (line.ends_with('\r')) line.remove_suffix(1);
        auto colon = line.find(':');
        if (colon == line.npos || colon == 0 ||
            !std::all_of(line.begin(), line.begin() + colon, header_token))
            throw std::runtime_error("Invalid CGI header name");
        auto name = line.substr(0, colon);
        auto value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
            value.remove_prefix(1);
        if (std::any_of(value.begin(), value.end(), [](unsigned char c) {
                return (c < 32 && c != '\t') || c == 127;
            }))
            throw std::runtime_error("Invalid CGI header value");

        if (boost::beast::iequals(name, "Status")) {
            unsigned code = 0;
            auto parsed = std::from_chars(value.data(), value.data() + value.size(), code);
            if (has_status || parsed.ec != std::errc{} || parsed.ptr - value.data() != 3 ||
                (parsed.ptr != value.data() + value.size() && *parsed.ptr != ' ') ||
                code < 200 || code > 599)
                throw std::runtime_error("Invalid CGI status");
            response.result(code);
            has_status = true;
        } else {
            constexpr std::string_view ignored[]{"Content-Length", "Transfer-Encoding",
                "Connection", "Keep-Alive", "Upgrade", "TE", "Trailer", "Proxy-Connection",
                "Proxy-Authenticate", "Proxy-Authorization", "Server"};
            if (std::none_of(std::begin(ignored), std::end(ignored),
                             [&](auto field) { return boost::beast::iequals(name, field); }))
                response.insert(name, value);
        }
    }
    if (!has_status && response.count(http::field::location))
        response.result(http::status::found);
    if (response.result_int() != 204 && response.result_int() != 205 && response.result_int() != 304) {
        output.erase(0, header_end + delimiter_size);
        response.body() = std::move(output);
    }
    if (response.result_int() != 204 && response.result_int() != 304)
        response.prepare_payload();
    return response;
}
} // namespace

http::response<http::string_body> run_cgi(
    const CgiRequest& cgi, const http::request<http::string_body>& request) {
    http::status error;
    try {
        return parse_output(capture(cgi, request), request.version(), cgi.max_header_bytes);
    } catch (const Timeout&) {
        error = http::status::gateway_timeout;
    } catch (const std::exception&) {
        error = http::status::bad_gateway;
    }
    http::response<http::string_body> response{error, request.version()};
    response.set(http::field::content_type, "text/plain; charset=utf-8");
    response.body() = std::string(response.reason()) + "\n";
    response.prepare_payload();
    return response;
}
