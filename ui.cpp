#include "ui.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/sysinfo.h>

namespace http = boost::beast::http;

namespace {

long long read_system_uptime_seconds() {
    struct sysinfo info{};
    if (sysinfo(&info) == 0 && info.uptime >= 0)
        return static_cast<long long>(info.uptime);
    return 0;
}

std::string format_utc(std::chrono::system_clock::time_point tp) {
    if (tp == std::chrono::system_clock::time_point{}) return {};
    auto raw = std::chrono::system_clock::to_time_t(tp);
    std::tm utc{};
    gmtime_r(&raw, &utc);
    std::ostringstream out;
    out << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::string format_duration(long long seconds) {
    if (seconds < 0) seconds = 0;
    if (seconds < 60) return std::to_string(seconds) + "s";
    long long minutes = seconds / 60;
    long long rem_s = seconds % 60;
    if (minutes < 60) {
        return std::to_string(minutes) + "m " + std::to_string(rem_s) + "s";
    }
    long long hours = minutes / 60;
    long long rem_m = minutes % 60;
    if (hours < 24) {
        return std::to_string(hours) + "h " + std::to_string(rem_m) + "m " + std::to_string(rem_s) + "s";
    }
    long long days = hours / 24;
    long long rem_h = hours % 24;
    return std::to_string(days) + "d " + std::to_string(rem_h) + "h " +
           std::to_string(rem_m) + "m " + std::to_string(rem_s) + "s";
}

std::string escape_html(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c; break;
        }
    }
    return out;
}

std::string escape_json(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 2);
    out += '"';
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    out += '"';
    return out;
}

void write_json_string_array(std::ostringstream& out, const std::vector<std::string>& items) {
    out << '[';
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out << ',';
        out << escape_json(items[i]);
    }
    out << ']';
}

void write_json_offense_entries(
    std::ostringstream& out, const std::vector<AutoBlacklistEntryState>& entries) {
    out << '[';
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) out << ',';
        const auto& entry = entries[i];
        out << "{"
            << "\"ip\":" << escape_json(entry.ip) << ","
            << "\"count\":" << entry.count << ","
            << "\"block_count\":" << entry.block_count << ","
            << "\"blocked\":" << (entry.blocked ? "true" : "false") << ","
            << "\"seconds_since_last\":" << entry.seconds_since_last << ","
            << "\"seconds_remaining\":" << entry.seconds_remaining
            << "}";
    }
    out << ']';
}

std::string render_json(const IpFilterState& state, const MetricsSnapshot& metrics) {
    std::ostringstream out;
    out << "{"
        << "\"generated_at\":" << escape_json(format_utc(std::chrono::system_clock::now())) << ","
        << "\"reload_interval_seconds\":" << state.reload_interval.count() << ","
        << "\"uptime\":{"
        << "\"server_seconds\":" << metrics.server_uptime_seconds << ","
        << "\"server_started_at\":" << escape_json(format_utc(metrics.server_started_at)) << ","
        << "\"system_seconds\":" << metrics.system_uptime_seconds
        << "},"
        << "\"hits\":{"
        << "\"last_hour\":{"
        << "\"good\":" << metrics.last_hour.good << ","
        << "\"bad\":" << metrics.last_hour.bad << ","
        << "\"total\":" << (metrics.last_hour.good + metrics.last_hour.bad)
        << "},"
        << "\"last_24h\":{"
        << "\"good\":" << metrics.last_24h.good << ","
        << "\"bad\":" << metrics.last_24h.bad << ","
        << "\"total\":" << (metrics.last_24h.good + metrics.last_24h.bad)
        << "}},"
        << "\"whitelist\":{"
        << "\"enabled\":" << (state.whitelist_enabled ? "true" : "false") << ","
        << "\"path\":" << escape_json(state.whitelist_path) << ","
        << "\"loaded_at\":" << escape_json(format_utc(state.whitelist_loaded_at)) << ","
        << "\"last_error\":" << escape_json(state.whitelist_last_error) << ","
        << "\"entries\":";
    write_json_string_array(out, state.whitelist_entries);
    out << "},"
        << "\"blacklist\":{"
        << "\"enabled\":" << (state.blacklist_enabled ? "true" : "false") << ","
        << "\"path\":" << escape_json(state.blacklist_path) << ","
        << "\"loaded_at\":" << escape_json(format_utc(state.blacklist_loaded_at)) << ","
        << "\"last_error\":" << escape_json(state.blacklist_last_error) << ","
        << "\"entries\":";
    write_json_string_array(out, state.blacklist_entries);
    out << "},"
        << "\"auto_blacklist\":{"
        << "\"enabled\":" << (state.auto_config.enabled ? "true" : "false") << ","
        << "\"max_count\":" << state.auto_config.max_count << ","
        << "\"age_seconds\":" << state.auto_config.age.count() << ","
        << "\"block_seconds\":" << state.auto_config.block_duration.count() << ","
        << "\"permanent_after\":" << state.auto_config.permanent_after << ","
        << "\"entries\":";
    write_json_offense_entries(out, state.auto_entries);
    out << "},"
        << "\"subnet_blacklist\":{"
        << "\"enabled\":" << (state.subnet_config.enabled ? "true" : "false") << ","
        << "\"ipv4_prefix\":" << state.subnet_config.ipv4_prefix << ","
        << "\"ipv6_prefix\":" << state.subnet_config.ipv6_prefix << ","
        << "\"max_count\":" << state.subnet_config.max_count << ","
        << "\"age_seconds\":" << state.subnet_config.age.count() << ","
        << "\"block_seconds\":" << state.subnet_config.block_duration.count() << ","
        << "\"permanent_after\":" << state.subnet_config.permanent_after << ","
        << "\"entries\":";
    write_json_offense_entries(out, state.subnet_entries);
    out << "},"
        << "\"subnet_auto_detect\":{"
        << "\"enabled\":" << (state.subnet_auto_config.enabled ? "true" : "false") << ","
        << "\"min_distinct_ips\":" << state.subnet_auto_config.min_distinct_ips << ","
        << "\"age_seconds\":" << state.subnet_auto_config.age.count() << ","
        << "\"block_seconds\":" << state.subnet_auto_config.block_duration.count() << ","
        << "\"permanent_after\":" << state.subnet_auto_config.permanent_after << ","
        << "\"ipv4_min_prefix\":" << state.subnet_auto_config.ipv4_min_prefix << ","
        << "\"ipv4_max_prefix\":" << state.subnet_auto_config.ipv4_max_prefix << ","
        << "\"ipv6_min_prefix\":" << state.subnet_auto_config.ipv6_min_prefix << ","
        << "\"ipv6_max_prefix\":" << state.subnet_auto_config.ipv6_max_prefix << ","
        << "\"tracked_offending_ips\":" << state.subnet_auto_tracked_ips << ","
        << "\"entries\":";
    write_json_offense_entries(out, state.subnet_auto_entries);
    out << "}}\n";
    return out.str();
}

void render_static_list_section(
    std::ostringstream& out, std::string_view title, bool enabled,
    const std::string& path, std::chrono::system_clock::time_point loaded_at,
    const std::string& last_error, const std::vector<std::string>& entries,
    std::chrono::seconds reload_interval) {
    out << "<section class=\"card\">"
        << "<div class=\"card-head\"><h2>" << escape_html(title) << "</h2>"
        << "<span class=\"badge " << (enabled ? "ok" : "muted") << "\">"
        << (enabled ? "ENABLED" : "DISABLED") << "</span></div>";
    if (!enabled) {
        out << "<p class=\"empty\">Not configured.</p></section>";
        return;
    }
    out << "<dl class=\"meta\">"
        << "<div><dt>File</dt><dd><code>" << escape_html(path) << "</code></dd></div>"
        << "<div><dt>Entries</dt><dd>" << entries.size() << "</dd></div>"
        << "<div><dt>Reload interval</dt><dd>" << reload_interval.count() << "s</dd></div>"
        << "<div><dt>Last loaded</dt><dd>" << escape_html(format_utc(loaded_at)) << "</dd></div>"
        << "</dl>";
    if (!last_error.empty()) {
        out << "<div class=\"alert\">Last reload error (keeping previous list): "
            << escape_html(last_error) << "</div>";
    }
    if (entries.empty()) {
        out << "<p class=\"empty\">List is currently empty.</p>";
    } else {
        out << "<ul class=\"ip-list\">";
        for (const auto& entry : entries) {
            out << "<li><code>" << escape_html(entry) << "</code></li>";
        }
        out << "</ul>";
    }
    out << "</section>";
}

std::string render_html(const IpFilterState& state, const MetricsSnapshot& metrics) {
    std::size_t auto_blocked = 0;
    std::size_t auto_tracking = 0;
    for (const auto& entry : state.auto_entries) {
        if (entry.blocked) ++auto_blocked;
        else ++auto_tracking;
    }
    std::size_t subnet_blocked = 0;
    std::size_t subnet_tracking = 0;
    for (const auto& entry : state.subnet_entries) {
        if (entry.blocked) ++subnet_blocked;
        else ++subnet_tracking;
    }
    std::size_t subnet_auto_blocked = state.subnet_auto_entries.size();

    std::ostringstream out;
    out << "<!doctype html>\n<html lang=\"en\">\n<head>\n"
        << "<meta charset=\"utf-8\">\n"
        << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        << "<title>beast-webserver — Status &amp; IP Access</title>\n"
        << "<style>\n"
        << ":root{color-scheme:light dark;--bg:#f6f7f9;--card:#ffffff;--border:#dcdfe4;--text:#181c20;"
        << "--muted:#5f6975;--code:#eff2f5;--ok-bg:#e6f6ec;--ok-fg:#146c35;--bad-bg:#fdecec;"
        << "--bad-fg:#b42318;--warn-bg:#fff4e5;--warn-fg:#9a5200;--accent:#2563eb}\n"
        << "@media(prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--border:#2a323d;"
        << "--text:#e8edf2;--muted:#9aa5b1;--code:#222a34;--ok-bg:#123320;--ok-fg:#6ee7a0;"
        << "--bad-bg:#3b1619;--bad-fg:#fca5a5;--warn-bg:#3a2810;--warn-fg:#fcd34d;--accent:#60a5fa}}\n"
        << "*{box-sizing:border-box}body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;"
        << "background:var(--bg);color:var(--text);line-height:1.45}\n"
        << ".wrap{max-width:1040px;margin:0 auto}\n"
        << "header{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:center;margin-bottom:20px}\n"
        << "h1{margin:0;font-size:1.35rem}h2{margin:0;font-size:1.05rem}\n"
        << ".sub{color:var(--muted);font-size:.88rem;margin-top:2px}\n"
        << ".controls{display:flex;gap:10px;align-items:center;flex-wrap:wrap;font-size:.88rem}\n"
        << "button,select,a.btn{background:var(--card);color:var(--text);border:1px solid var(--border);"
        << "border-radius:6px;padding:6px 10px;font-size:.88rem;text-decoration:none;cursor:pointer}\n"
        << "button:hover,a.btn:hover{border-color:var(--accent)}\n"
        << ".stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}\n"
        << ".stat{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px 14px}\n"
        << ".stat .label{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.04em}\n"
        << ".stat .value{font-size:1.35rem;font-weight:700;margin-top:4px}\n"
        << ".stat .detail{color:var(--muted);font-size:.8rem;margin-top:4px}\n"
        << ".hits-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px}\n"
        << ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px;margin-top:16px}\n"
        << ".card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px}\n"
        << ".card-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px}\n"
        << ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:700}\n"
        << ".badge.ok{background:var(--ok-bg);color:var(--ok-fg)}\n"
        << ".badge.bad{background:var(--bad-bg);color:var(--bad-fg)}\n"
        << ".badge.warn{background:var(--warn-bg);color:var(--warn-fg)}\n"
        << ".badge.muted{background:var(--code);color:var(--muted)}\n"
        << ".meta{display:flex;flex-wrap:wrap;gap:10px 22px;margin:0 0 12px;font-size:.88rem}\n"
        << ".meta dt{color:var(--muted);font-size:.78rem}.meta dd{margin:2px 0 0}\n"
        << "code{background:var(--code);padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:.86rem}\n"
        << ".alert{background:var(--warn-bg);color:var(--warn-fg);padding:8px 10px;border-radius:6px;margin-bottom:12px;font-size:.86rem}\n"
        << ".empty{color:var(--muted);margin:6px 0 0;font-size:.9rem}\n"
        << "table{width:100%;border-collapse:collapse;font-size:.9rem}\n"
        << "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}\n"
        << "th{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.03em}\n"
        << "tr:last-child td{border-bottom:none}\n"
        << ".ip-list{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:6px}\n"
        << "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        << "<header><div><h1>beast-webserver Status &amp; IP Access</h1>"
        << "<div class=\"sub\">Updated " << escape_html(format_utc(std::chrono::system_clock::now())) << "</div></div>"
        << "<div class=\"controls\">"
        << "<label>Auto-refresh <select id=\"refresh\">"
        << "<option value=\"0\">Off</option><option value=\"2\">2s</option>"
        << "<option value=\"5\">5s</option><option value=\"10\">10s</option></select></label>"
        << "<button type=\"button\" onclick=\"location.reload()\">Refresh</button>"
        << "<a class=\"btn\" href=\"/api/state\">JSON</a>"
        << "</div></header>\n";

    out << "<div class=\"stats\">"
        << "<div class=\"stat\"><div class=\"label\">Webserver Uptime</div><div class=\"value\">"
        << escape_html(format_duration(metrics.server_uptime_seconds))
        << "</div><div class=\"detail\">Started "
        << escape_html(format_utc(metrics.server_started_at)) << "</div></div>"
        << "<div class=\"stat\"><div class=\"label\">System Uptime</div><div class=\"value\">"
        << escape_html(format_duration(metrics.system_uptime_seconds))
        << "</div><div class=\"detail\">Host OS uptime</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Hits (Last 1h)</div>"
        << "<div class=\"hits-row\">"
        << "<span class=\"badge ok\">Good: " << metrics.last_hour.good << "</span>"
        << "<span class=\"badge bad\">Bad: " << metrics.last_hour.bad << "</span>"
        << "</div><div class=\"detail\">Total: "
        << (metrics.last_hour.good + metrics.last_hour.bad) << " (excl. UI)</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Hits (Last 24h)</div>"
        << "<div class=\"hits-row\">"
        << "<span class=\"badge ok\">Good: " << metrics.last_24h.good << "</span>"
        << "<span class=\"badge bad\">Bad: " << metrics.last_24h.bad << "</span>"
        << "</div><div class=\"detail\">Total: "
        << (metrics.last_24h.good + metrics.last_24h.bad) << " (excl. UI)</div></div>"
        << "</div>\n";

    out << "<div class=\"stats\">"
        << "<div class=\"stat\"><div class=\"label\">Whitelist Entries</div><div class=\"value\">"
        << (state.whitelist_enabled ? std::to_string(state.whitelist_entries.size()) : "Off") << "</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Blacklist Entries</div><div class=\"value\">"
        << (state.blacklist_enabled ? std::to_string(state.blacklist_entries.size()) : "Off") << "</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Auto-Blocked</div><div class=\"value\">"
        << (state.auto_config.enabled ? std::to_string(auto_blocked) : "Off") << "</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Auto-Tracking</div><div class=\"value\">"
        << (state.auto_config.enabled ? std::to_string(auto_tracking) : "Off") << "</div></div>"
        << "<div class=\"stat\"><div class=\"label\">Subnet-Blocked</div><div class=\"value\">"
        << ((state.subnet_config.enabled || state.subnet_auto_config.enabled)
                ? std::to_string(subnet_blocked + subnet_auto_blocked)
                : "Off")
        << "</div>"
        << (state.subnet_config.enabled && state.subnet_auto_config.enabled
                ? ("<div class=\"detail\">Tracking: " + std::to_string(subnet_tracking) +
                   " subnets, " + std::to_string(state.subnet_auto_tracked_ips) + " IPs</div>")
                : state.subnet_config.enabled
                    ? ("<div class=\"detail\">Tracking: " + std::to_string(subnet_tracking) + "</div>")
                    : state.subnet_auto_config.enabled
                        ? ("<div class=\"detail\">Watching: " +
                           std::to_string(state.subnet_auto_tracked_ips) + " offending IPs</div>")
                        : "")
        << "</div>"
        << "</div>\n";

    // Auto-blacklist card
    out << "<section class=\"card\">"
        << "<div class=\"card-head\"><h2>Auto-Blacklist</h2>"
        << "<span class=\"badge " << (state.auto_config.enabled ? "ok" : "muted") << "\">"
        << (state.auto_config.enabled ? "ENABLED" : "DISABLED") << "</span></div>";
    if (!state.auto_config.enabled) {
        out << "<p class=\"empty\">Not configured.</p>";
    } else {
        out << "<dl class=\"meta\">"
            << "<div><dt>Max error count</dt><dd>" << state.auto_config.max_count << "</dd></div>"
            << "<div><dt>Age-off window</dt><dd>" << state.auto_config.age.count() << "s</dd></div>"
            << "<div><dt>Block duration</dt><dd>" << state.auto_config.block_duration.count() << "s</dd></div>"
            << "<div><dt>Permanent ban</dt><dd>"
            << (state.auto_config.permanent_after > 0
                    ? ("After " + std::to_string(state.auto_config.permanent_after) +
                       (state.auto_config.permanent_after == 1 ? " auto-block" : " auto-blocks"))
                    : "Disabled")
            << "</dd></div>"
            << "</dl>";
        if (state.auto_entries.empty()) {
            out << "<p class=\"empty\">No active tracked or blocked clients.</p>";
        } else {
            out << "<table><thead><tr>"
                << "<th>Client IP</th><th>Status</th><th>Error Count</th><th>Auto-Blocks</th>"
                << "<th>Last Offense</th><th>Expires</th></tr></thead><tbody>";
            for (const auto& entry : state.auto_entries) {
                out << "<tr><td><code>" << escape_html(entry.ip) << "</code></td>"
                    << "<td><span class=\"badge " << (entry.blocked ? "bad" : "warn") << "\">"
                    << (entry.blocked ? "BLOCKED" : "TRACKING") << "</span></td>"
                    << "<td>" << entry.count << " / " << state.auto_config.max_count << "</td>"
                    << "<td>" << entry.block_count;
                if (state.auto_config.permanent_after > 0)
                    out << " / " << state.auto_config.permanent_after;
                out << "</td>"
                    << "<td>" << escape_html(format_duration(entry.seconds_since_last)) << " ago</td>"
                    << "<td>" << (entry.blocked ? "Unblocks in " : "Ages off in ")
                    << escape_html(format_duration(entry.seconds_remaining)) << "</td></tr>";
            }
            out << "</tbody></table>";
        }
    }
    out << "</section>\n";

    // Subnet-blacklist card
    out << "<section class=\"card\" style=\"margin-top:16px\">"
        << "<div class=\"card-head\"><h2>Subnet Blacklist</h2>"
        << "<span class=\"badge " << (state.subnet_config.enabled ? "ok" : "muted") << "\">"
        << (state.subnet_config.enabled ? "ENABLED" : "DISABLED") << "</span></div>";
    if (!state.subnet_config.enabled) {
        out << "<p class=\"empty\">Not configured.</p>";
    } else {
        out << "<dl class=\"meta\">"
            << "<div><dt>IPv4 prefix</dt><dd>/" << state.subnet_config.ipv4_prefix << "</dd></div>"
            << "<div><dt>IPv6 prefix</dt><dd>/" << state.subnet_config.ipv6_prefix << "</dd></div>"
            << "<div><dt>Max error count</dt><dd>" << state.subnet_config.max_count << "</dd></div>"
            << "<div><dt>Age-off window</dt><dd>" << state.subnet_config.age.count() << "s</dd></div>"
            << "<div><dt>Block duration</dt><dd>" << state.subnet_config.block_duration.count() << "s</dd></div>"
            << "<div><dt>Permanent ban</dt><dd>"
            << (state.subnet_config.permanent_after > 0
                    ? ("After " + std::to_string(state.subnet_config.permanent_after) +
                       (state.subnet_config.permanent_after == 1 ? " subnet-block" : " subnet-blocks"))
                    : "Disabled")
            << "</dd></div>"
            << "</dl>";
        if (state.subnet_entries.empty()) {
            out << "<p class=\"empty\">No active tracked or blocked subnets.</p>";
        } else {
            out << "<table><thead><tr>"
                << "<th>Subnet</th><th>Status</th><th>Error Count</th><th>Subnet-Blocks</th>"
                << "<th>Last Offense</th><th>Expires</th></tr></thead><tbody>";
            for (const auto& entry : state.subnet_entries) {
                out << "<tr><td><code>" << escape_html(entry.ip) << "</code></td>"
                    << "<td><span class=\"badge " << (entry.blocked ? "bad" : "warn") << "\">"
                    << (entry.blocked ? "BLOCKED" : "TRACKING") << "</span></td>"
                    << "<td>" << entry.count << " / " << state.subnet_config.max_count << "</td>"
                    << "<td>" << entry.block_count;
                if (state.subnet_config.permanent_after > 0)
                    out << " / " << state.subnet_config.permanent_after;
                out << "</td>"
                    << "<td>" << escape_html(format_duration(entry.seconds_since_last)) << " ago</td>"
                    << "<td>" << (entry.blocked ? "Unblocks in " : "Ages off in ")
                    << escape_html(format_duration(entry.seconds_remaining)) << "</td></tr>";
            }
            out << "</tbody></table>";
        }
    }
    out << "</section>\n";

    // Subnet auto-detection card
    out << "<section class=\"card\" style=\"margin-top:16px\">"
        << "<div class=\"card-head\"><h2>Subnet Auto-Detection</h2>"
        << "<span class=\"badge " << (state.subnet_auto_config.enabled ? "ok" : "muted") << "\">"
        << (state.subnet_auto_config.enabled ? "ENABLED" : "DISABLED") << "</span></div>";
    if (!state.subnet_auto_config.enabled) {
        out << "<p class=\"empty\">Not configured.</p>";
    } else {
        out << "<dl class=\"meta\">"
            << "<div><dt>Min distinct IPs</dt><dd>" << state.subnet_auto_config.min_distinct_ips << "</dd></div>"
            << "<div><dt>IPv4 bounds</dt><dd>/" << state.subnet_auto_config.ipv4_min_prefix
            << " &ndash; /" << state.subnet_auto_config.ipv4_max_prefix << "</dd></div>"
            << "<div><dt>IPv6 bounds</dt><dd>/" << state.subnet_auto_config.ipv6_min_prefix
            << " &ndash; /" << state.subnet_auto_config.ipv6_max_prefix << "</dd></div>"
            << "<div><dt>Window</dt><dd>" << state.subnet_auto_config.age.count() << "s</dd></div>"
            << "<div><dt>Block duration</dt><dd>" << state.subnet_auto_config.block_duration.count() << "s</dd></div>"
            << "<div><dt>Tracked offending IPs</dt><dd>" << state.subnet_auto_tracked_ips << "</dd></div>"
            << "<div><dt>Permanent ban</dt><dd>"
            << (state.subnet_auto_config.permanent_after > 0
                    ? ("After " + std::to_string(state.subnet_auto_config.permanent_after) +
                       (state.subnet_auto_config.permanent_after == 1 ? " subnet-block" : " subnet-blocks"))
                    : "Disabled")
            << "</dd></div>"
            << "</dl>";
        if (state.subnet_auto_entries.empty()) {
            out << "<p class=\"empty\">No active auto-detected subnets.</p>";
        } else {
            out << "<table><thead><tr>"
                << "<th>Detected Subnet</th><th>Status</th><th>Cluster Size</th><th>Subnet-Blocks</th>"
                << "<th>Detected</th><th>Expires</th></tr></thead><tbody>";
            for (const auto& entry : state.subnet_auto_entries) {
                out << "<tr><td><code>" << escape_html(entry.ip) << "</code></td>"
                    << "<td><span class=\"badge bad\">BLOCKED</span></td>"
                    << "<td>" << entry.count << " IPs</td>"
                    << "<td>" << entry.block_count;
                if (state.subnet_auto_config.permanent_after > 0)
                    out << " / " << state.subnet_auto_config.permanent_after;
                out << "</td>"
                    << "<td>" << escape_html(format_duration(entry.seconds_since_last)) << " ago</td>"
                    << "<td>Unblocks in " << escape_html(format_duration(entry.seconds_remaining)) << "</td></tr>";
            }
            out << "</tbody></table>";
        }
    }
    out << "</section>\n";

    out << "<div class=\"grid\">";
    render_static_list_section(
        out, "Whitelist", state.whitelist_enabled, state.whitelist_path,
        state.whitelist_loaded_at, state.whitelist_last_error,
        state.whitelist_entries, state.reload_interval);
    render_static_list_section(
        out, "Blacklist", state.blacklist_enabled, state.blacklist_path,
        state.blacklist_loaded_at, state.blacklist_last_error,
        state.blacklist_entries, state.reload_interval);
    out << "</div>\n";

    out << "<script>\n"
        << "(function(){\n"
        << "  var sel=document.getElementById('refresh'), timer=null;\n"
        << "  var saved=sessionStorage.getItem('ui_refresh')||'5';\n"
        << "  sel.value=saved;\n"
        << "  function arm(){if(timer)clearInterval(timer);var s=parseInt(sel.value,10)||0;"
        << "    if(s>0)timer=setInterval(function(){location.reload();},s*1000);}\n"
        << "  sel.addEventListener('change',function(){sessionStorage.setItem('ui_refresh',sel.value);arm();});\n"
        << "  arm();\n"
        << "})();\n"
        << "</script>\n"
        << "</div>\n</body>\n</html>\n";
    return out.str();
}

http::response<http::string_body> make_response(
    http::status status, unsigned version, std::string_view content_type, std::string body) {
    http::response<http::string_body> response{status, version};
    response.set(http::field::content_type, content_type);
    response.set(http::field::cache_control, "no-store");
    response.set("X-Content-Type-Options", "nosniff");
    response.body() = std::move(body);
    response.prepare_payload();
    return response;
}

} // namespace

ServerMetrics::ServerMetrics()
    : started_steady_(Clock::now()),
      started_wall_(std::chrono::system_clock::now()) {}

void ServerMetrics::record_hit(unsigned status) {
    auto now = Clock::now();
    auto elapsed_min = std::chrono::duration_cast<std::chrono::minutes>(now - started_steady_).count();
    if (elapsed_min < 0) elapsed_min = 0;
    auto slot = static_cast<std::int64_t>(elapsed_min);
    auto idx = static_cast<std::size_t>(slot % static_cast<std::int64_t>(minutes_per_day));
    bool good = (status >= 100 && status < 400);

    std::lock_guard lock(mutex_);
    auto& bucket = buckets_[idx];
    if (bucket.minute != slot) {
        bucket.minute = slot;
        bucket.good = 0;
        bucket.bad = 0;
    }
    if (good) ++bucket.good;
    else ++bucket.bad;
}

MetricsSnapshot ServerMetrics::snapshot() const {
    auto now = Clock::now();
    auto elapsed_s = std::chrono::duration_cast<std::chrono::seconds>(now - started_steady_).count();
    if (elapsed_s < 0) elapsed_s = 0;
    auto cur_min = static_cast<std::int64_t>(elapsed_s / 60);

    MetricsSnapshot snap;
    snap.server_uptime_seconds = static_cast<long long>(elapsed_s);
    snap.server_started_at = started_wall_;
    snap.system_uptime_seconds = read_system_uptime_seconds();

    std::lock_guard lock(mutex_);
    for (const auto& bucket : buckets_) {
        if (bucket.minute < 0) continue;
        auto age_min = cur_min - bucket.minute;
        if (age_min < 0 || age_min >= static_cast<std::int64_t>(minutes_per_day)) continue;
        snap.last_24h.good += bucket.good;
        snap.last_24h.bad += bucket.bad;
        if (age_min < 60) {
            snap.last_hour.good += bucket.good;
            snap.last_hour.bad += bucket.bad;
        }
    }
    return snap;
}

http::response<http::string_body> handle_ui_request(
    const http::request<http::string_body>& request,
    const IpFilter& ip_filter,
    const ServerMetrics& metrics,
    std::chrono::seconds reload_interval) {
    auto version = request.version() == 10 ? 10u : 11u;
    if (request.method() != http::verb::get && request.method() != http::verb::head) {
        auto response = make_response(
            http::status::method_not_allowed, version, "text/plain", "Method Not Allowed\n");
        response.set(http::field::allow, "GET, HEAD");
        return response;
    }

    std::string_view target = request.target();
    auto path = target.substr(0, target.find('?'));
    if (path == "/" || path == "/index.html") {
        auto state = ip_filter.snapshot(reload_interval);
        auto snap = metrics.snapshot();
        return make_response(
            http::status::ok, version, "text/html; charset=utf-8", render_html(state, snap));
    }
    if (path == "/api/state") {
        auto state = ip_filter.snapshot(reload_interval);
        auto snap = metrics.snapshot();
        return make_response(
            http::status::ok, version, "application/json", render_json(state, snap));
    }
    return make_response(http::status::not_found, version, "text/plain", "Not Found\n");
}
