#!/usr/bin/env python3
"""CGI directory file browser for beast-webserver.

Configure BASE_DIR below to point to the directory you want to browse.
Query parameters:
  dir=<rel/path>     Subdirectory beneath BASE_DIR (default: root)
  sort=name|size|mtime  Sort order (default: name)
  format=html|json   Response format (default: html)
"""

import datetime
import html
import json
import os
import sys
import urllib.parse
from pathlib import Path

# Directory to list (defaults to ../alpha relative to this CGI script).
BASE_DIR = (Path(__file__).resolve().parent.parent / "alpha").resolve()
DOWNLOAD_SCRIPT = "/cgi-bin/download.py"


def send_response(status: str, content_type: str, body: str, extra_headers=None, head_only: bool = False) -> None:
    out = [f"Status: {status}", f"Content-Type: {content_type}", "X-Content-Type-Options: nosniff", "Cache-Control: no-store"]
    if extra_headers:
        out.extend(extra_headers)
    sys.stdout.write("\r\n".join(out) + "\r\n\r\n")
    if not head_only:
        sys.stdout.write(body)
    sys.stdout.flush()


def send_error(status: str, message: str, extra_headers=None, head_only: bool = False) -> None:
    send_response(status, "text/plain; charset=utf-8", message + "\n", extra_headers, head_only)


def format_size(num: int) -> str:
    size = float(num)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024.0 or unit == "GiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{num} B"


def format_mtime(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def is_within_base(base: Path, candidate: Path) -> bool:
    try:
        return os.path.commonpath([str(base), str(candidate)]) == str(base)
    except ValueError:
        return False


def resolve_subdir(base: Path, raw_dir: str):
    if not raw_dir or raw_dir == "/":
        return base, []
    if "\x00" in raw_dir or "\\" in raw_dir:
        return None, None
    parts = [p for p in raw_dir.split("/") if p]
    for part in parts:
        if part in (".", "..") or part.startswith("."):
            return None, None
    candidate = base.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None, None
    if not is_within_base(base, resolved) or not resolved.is_dir():
        return None, None
    return resolved, parts


def list_directory(base: Path, current: Path, rel_parts: list[str], sort_key: str) -> list[dict]:
    entries = []
    with os.scandir(current) as it:
        for entry in it:
            if entry.name.startswith("."):
                continue
            try:
                resolved = Path(entry.path).resolve(strict=True)
                if not is_within_base(base, resolved):
                    continue
                st = resolved.stat()
            except OSError:
                continue
            is_dir = resolved.is_dir()
            if not is_dir and not resolved.is_file():
                continue
            rel_path = "/".join(rel_parts + [entry.name])
            entries.append({
                "name": entry.name,
                "path": rel_path,
                "type": "dir" if is_dir else "file",
                "size": 0 if is_dir else st.st_size,
                "mtime": int(st.st_mtime),
                "mtime_utc": format_mtime(st.st_mtime),
            })

    if sort_key == "size":
        entries.sort(key=lambda e: (e["type"] != "dir", -e["size"], e["name"].lower()))
    elif sort_key == "mtime":
        entries.sort(key=lambda e: (e["type"] != "dir", -e["mtime"], e["name"].lower()))
    else:
        entries.sort(key=lambda e: (e["type"] != "dir", e["name"].lower()))
    return entries


def render_html(script_name: str, rel_parts: list[str], entries: list[dict], sort_key: str) -> str:
    rel_display = "/" + "/".join(rel_parts)
    rel_query = "/".join(rel_parts)

    crumbs = [f'<a href="{html.escape(script_name)}">/</a>']
    acc = []
    for part in rel_parts:
        acc.append(part)
        href = f"{script_name}?dir={urllib.parse.quote('/'.join(acc), safe='/')}"
        crumbs.append(f'<a href="{html.escape(href)}">{html.escape(part)}</a>')
    breadcrumb_html = " / ".join(crumbs)

    def sort_link(key: str, label: str) -> str:
        params = {"sort": key}
        if rel_query:
            params["dir"] = rel_query
        href = f"{script_name}?{urllib.parse.urlencode(params)}"
        active = ' class="active"' if sort_key == key else ""
        return f'<a{active} href="{html.escape(href)}">{html.escape(label)}</a>'

    json_params = {"format": "json"}
    if rel_query:
        json_params["dir"] = rel_query
    if sort_key != "name":
        json_params["sort"] = sort_key
    json_href = f"{script_name}?{urllib.parse.urlencode(json_params)}"

    rows = []
    if rel_parts:
        parent = "/".join(rel_parts[:-1])
        parent_href = script_name if not parent else f"{script_name}?dir={urllib.parse.quote(parent, safe='/')}"
        rows.append(
            f'<tr><td><a class="dir" href="{html.escape(parent_href)}">../</a></td>'
            f'<td>-</td><td>-</td><td></td></tr>'
        )

    for entry in entries:
        q_path = urllib.parse.quote(entry["path"], safe="/")
        if entry["type"] == "dir":
            href = f"{script_name}?dir={q_path}"
            rows.append(
                f'<tr><td><a class="dir" href="{html.escape(href)}">{html.escape(entry["name"])}/</a></td>'
                f'<td>-</td><td>{html.escape(entry["mtime_utc"])}</td><td></td></tr>'
            )
        else:
            dl_href = f"{DOWNLOAD_SCRIPT}?file={q_path}"
            view_href = f"{DOWNLOAD_SCRIPT}?file={q_path}&inline=1"
            rows.append(
                f'<tr><td><code>{html.escape(entry["name"])}</code></td>'
                f'<td>{html.escape(format_size(entry["size"]))}</td>'
                f'<td>{html.escape(entry["mtime_utc"])}</td>'
                f'<td class="actions">'
                f'<a class="btn" href="{html.escape(dl_href)}">Download</a> '
                f'<a class="btn muted" href="{html.escape(view_href)}">View</a>'
                f'</td></tr>'
            )

    if not rows:
        table_html = '<p class="empty">Directory is empty.</p>'
    else:
        table_html = (
            "<table><thead><tr>"
            f"<th>{sort_link('name', 'Name')}</th>"
            f"<th>{sort_link('size', 'Size')}</th>"
            f"<th>{sort_link('mtime', 'Modified')}</th>"
            "<th>Actions</th></tr></thead><tbody>"
            + "\n".join(rows)
            + "</tbody></table>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Index of {html.escape(rel_display)}</title>
<style>
:root{{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--border:#dcdfe4;--text:#181c20;--muted:#5f6975;--code:#eff2f5;--accent:#2563eb}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0f1318;--card:#171c23;--border:#2a323d;--text:#e8edf2;--muted:#9aa5b1;--code:#222a34;--accent:#60a5fa}}}}
*{{box-sizing:border-box}}body{{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}}
.wrap{{max-width:960px;margin:0 auto}}.card{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:18px}}
header{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}}
h1{{margin:0;font-size:1.2rem}}.crumbs{{color:var(--muted);font-size:.9rem;margin-top:4px}}
a{{color:var(--accent);text-decoration:none}}a:hover{{text-decoration:underline}}
a.dir{{font-weight:600}}code{{background:var(--code);padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:.88rem}}
.btn{{display:inline-block;padding:3px 9px;border:1px solid var(--border);border-radius:5px;font-size:.82rem;text-decoration:none}}
.btn:hover{{border-color:var(--accent);text-decoration:none}}.btn.muted{{color:var(--muted)}}
table{{width:100%;border-collapse:collapse;font-size:.92rem}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}}
th{{font-size:.8rem;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}}
th a{{color:var(--muted)}}th a.active{{color:var(--text)}}
tr:last-child td{{border-bottom:none}}.actions{{white-space:nowrap}}.empty{{color:var(--muted)}}
</style>
</head>
<body>
<div class="wrap"><div class="card">
<header>
  <div>
    <h1>Index of {html.escape(rel_display)}</h1>
    <div class="crumbs">{breadcrumb_html}</div>
  </div>
  <a class="btn" href="{html.escape(json_href)}">JSON</a>
</header>
{table_html}
</div></div>
</body>
</html>
"""


def main() -> None:
    method = os.environ.get("REQUEST_METHOD", "GET").upper()
    if method not in ("GET", "HEAD"):
        send_error("405 Method Not Allowed", "Method Not Allowed", ["Allow: GET, HEAD"], head_only=False)
        return
    head_only = method == "HEAD"

    if not BASE_DIR.is_dir():
        send_error("500 Internal Server Error", "Configured BASE_DIR does not exist", head_only=head_only)
        return

    params = urllib.parse.parse_qs(os.environ.get("QUERY_STRING", ""), keep_blank_values=True)
    raw_dir = params.get("dir", [""])[0]
    sort_key = params.get("sort", ["name"])[0].lower()
    if sort_key not in ("name", "size", "mtime"):
        sort_key = "name"
    fmt = params.get("format", ["html"])[0].lower()

    current, rel_parts = resolve_subdir(BASE_DIR, raw_dir)
    if current is None or rel_parts is None:
        send_error("404 Not Found", "Directory not found", head_only=head_only)
        return

    entries = list_directory(BASE_DIR, current, rel_parts, sort_key)
    script_name = os.environ.get("SCRIPT_NAME", "/cgi-bin/files.py")

    if fmt == "json":
        payload = json.dumps({
            "directory": "/" + "/".join(rel_parts),
            "entries": [
                {
                    **e,
                    "download_url": f"{DOWNLOAD_SCRIPT}?file={urllib.parse.quote(e['path'], safe='/')}"
                    if e["type"] == "file" else None,
                }
                for e in entries
            ],
        }, indent=2) + "\n"
        send_response("200 OK", "application/json; charset=utf-8", payload, head_only=head_only)
        return

    page = render_html(script_name, rel_parts, entries, sort_key)
    send_response("200 OK", "text/html; charset=utf-8", page, head_only=head_only)


if __name__ == "__main__":
    main()
