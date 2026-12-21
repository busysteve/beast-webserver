#!/usr/bin/env python3
"""CGI file download script for beast-webserver.

Configure BASE_DIR below to match files.py (defaults to ../alpha).
Query parameters:
  file=<rel/path>  Required relative path beneath BASE_DIR
  inline=1         Optional: display inline in browser instead of attachment download
"""

import mimetypes
import os
import sys
import urllib.parse
from pathlib import Path

# Directory from which files may be downloaded (defaults to ../alpha relative to this script).
BASE_DIR = (Path(__file__).resolve().parent.parent / "alpha").resolve()

# Automatically adapt to beast-webserver's cgi_max_output (leaving headroom for CGI headers),
# or fall back to 7.5 MB when run standalone.
def _resolve_max_download_bytes() -> int:
    raw = os.environ.get("BEAST_CGI_MAX_OUTPUT", "")
    if raw.isdigit():
        limit = int(raw)
        return max(0, limit - 4096)
    return 7_500_000


MAX_DOWNLOAD_BYTES = _resolve_max_download_bytes()


def write_headers(status: str, headers: list[str]) -> None:
    lines = [f"Status: {status}"] + headers
    sys.stdout.buffer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    sys.stdout.buffer.flush()


def send_error(status: str, message: str, extra_headers=None, head_only: bool = False) -> None:
    headers = ["Content-Type: text/plain; charset=utf-8", "X-Content-Type-Options: nosniff"]
    if extra_headers:
        headers.extend(extra_headers)
    write_headers(status, headers)
    if not head_only:
        sys.stdout.buffer.write((message + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()


def is_within_base(base: Path, candidate: Path) -> bool:
    try:
        return os.path.commonpath([str(base), str(candidate)]) == str(base)
    except ValueError:
        return False


def resolve_file(base: Path, raw_path: str):
    if not raw_path or "\x00" in raw_path or "\\" in raw_path or raw_path.startswith("/"):
        return None
    parts = raw_path.split("/")
    for part in parts:
        if not part or part in (".", "..") or part.startswith("."):
            return None
    candidate = base.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not is_within_base(base, resolved) or not resolved.is_file():
        return None
    return resolved


def safe_ascii_filename(name: str) -> str:
    cleaned = "".join(c if 32 <= ord(c) < 127 and c not in '"\\;\r\n' else "_" for c in name)
    return cleaned or "download"


def main() -> None:
    method = os.environ.get("REQUEST_METHOD", "GET").upper()
    if method not in ("GET", "HEAD"):
        send_error("405 Method Not Allowed", "Method Not Allowed", ["Allow: GET, HEAD"])
        return
    head_only = method == "HEAD"

    if not BASE_DIR.is_dir():
        send_error("500 Internal Server Error", "Configured BASE_DIR does not exist", head_only=head_only)
        return

    params = urllib.parse.parse_qs(os.environ.get("QUERY_STRING", ""), keep_blank_values=True)
    raw_file = params.get("file", [""])[0]
    if not raw_file:
        send_error("400 Bad Request", "Missing file query parameter", head_only=head_only)
        return

    target = resolve_file(BASE_DIR, raw_file)
    if target is None:
        send_error("404 Not Found", "File not found", head_only=head_only)
        return

    try:
        size = target.stat().st_size
    except OSError:
        send_error("404 Not Found", "File not found", head_only=head_only)
        return

    if size > MAX_DOWNLOAD_BYTES:
        send_error(
            "413 Payload Too Large",
            f"File exceeds CGI download limit ({MAX_DOWNLOAD_BYTES} bytes)",
            head_only=head_only,
        )
        return

    mime, _ = mimetypes.guess_type(target.name)
    content_type = mime or "application/octet-stream"
    inline = params.get("inline", ["0"])[0].lower() in ("1", "true", "yes")
    disposition = "inline" if inline else "attachment"
    ascii_name = safe_ascii_filename(target.name)
    utf8_name = urllib.parse.quote(target.name, safe="")

    headers = [
        f"Content-Type: {content_type}",
        f'Content-Disposition: {disposition}; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}',
        "X-Content-Type-Options: nosniff",
        "Cache-Control: no-store",
    ]

    if head_only:
        write_headers("200 OK", headers)
        return

    try:
        with open(target, "rb") as fh:
            write_headers("200 OK", headers)
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except OSError:
        # If open failed before headers were written, return 404 cleanly.
        send_error("404 Not Found", "File could not be read", head_only=False)


if __name__ == "__main__":
    main()
