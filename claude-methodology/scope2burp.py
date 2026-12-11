#!/usr/bin/env python3
"""Convert a Synack scope list (one asset per line, as copied from the target
page, ANSI colours allowed) into a Burp scope JSON for `srt ... -scope`.

Line forms handled:
  host.example.com/*            -> host exact, any path
  host.example.com/app/path/*   -> host exact, paths under /app/path/
  *.example.com/*               -> any subdomain of example.com (not the apex)
  https://host/path/*           -> scheme kept as the Burp protocol

usage: scope2burp.py scope_real > scope.json
"""
import json
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def entry(line):
    line = ANSI.sub("", line).strip()
    if not line or line.startswith("#"):
        return None
    proto = "any"
    m = re.match(r"^(https?)://", line)
    if m:
        proto, line = m.group(1), line[m.end():]
    host, _, path = line.partition("/")
    host = host.split(":")[0].lower()
    if host.startswith("*."):
        host_rx = r"^.+\." + re.escape(host[2:]) + "$"
    else:
        host_rx = "^" + re.escape(host) + "$"
    path = "/" + path
    path = re.sub(r"/?\*$", "", path)
    file_rx = "^" + re.escape(path.rstrip("/")) + "/.*$" if path.strip("/") else "^/.*$"
    return {"enabled": True, "protocol": proto, "host": host_rx, "file": file_rx}


def main():
    src = open(sys.argv[1], encoding="utf-8", errors="replace") if len(sys.argv) > 1 else sys.stdin
    inc = [e for e in (entry(l) for l in src) if e]
    json.dump({"target": {"scope": {"advanced_mode": True, "include": inc, "exclude": []}}}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
