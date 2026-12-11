#!/usr/bin/env python3
"""Read a target's vulnerability-submission analytics from the Synack platform.

Hits the same internal endpoints the researcher portal's web UI uses
(undocumented, reverse-engineered):

    GET /api/listing_analytics/categories?listing_id=<slug>&status=<status>
    GET /api/listing_analytics/submissions?listing_id=<slug>[&period=<N>h]

This is NOT the official, documented vulnerability-submission API that
submit_vulnerability.py talks to, and it does NOT take the same kind of
token. That script uses a portal-generated API token (Researcher Portal ->
Profile -> API -> Tokens). This one uses the session access token your
browser gets after a normal Duo login -- i.e. whatever
https://github.com/dinosn/synackDUO's synconnect_cli.py produces, which it
writes to /tmp/synacktoken by default.

Usage:
    # token read from /tmp/synacktoken (synconnect_cli.py's default output)
    ./vuln_analytics.py categories --listing-id k3v9x2mq7d
    ./vuln_analytics.py categories --listing-id k3v9x2mq7d --status rejected
    ./vuln_analytics.py summary --listing-id k3v9x2mq7d --hours-ago 72

    # or pass/point at the token explicitly
    ./vuln_analytics.py categories --listing-id k3v9x2mq7d --token-file /tmp/synacktoken
    SYNACK_SESSION_TOKEN=eyJ... ./vuln_analytics.py categories --listing-id k3v9x2mq7d
"""
import argparse
import json
import os
import sys

import requests

BASE_URL = "https://platform.synack.com/api"
DEFAULT_TOKEN_FILE = "/tmp/synacktoken"
VALID_STATUSES = ("accepted", "rejected", "in_queue")


class AnalyticsAPIError(Exception):
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        detail = body if isinstance(body, str) else json.dumps(body)
        super().__init__(f"HTTP {status_code} - {detail}")


def resolve_token(args):
    if args.token:
        return args.token
    env_token = os.environ.get("SYNACK_SESSION_TOKEN")
    if env_token:
        return env_token
    token_file = args.token_file or DEFAULT_TOKEN_FILE
    try:
        with open(token_file, "r", encoding="utf-8") as fh:
            token = fh.read().strip()
    except FileNotFoundError:
        sys.exit(
            f"error: no token found. Run synconnect_cli.py first (writes to "
            f"{token_file}), or pass --token / --token-file / set "
            f"SYNACK_SESSION_TOKEN."
        )
    if not token:
        sys.exit(f"error: {token_file} is empty; re-run synconnect_cli.py")
    return token


def request(token, path, query):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = requests.get(f"{BASE_URL}/{path}", headers=headers, params=query, timeout=30)
    if resp.status_code == 401:
        raise AnalyticsAPIError(
            401, "token missing/expired - re-run synconnect_cli.py for a new one"
        )
    if resp.status_code >= 400:
        try:
            body = resp.json()
        except ValueError:
            body = resp.text[:500]
        raise AnalyticsAPIError(resp.status_code, body)
    return resp.json()


def cmd_categories(args):
    token = resolve_token(args)
    query = {"listing_id": args.listing_id, "status": args.status}
    data = request(token, "listing_analytics/categories", query)
    print(json.dumps(data.get("value", data), indent=2))


def cmd_summary(args):
    token = resolve_token(args)
    query = {"listing_id": args.listing_id}
    if args.hours_ago:
        query["period"] = f"{args.hours_ago}h"
    data = request(token, "listing_analytics/submissions", query)
    print(json.dumps(data.get("value", data), indent=2))


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--token", help="session access token (overrides everything else)")
    parser.add_argument(
        "--token-file",
        help=f"file to read the token from (default: {DEFAULT_TOKEN_FILE})",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    categories = subparsers.add_parser(
        "categories", help="per-category submission counts for a target"
    )
    categories.add_argument("--listing-id", required=True, help="target slug")
    categories.add_argument(
        "--status", choices=VALID_STATUSES, default="accepted"
    )
    categories.set_defaults(func=cmd_categories)

    summary = subparsers.add_parser(
        "summary", help="overall submission summary for a target"
    )
    summary.add_argument("--listing-id", required=True, help="target slug")
    summary.add_argument(
        "--hours-ago", type=int, help="limit the summary to the last N hours"
    )
    summary.set_defaults(func=cmd_summary)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except AnalyticsAPIError as exc:
        sys.exit(f"error: {exc}")
    except requests.exceptions.RequestException as exc:
        sys.exit(f"error: request failed: {exc}")


if __name__ == "__main__":
    main()
