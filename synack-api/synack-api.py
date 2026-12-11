#!/usr/bin/env python3
"""Synack Red Team CLI: submit vulnerabilities and read submission analytics.

Two unrelated Synack APIs live under one command, each with its own token:

  submit, upload     the official, documented vulnerability-submission API
                      (https://docs.synack.com/platform/vulnerabilities/submit-a-vulnerability).
                      Needs a portal-generated API token (Researcher Portal ->
                      Profile -> API -> Tokens), via --token or $SYNACK_API_TOKEN.
                      Requests must originate from a LaunchPoint+ workspace.

  categories, summary the internal, undocumented analytics endpoints the
                      researcher portal's web UI itself uses. Needs the
                      session access token a normal Duo login gets you (e.g.
                      https://github.com/dinosn/synackDUO's synconnect_cli.py,
                      which writes it to /tmp/synacktoken by default), via
                      --token, --token-file or $SYNACK_SESSION_TOKEN.

See README.md for details and example_vulnerability.json for the submit
payload format.

Usage:
    export SYNACK_API_TOKEN=...
    ./synack-api.py submit --data vulnerability.json [--dry-run]
    ./synack-api.py upload --file screenshot.png

    ./synack-api.py categories --listing-id k3v9x2mq7d [--status rejected]
    ./synack-api.py summary --listing-id k3v9x2mq7d [--hours-ago 72]
"""
import argparse
import base64
import json
import mimetypes
import os
import re
import sys
from pathlib import Path

import requests

# --- submit / upload: official Researcher API -------------------------------

VULN_COMMERCIAL_BASE_URL = "https://platform.synack.com/api"
VULN_FEDRAMP_BASE_URL = "https://platform.synack.us/api"

INLINE_ATTACHMENT_MAX_BYTES = 5 * 1024 * 1024
CVSS_VECTOR_PATTERN = re.compile(r"^CVSS:(3\.[01]|4\.0)/")
REQUIRED_VULNERABILITY_FIELDS = [
    "listingId",
    "title",
    "description",
    "impact",
    "recommendedFix",
    "cvssVector",
    "exploitableLocations",
    "validationSteps",
]


class VulnerabilityAPIError(Exception):
    def __init__(self, status_code, problem):
        self.status_code = status_code
        self.problem = problem
        detail = problem.get("detail") or problem.get("title") or "request failed"
        invalid_params = problem.get("invalidParams")
        if invalid_params:
            detail += ": " + "; ".join(
                f"{p.get('name')}: {p.get('reason')}" for p in invalid_params
            )
        super().__init__(f"HTTP {status_code} - {detail}")


class VulnerabilityClient:
    def __init__(self, token, base_url=VULN_COMMERCIAL_BASE_URL, timeout=60):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["Authorization"] = f"Bearer {token}"

    def _request(self, method, path, **kwargs):
        url = f"{self.base_url}{path}"
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.request(method, url, **kwargs)
        if resp.status_code >= 400:
            try:
                problem = resp.json()
            except ValueError:
                problem = {"title": resp.reason, "detail": resp.text[:500]}
            raise VulnerabilityAPIError(resp.status_code, problem)
        return resp.json() if resp.content else {}

    def upload_attachment(self, file_path):
        file_path = Path(file_path)
        with file_path.open("rb") as fh:
            files = {"file": (file_path.name, fh)}
            data = self._request("POST", "/v1/attachments", files=files)
        return data["attachment"]

    def submit_vulnerability(self, vulnerability):
        data = self._request("POST", "/v1/vulnerabilities", json=vulnerability)
        return data["vulnerability"]


def resolve_attachments(client, vulnerability):
    """Expand the convenience "path"/"inlinePath" attachment keys.

    "path": uploaded via POST /v1/attachments, then referenced by id/secureHash.
    "inlinePath": read, base64-encoded and sent inline (must be <= 5 MB).
    Either form is swapped in-place for the id/secureHash or inline object the
    API itself expects; attachments already in that form are left untouched.
    """
    for step in vulnerability.get("validationSteps", []):
        attachments = step.get("attachments")
        if not attachments:
            continue
        resolved = []
        for attachment in attachments:
            if "path" in attachment:
                path = Path(attachment["path"])
                uploaded = client.upload_attachment(path)
                resolved.append(
                    {"id": uploaded["id"], "secureHash": uploaded["secureHash"]}
                )
            elif "inlinePath" in attachment:
                path = Path(attachment["inlinePath"])
                size = path.stat().st_size
                if size > INLINE_ATTACHMENT_MAX_BYTES:
                    raise ValueError(
                        f"{path} is {size} bytes, over the {INLINE_ATTACHMENT_MAX_BYTES} "
                        "byte inline limit; use \"path\" to upload it instead"
                    )
                content_type = attachment.get("contentType") or mimetypes.guess_type(
                    path.name
                )[0]
                if not content_type:
                    raise ValueError(f"could not guess a content type for {path}")
                with path.open("rb") as fh:
                    encoded = base64.b64encode(fh.read()).decode("ascii")
                resolved.append(
                    {
                        "name": path.name,
                        "value": encoded,
                        "contentType": content_type,
                        "contentEncoding": "base64",
                    }
                )
            else:
                resolved.append(attachment)
        step["attachments"] = resolved
    return vulnerability


def validate_vulnerability(vulnerability):
    """Check the constraints the docs spell out, to fail before an API round trip."""
    errors = []
    for field in REQUIRED_VULNERABILITY_FIELDS:
        if not vulnerability.get(field):
            errors.append(f"{field}: is required")

    cvss_vector = vulnerability.get("cvssVector")
    if cvss_vector and not CVSS_VECTOR_PATTERN.match(cvss_vector):
        errors.append(f"cvssVector: must match {CVSS_VECTOR_PATTERN.pattern!r}")

    validation_steps = vulnerability.get("validationSteps") or []
    total_attachments = sum(len(step.get("attachments") or []) for step in validation_steps)
    has_any_attachment = any(step.get("attachments") for step in validation_steps)
    if validation_steps and not has_any_attachment:
        errors.append("validationSteps: at least one step must include an attachment")
    if total_attachments > 50:
        errors.append("validationSteps: must contain at most 50 attachments in total")

    if errors:
        raise ValueError("vulnerability payload failed validation:\n  " + "\n  ".join(errors))


def load_vulnerability(data_path):
    with open(data_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve_vuln_token(args):
    token = args.token or os.environ.get("SYNACK_API_TOKEN")
    if not token:
        sys.exit(
            "error: no API token given; pass --token or set SYNACK_API_TOKEN "
            "(Researcher Portal -> Profile -> API -> Tokens)"
        )
    return token


def resolve_vuln_base_url(args):
    return VULN_FEDRAMP_BASE_URL if args.fedramp else VULN_COMMERCIAL_BASE_URL


def cmd_submit(args):
    vulnerability = load_vulnerability(args.data)
    client = VulnerabilityClient(resolve_vuln_token(args), resolve_vuln_base_url(args))

    vulnerability = resolve_attachments(client, vulnerability)
    validate_vulnerability(vulnerability)

    if args.dry_run:
        print(json.dumps(vulnerability, indent=2))
        return

    result = client.submit_vulnerability(vulnerability)
    print(json.dumps(result, indent=2))


def cmd_upload(args):
    client = VulnerabilityClient(resolve_vuln_token(args), resolve_vuln_base_url(args))
    attachment = client.upload_attachment(args.file)
    print(json.dumps(attachment, indent=2))


# --- categories / summary: internal analytics endpoints ---------------------

ANALYTICS_BASE_URL = "https://platform.synack.com/api"
DEFAULT_TOKEN_FILE = "/tmp/synacktoken"
VALID_STATUSES = ("accepted", "rejected", "in_queue")


class AnalyticsAPIError(Exception):
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        detail = body if isinstance(body, str) else json.dumps(body)
        super().__init__(f"HTTP {status_code} - {detail}")


def resolve_analytics_token(args):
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


def analytics_request(token, path, query):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = requests.get(f"{ANALYTICS_BASE_URL}/{path}", headers=headers, params=query, timeout=30)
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
    token = resolve_analytics_token(args)
    query = {"listing_id": args.listing_id, "status": args.status}
    data = analytics_request(token, "listing_analytics/categories", query)
    print(json.dumps(data.get("value", data), indent=2))


def cmd_summary(args):
    token = resolve_analytics_token(args)
    query = {"listing_id": args.listing_id}
    if args.hours_ago:
        query["period"] = f"{args.hours_ago}h"
    data = analytics_request(token, "listing_analytics/submissions", query)
    print(json.dumps(data.get("value", data), indent=2))


# --- CLI ---------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    submit = subparsers.add_parser(
        "submit", help="submit a vulnerability described in a JSON file"
    )
    submit.add_argument(
        "--data", required=True, help="path to a JSON file matching NewVulnerability"
    )
    submit.add_argument(
        "--token", help="API bearer token (default: $SYNACK_API_TOKEN)"
    )
    submit.add_argument(
        "--fedramp",
        action="store_true",
        help="use the FedRAMP (Medium) API (platform.synack.us) instead of commercial",
    )
    submit.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve and validate the payload, print it, but do not submit",
    )
    submit.set_defaults(func=cmd_submit)

    upload = subparsers.add_parser(
        "upload", help="upload one evidence file and print its id/secureHash"
    )
    upload.add_argument("--file", required=True, help="path to the file to upload")
    upload.add_argument(
        "--token", help="API bearer token (default: $SYNACK_API_TOKEN)"
    )
    upload.add_argument(
        "--fedramp",
        action="store_true",
        help="use the FedRAMP (Medium) API (platform.synack.us) instead of commercial",
    )
    upload.set_defaults(func=cmd_upload)

    categories = subparsers.add_parser(
        "categories", help="per-category submission counts for a target"
    )
    categories.add_argument("--listing-id", required=True, help="target slug")
    categories.add_argument("--status", choices=VALID_STATUSES, default="accepted")
    categories.add_argument(
        "--token", help="session access token (overrides --token-file/$SYNACK_SESSION_TOKEN)"
    )
    categories.add_argument(
        "--token-file", help=f"file to read the token from (default: {DEFAULT_TOKEN_FILE})"
    )
    categories.set_defaults(func=cmd_categories)

    summary = subparsers.add_parser(
        "summary", help="overall submission summary for a target"
    )
    summary.add_argument("--listing-id", required=True, help="target slug")
    summary.add_argument(
        "--hours-ago", type=int, help="limit the summary to the last N hours"
    )
    summary.add_argument(
        "--token", help="session access token (overrides --token-file/$SYNACK_SESSION_TOKEN)"
    )
    summary.add_argument(
        "--token-file", help=f"file to read the token from (default: {DEFAULT_TOKEN_FILE})"
    )
    summary.set_defaults(func=cmd_summary)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except (VulnerabilityAPIError, AnalyticsAPIError) as exc:
        sys.exit(f"error: {exc}")
    except (ValueError, FileNotFoundError, KeyError) as exc:
        sys.exit(f"error: {exc}")
    except requests.exceptions.RequestException as exc:
        sys.exit(f"error: request failed: {exc}")


if __name__ == "__main__":
    main()
