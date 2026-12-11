#!/usr/bin/env python3
"""Synack Red Team CLI: log in, submit vulnerabilities, read submission analytics.

Three unrelated things live under one command:

  enroll-device, auth  log in with a Duo push MFA, with no phone required.
                      enroll-device registers a virtual Duo push device tied
                      to your own account (ported from
                      https://github.com/dinosn/synackDUO's main.py); auth
                      logs in with email/password, triggers a push to that
                      device, self-approves it, and writes the resulting
                      session access token to a file (default /tmp/synacktoken,
                      ported from synconnect_cli.py).

  submit, upload      the official, documented vulnerability-submission API
                      (https://docs.synack.com/platform/vulnerabilities/submit-a-vulnerability).
                      Needs a portal-generated API token (Researcher Portal ->
                      Profile -> API -> Tokens), via --token or $SYNACK_API_TOKEN.
                      Requests must originate from a LaunchPoint+ workspace.

  categories, summary the internal, undocumented analytics endpoints the
                      researcher portal's web UI itself uses. Needs the
                      session access token `auth` produces, via --token,
                      --token-file or $SYNACK_SESSION_TOKEN.

See README.md for details and example_vulnerability.json for the submit
payload format.

Usage:
    # one-time: enroll a virtual Duo device (see README for the activation code)
    ./synack-api.py enroll-device --code "<code>-<host>"

    # log in; writes the session token to /tmp/synacktoken
    ./synack-api.py auth --email you@example.com

    export SYNACK_API_TOKEN=...
    ./synack-api.py submit --data vulnerability.json [--dry-run]
    ./synack-api.py upload --file screenshot.png

    ./synack-api.py categories --listing-id k3v9x2mq7d [--status rejected]
    ./synack-api.py summary --listing-id k3v9x2mq7d [--hours-ago 72]
"""
import argparse
import base64
import datetime
import email.utils
import getpass
import json
import mimetypes
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

import requests
import urllib3
from Crypto.Hash import SHA512
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

# TLS verification is OFF by default: Synack LaunchPoint intercepts TLS with its
# own CA. Set SYNACK_VERIFY_TLS=1 to turn verification back on.
TLS_VERIFY = os.environ.get("SYNACK_VERIFY_TLS", "").lower() in ("1", "true", "yes")
if not TLS_VERIFY:
    urllib3.disable_warnings()
_orig_session_request = requests.Session.request


def _session_request(self, *args, **kwargs):
    if kwargs.get("verify") is None:
        kwargs["verify"] = TLS_VERIFY
    return _orig_session_request(self, *args, **kwargs)


requests.Session.request = _session_request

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
            f"error: no token found. Run `synack-api.py auth` first (writes to "
            f"{token_file}), or pass --token / --token-file / set "
            f"SYNACK_SESSION_TOKEN."
        )
    if not token:
        sys.exit(f"error: {token_file} is empty; re-run `synack-api.py auth`")
    return token


def analytics_request(token, path, query):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = requests.get(f"{ANALYTICS_BASE_URL}/{path}", headers=headers, params=query, timeout=30)
    if resp.status_code == 401:
        raise AnalyticsAPIError(
            401, "token missing/expired - re-run `synack-api.py auth` for a new one"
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


# --- enroll-device / auth: Duo push login, no phone required ----------------
#
# Ported from https://github.com/dinosn/synackDUO (main.py + synconnect_cli.py):
# main.py registers a "virtual" Duo Mobile push device against your account
# and signs push approvals with its own RSA key, the same way the real app
# does; synconnect_cli.py drives the login/Duo flow and triggers the push.
# Here both are one in-process flow instead of a CLI spawning another CLI.

DEFAULT_STATE_DIR = Path(os.environ.get("SYNACK_API_HOME", str(Path.home() / ".synack-api")))
DEFAULT_DEVICE_KEY_FILE = DEFAULT_STATE_DIR / "device_key.pem"
DEFAULT_DEVICE_FILE = DEFAULT_STATE_DIR / "device.json"

DUO_POLL_INTERVAL = 2  # seconds
DUO_DEVICE_HEALTH_WAIT = 60
DUO_DEVICE_HEALTH_POLL_INTERVAL = 5
LOGIN_MAX_RETRIES = 3
PUSH_TIMEOUT = 60

DUO_STATUS_SUCCESS = {
    "success", "allow", "allowed", "approve", "approved", "authenticated",
    "complete", "completed",
}
DUO_STATUS_PENDING = {
    "status", "waiting", "pending", "pushed", "sent", "in_progress",
    "push_waiting",
}
DUO_STATUS_FAILURE = {
    "failure", "failed", "fail", "deny", "denied", "reject", "rejected",
    "timeout", "timed_out", "fraud", "canceled", "cancelled", "locked_out",
    "push_failed",
}

BROWSER_FEATURES = (
    '{"touch_supported":false,"platform_authenticator_status":"unavailable",'
    '"webauthn_supported":true,"screen_resolution_height":1112,'
    '"screen_resolution_width":1710,"screen_color_depth":30,'
    '"is_uvpa_available":false,"client_capabilities_uvpa":false}'
)
CLIENT_HINTS = base64.b64encode(json.dumps({
    "brands": [{"brand": "Not-A.Brand", "version": "24"},
               {"brand": "Chromium", "version": "146"}],
    "fullVersionList": [], "mobile": False,
    "platform": "macOS", "platformVersion": "", "uaFullVersion": "",
}).encode()).decode()
BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/146.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
              "image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Referer": "https://login.synack.com/",
}


class DuoLoginError(Exception):
    pass


def _redact(value):
    secret_keys = {
        "akey", "authkey", "authorization", "cookie", "csrf", "csrf_token",
        "grant_token", "key", "password", "pkey", "secret", "session", "sid",
        "token", "txid", "push_txid", "urgid",
    }
    secret_suffixes = ("_key", "_secret", "_sid", "_token", "password")
    if isinstance(value, dict):
        redacted = {}
        for key, child in value.items():
            key_text = str(key).lower()
            if key_text in secret_keys or key_text.endswith(secret_suffixes):
                redacted[key] = "<redacted>"
            else:
                redacted[key] = _redact(child)
        return redacted
    if isinstance(value, list):
        return [_redact(child) for child in value[:5]]
    return value


def _normalize_duo_status(value):
    if value is None:
        return ""
    return str(value).strip().lower().replace(" ", "_").replace("-", "_").strip(".")


def _classify_duo_status_value(value):
    normalized = _normalize_duo_status(value)
    if not normalized:
        return None
    if normalized in DUO_STATUS_SUCCESS or "success" in normalized:
        return True
    if normalized in DUO_STATUS_PENDING:
        return "pending"
    if normalized in DUO_STATUS_FAILURE:
        return False
    if "waiting" in normalized or "pending" in normalized or "pushed" in normalized:
        return "pending"
    if "denied" in normalized or "timeout" in normalized or "failed" in normalized:
        return False
    return None


def _parse_push_status(payload):
    response = payload.get("response", payload)
    if not isinstance(response, dict):
        raise DuoLoginError(f"Unexpected Duo push/status response: {payload}")

    result = response.get("result")
    if isinstance(result, dict):
        for key in ("result", "status", "status_code", "state", "outcome"):
            classified = _classify_duo_status_value(result.get(key))
            if classified is not None:
                return classified
    else:
        classified = _classify_duo_status_value(result)
        if classified is not None:
            return classified

    for key in ("status", "status_code", "state", "outcome", "auth_status",
                "push_status", "status_msg"):
        classified = _classify_duo_status_value(response.get(key))
        if classified is not None:
            return classified

    for key in ("success", "approved", "authenticated"):
        if response.get(key) is True:
            return True

    raise DuoLoginError(
        "Unrecognized Duo push/status response: "
        f"{json.dumps(_redact(payload), sort_keys=True)[:1000]}"
    )


def _iter_dicts(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _iter_dicts(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_dicts(child)


def _collect_push_pkeys(payload):
    response = payload.get("response", payload)
    pkeys = []
    seen = set()
    for item in _iter_dicts(response):
        pkey = item.get("pkey")
        device_info = item.get("device_info")
        if not pkey and isinstance(device_info, dict):
            pkey = device_info.get("pkey")
        if not isinstance(pkey, str) or not pkey:
            continue
        searchable = json.dumps(item, default=str).lower()
        if "push" not in searchable and not pkey.startswith("DP"):
            continue
        if pkey in seen:
            continue
        seen.add(pkey)
        pkeys.append(pkey)
    return pkeys


def _duo_response(payload):
    response = payload.get("response", payload) if isinstance(payload, dict) else {}
    return response if isinstance(response, dict) else {}


def _duo_action(payload):
    return _duo_response(payload).get("action")


def _duo_gate_summary(payload):
    response = _duo_response(payload)
    summary = {"action": response.get("action")}
    authz_evaluation = response.get("authz_evaluation")
    if isinstance(authz_evaluation, dict):
        summary["authz_evaluation"] = {
            "blocks": authz_evaluation.get("blocks"),
            "device": authz_evaluation.get("device"),
        }
    if isinstance(response.get("device_health"), dict):
        device_health = response["device_health"]
        summary["device_health"] = {
            "os": device_health.get("os"),
            "browser": device_health.get("browser"),
            "is_collection_needed": device_health.get("is_collection_needed"),
            "is_collection_silent": device_health.get("is_collection_silent"),
            "is_unknown_browser": device_health.get("is_unknown_browser"),
            "has_passport_session": device_health.get("has_passport_session"),
        }
    return json.dumps(_redact(summary), sort_keys=True)


def _raise_if_duo_remediation(payload, context):
    if _duo_action(payload) != "remediation":
        return
    raise DuoLoginError(
        f"{context} returned Duo remediation instead of MFA factors; no Duo "
        "Push transaction will be created until the endpoint/device policy "
        f"is satisfied. Details: {_duo_gate_summary(payload)}"
    )


def _wait_for_pre_authn_factors(session, url, params, headers):
    deadline = time.time() + DUO_DEVICE_HEALTH_WAIT
    last_payload = None
    while True:
        response = session.get(url, params=params, headers=headers)
        try:
            payload = response.json()
        except ValueError:
            raise DuoLoginError(
                f"pre_authn/evaluation returned non-JSON: "
                f"{response.status_code} {response.text[:200]}"
            )
        pkeys = _collect_push_pkeys(payload)
        if pkeys:
            return payload, set(pkeys)

        action = _duo_action(payload)
        if action != "remediation":
            return payload, set()
        last_payload = payload

        if time.time() >= deadline:
            raise DuoLoginError(
                "pre_authn/evaluation remained in Duo remediation after "
                f"{DUO_DEVICE_HEALTH_WAIT}s; no Duo Push transaction will be "
                "created until the endpoint/device policy is satisfied. "
                f"Details: {_duo_gate_summary(last_payload)}"
            )
        time.sleep(DUO_DEVICE_HEALTH_POLL_INTERVAL)


class VirtualDuoDevice:
    """A software Duo Mobile push device, enrolled against your own account.

    Registers an RSA keypair with Duo under an activation code (the same
    code the real Duo Mobile app would consume from a QR code or enrollment
    link) and can then sign push approvals itself, exactly like the app
    does. Ported from https://github.com/dinosn/synackDUO's main.py.
    """

    def __init__(self, akey=None, pkey=None, host=None):
        self.pubkey = RSA.generate(2048)
        self.akey = akey
        self.pkey = pkey
        self.host = host
        self.info = {}

    @classmethod
    def load(cls, key_file, response_file):
        if not key_file.is_file() or not response_file.is_file():
            return None
        device = cls()
        device.pubkey = RSA.import_key(key_file.read_bytes())
        response = json.loads(response_file.read_text())
        if "response" in response:
            response = response["response"]
        device.info = response
        device.akey = response["akey"]
        device.pkey = response["pkey"]
        device.host = response.get("host")
        return device

    def save(self, key_file, response_file):
        key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_file.write_bytes(self.pubkey.export_key("PEM"))
        key_file.chmod(0o600)
        if self.host and not self.info.get("host"):
            self.info["host"] = self.host
        response_file.write_text(json.dumps(self.info))
        response_file.chmod(0o600)

    def activate(self, code):
        """Consume a one-time Duo activation code and register this device."""
        raw_code, host = (part.strip("<>") for part in code.split("-"))
        missing_padding = len(host) % 4
        if missing_padding:
            host += "=" * (4 - missing_padding)
        self.host = base64.decodebytes(host.encode("ascii")).decode("ascii")

        params = {
            "customer_protocol": "1",
            "pubkey": self.pubkey.publickey().export_key("PEM").decode("ascii"),
            "pkpush": "rsa-sha512", "jailbroken": "false", "architecture": "arm64",
            "region": "US", "app_id": "com.duosecurity.duomobile",
            "full_disk_encryption": "true", "passcode_status": "true",
            "platform": "Android", "app_version": "4.108.0",
            "app_build_number": "410820", "version": "11",
            "manufacturer": "unknown", "language": "en",
            "model": "Browser Extension", "security_patch_level": "2026-02-01",
        }
        resp = requests.post(
            f"https://{self.host}/push/v2/activation/{raw_code}", params=params, timeout=30
        )
        if resp.status_code != 200:
            raise DuoLoginError(
                f"device activation failed: {resp.status_code} {resp.text[:300]}"
            )
        response = resp.json()
        if "response" in response:
            response = response["response"]
        self.info = response
        if self.host and not self.info.get("host"):
            self.info["host"] = self.host
        self.akey = response["akey"]
        self.pkey = response["pkey"]

    def _signature(self, method, path, timestamp, data):
        message = (
            timestamp + "\n" + method + "\n" + self.host.lower() + "\n" +
            path + "\n" + urllib.parse.urlencode(data)
        ).encode("ascii")
        digest = SHA512.new(message)
        signature = pkcs1_15.new(self.pubkey).sign(digest)
        credentials = (self.pkey + ":" + base64.b64encode(signature).decode("ascii")).encode("ascii")
        return "Basic " + base64.b64encode(credentials).decode("ascii")

    def get_pending_transactions(self):
        timestamp = email.utils.format_datetime(datetime.datetime.utcnow())
        path = "/push/v2/device/transactions"
        data = {"akey": self.akey, "fips_status": "1", "hsm_status": "true", "pkpush": "rsa-sha512"}
        signature = self._signature("GET", path, timestamp, data)
        resp = requests.get(
            f"https://{self.host}{path}", params=data, timeout=30,
            headers={"Authorization": signature, "x-duo-date": timestamp, "host": self.host},
        )
        return resp.json().get("response", {}).get("transactions", [])

    def approve(self, urgid):
        timestamp = email.utils.format_datetime(datetime.datetime.utcnow())
        path = f"/push/v2/device/transactions/{urgid}"
        data = {"akey": self.akey, "answer": "approve", "fips_status": "1",
                "hsm_status": "true", "pkpush": "rsa-sha512"}
        signature = self._signature("POST", path, timestamp, data)
        resp = requests.post(
            f"https://{self.host}{path}", data=data, timeout=30,
            headers={"Authorization": signature, "x-duo-date": timestamp,
                     "host": self.host, "txId": urgid},
        )
        return resp.json()


def enroll_device(code, key_file, response_file):
    device = VirtualDuoDevice()
    device.activate(code)
    device.save(key_file, response_file)
    return device


def login(email_address, password, device=None, primary_pkey=None,
          fallback_pkey=None, max_retries=LOGIN_MAX_RETRIES):
    """Log in with a Duo push and return the resulting session access token.

    If `device` is a VirtualDuoDevice and the push lands on it (its own pkey
    is used, directly or as the resolved default), it self-approves the push
    without any human involved. Any other pkey -- e.g. a real phone passed as
    `fallback_pkey` -- must be approved by hand, same as a normal login.
    """
    session = requests.Session()

    def is_json(response):
        try:
            response.json()
            return True
        except ValueError:
            return False

    # Step 1: CSRF token from the login page.
    response = session.get("https://login.synack.com", headers=BROWSER_HEADERS, timeout=30)
    if response.status_code != 200:
        raise DuoLoginError(f"failed to load login page: {response.status_code}")
    match = re.search(r'<meta name="csrf-token" content="([^"]*)"', response.text)
    if not match:
        raise DuoLoginError("csrf-token meta tag not found on login page")
    csrf_token = match.group(1)

    # Step 2: authenticate -> duo_auth_url.
    duo_auth_url = None
    for attempt in range(max_retries):
        response = session.post(
            "https://login.synack.com/api/authenticate",
            json={"email": email_address, "password": password},
            headers={"X-Csrf-Token": csrf_token}, timeout=30,
        )
        if response.status_code == 200 and is_json(response):
            duo_auth_url = response.json().get("duo_auth_url")
            if duo_auth_url:
                break
            raise DuoLoginError("duo_auth_url missing from authenticate response")
        if attempt == max_retries - 1:
            raise DuoLoginError(
                f"login failed after {max_retries} attempts: "
                f"{response.status_code} {response.text[:300]}"
            )
        time.sleep(1)

    # Step 3: follow the OAuth -> Duo prompt redirect; extract akey/authkey/host.
    response = session.get(duo_auth_url, headers=BROWSER_HEADERS, allow_redirects=True, timeout=30)
    if response.status_code != 200:
        raise DuoLoginError(f"Duo redirect chain failed: {response.status_code}")
    parsed = urllib.parse.urlparse(response.url)
    duo_base = f"{parsed.scheme}://{parsed.netloc}"
    if "/prompt/" not in parsed.path:
        raise DuoLoginError(f"unexpected Duo landing URL: {response.url}")
    akey = parsed.path.split("/prompt/")[1].split("/")[0]
    query = urllib.parse.parse_qs(parsed.query)
    authkey = query.get("authkey", [None])[0]
    trace_id = query.get("req_trace_group", [""])[0]
    if not authkey:
        raise DuoLoginError("authkey missing from Duo prompt URL")

    duo_headers = {
        **BROWSER_HEADERS,
        "Origin": duo_base,
        "Referer": f"{duo_base}/prompt/{akey}?authkey={authkey}&req_trace_group={trace_id}",
        "X-Duo-Req-Trace-Group": trace_id,
    }

    # Step 4: pre-auth (payload -> initialization -> evaluation) to find enrolled push devices.
    response = session.get(
        f"{duo_base}/prompt/{akey}/auth/payload",
        params={"authkey": authkey, "browser_features": BROWSER_FEATURES},
        headers=duo_headers, timeout=30,
    )
    if not is_json(response):
        raise DuoLoginError("auth/payload returned non-JSON")
    _raise_if_duo_remediation(response.json(), "auth/payload")

    session.get(
        f"{duo_base}/prompt/{akey}/pre_authn/initialization",
        params={"authkey": authkey, "is_ipad": "false", "client_hints": CLIENT_HINTS},
        headers=duo_headers, timeout=30,
    )
    _, enrolled = _wait_for_pre_authn_factors(
        session,
        f"{duo_base}/prompt/{akey}/pre_authn/evaluation",
        {"authkey": authkey, "browser_features": BROWSER_FEATURES, "local_trust_choice": "undecided"},
        duo_headers,
    )
    if not enrolled:
        raise DuoLoginError("no push-capable Duo devices found")

    # Step 5: trigger a push, poll for its result, self-approving on our own device.
    def trigger_push(pkey):
        resp = session.post(
            f"{duo_base}/prompt/{akey}/auth/factors/push/auth",
            json={"authkey": authkey, "pkey": pkey},
            headers={**duo_headers, "Content-Type": "application/json"}, timeout=30,
        )
        if resp.status_code != 200 or not is_json(resp):
            raise DuoLoginError(f"push/auth failed: {resp.status_code} {resp.text[:300]}")
        return resp.json()["response"]["push_txid"]

    def run_push_and_poll(pkey):
        txid = trigger_push(pkey)
        deadline = time.time() + PUSH_TIMEOUT
        self_approved = False
        while time.time() < deadline:
            if device and pkey == device.pkey and not self_approved:
                try:
                    for transaction in device.get_pending_transactions():
                        device.approve(transaction["urgid"])
                        self_approved = True
                except requests.exceptions.RequestException:
                    pass
            response = session.get(
                f"{duo_base}/prompt/{akey}/auth/factors/push/status",
                params={"authkey": authkey, "push_txid": txid, "saw_good_news": "false"},
                headers=duo_headers, timeout=30,
            )
            payload = response.json() if is_json(response) else {}
            if response.status_code != 200 or not payload:
                raise DuoLoginError(f"push/status failed: {response.status_code}")
            push_status = _parse_push_status(payload)
            if push_status is True:
                return True
            if push_status == "pending":
                time.sleep(DUO_POLL_INTERVAL)
                continue
            return False
        return False

    default_primary = device.pkey if device and device.pkey in enrolled else None
    primary = primary_pkey or default_primary or next(iter(enrolled))
    fallback = fallback_pkey if fallback_pkey in enrolled and fallback_pkey != primary else None

    approved = run_push_and_poll(primary)
    if not approved and fallback:
        approved = run_push_and_poll(fallback)
    if not approved:
        raise DuoLoginError("Duo push was not approved in time")

    # Step 6: finalize auth -> follow exit redirect -> grant_token.
    response = session.get(
        f"{duo_base}/prompt/{akey}/auth/finalize_auth",
        params={"authkey": authkey}, headers=duo_headers, timeout=30,
    )
    if not is_json(response):
        raise DuoLoginError("finalize_auth returned non-JSON")
    exit_url = response.json()["response"]["url"]

    response = session.get(exit_url, headers=BROWSER_HEADERS, allow_redirects=True, timeout=30)
    if "grant_token=" not in response.url:
        raise DuoLoginError(f"grant_token missing from final URL: {response.url}")
    grant_token = response.url.split("grant_token=")[1].split("&")[0]

    # Step 7: exchange the grant_token for an access_token.
    response = requests.get(
        f"https://platform.synack.com/token?grant_token={grant_token}",
        headers={**BROWSER_HEADERS, "X-Requested-With": "XMLHttpRequest"}, timeout=30,
    )
    if not is_json(response):
        raise DuoLoginError("token exchange returned non-JSON")
    access_token = response.json().get("access_token")
    if not access_token:
        raise DuoLoginError("access_token missing from token exchange response")
    return access_token


def _saved_credentials():
    """Read KEY=VALUE lines from ~/.synack-api/credentials (SYNACK_EMAIL / SYNACK_PASSWORD)."""
    path = DEFAULT_STATE_DIR / "credentials"
    creds = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, _, value = line.partition("=")
                creds[key.strip()] = value.strip()
    return creds


def resolve_email(args):
    if args.email:
        return args.email
    env_email = os.environ.get("SYNACK_EMAIL") or _saved_credentials().get("SYNACK_EMAIL")
    if env_email:
        return env_email
    return input("Synack email: ")


def resolve_password(args):
    env_password = os.environ.get("SYNACK_PASSWORD") or _saved_credentials().get("SYNACK_PASSWORD")
    if env_password:
        return env_password
    return getpass.getpass("Synack password: ")


def cmd_enroll_device(args):
    key_file = Path(args.device_key_file or DEFAULT_DEVICE_KEY_FILE)
    response_file = Path(args.device_file or DEFAULT_DEVICE_FILE)
    if key_file.is_file() or response_file.is_file():
        print(
            f"warning: overwriting the existing device at {key_file} / {response_file}",
            file=sys.stderr,
        )
    device = enroll_device(args.code, key_file, response_file)
    print(json.dumps({"akey": device.akey, "pkey": device.pkey, "host": device.host}, indent=2))
    print(
        f"\nSaved to {key_file} and {response_file}. `auth` uses this device "
        "to self-approve its Duo push by default.",
        file=sys.stderr,
    )


def cmd_auth(args):
    key_file = Path(args.device_key_file or DEFAULT_DEVICE_KEY_FILE)
    response_file = Path(args.device_file or DEFAULT_DEVICE_FILE)
    device = VirtualDuoDevice.load(key_file, response_file)
    if not device and not args.primary_pkey:
        sys.exit(
            "error: no enrolled device found and no --primary-pkey given; run "
            "`synack-api.py enroll-device` first, or pass --primary-pkey/--fallback-pkey "
            "for a push you'll approve by hand."
        )

    email_address = resolve_email(args)
    password = resolve_password(args)

    token = login(
        email_address, password, device=device,
        primary_pkey=args.primary_pkey, fallback_pkey=args.fallback_pkey,
    )

    token_file = Path(args.token_file or DEFAULT_TOKEN_FILE)
    token_file.write_text(token)
    try:
        token_file.chmod(0o600)
    except OSError:
        pass
    print(f"Logged in. Token written to {token_file}.", file=sys.stderr)
    print(token)


# --- CLI ---------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    enroll = subparsers.add_parser(
        "enroll-device",
        help="one-time: register a virtual Duo push device for self-approving logins",
    )
    enroll.add_argument(
        "--code", required=True,
        help="activation code from the Duo enrollment QR/email link (see README)",
    )
    enroll.add_argument(
        "--device-key-file", help=f"where to save the device's key (default: {DEFAULT_DEVICE_KEY_FILE})"
    )
    enroll.add_argument(
        "--device-file", help=f"where to save the device's registration (default: {DEFAULT_DEVICE_FILE})"
    )
    enroll.set_defaults(func=cmd_enroll_device)

    auth = subparsers.add_parser(
        "auth", help="log in with a Duo push and write the session token to a file"
    )
    auth.add_argument("--email", help="Synack account email (default: $SYNACK_EMAIL, else prompt)")
    auth.add_argument(
        "--primary-pkey",
        help="Duo device pkey to push to first (default: the enrolled virtual device)",
    )
    auth.add_argument(
        "--fallback-pkey",
        help="Duo device pkey to push to (for manual approval) if the primary isn't approved in time",
    )
    auth.add_argument(
        "--device-key-file", help=f"virtual device key saved by enroll-device (default: {DEFAULT_DEVICE_KEY_FILE})"
    )
    auth.add_argument(
        "--device-file", help=f"virtual device registration saved by enroll-device (default: {DEFAULT_DEVICE_FILE})"
    )
    auth.add_argument(
        "--token-file", help=f"where to write the session token (default: {DEFAULT_TOKEN_FILE})"
    )
    auth.set_defaults(func=cmd_auth)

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
    except (VulnerabilityAPIError, AnalyticsAPIError, DuoLoginError) as exc:
        sys.exit(f"error: {exc}")
    except (ValueError, FileNotFoundError, KeyError) as exc:
        sys.exit(f"error: {exc}")
    except requests.exceptions.RequestException as exc:
        sys.exit(f"error: request failed: {exc}")


if __name__ == "__main__":
    main()
