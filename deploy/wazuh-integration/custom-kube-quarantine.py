#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Official Wazuh Manager integrator script for kube-quarantine.

Wazuh invokes custom integrations with positional arguments:
  argv[1]: Path to the temporary alert JSON file
  argv[2]: Bearer API token configured in <api_key>
  argv[3]: Target hook URL configured in <hook_url>
  argv[4]: Optional path to JSON options file (supports {"hmac_secret": "..."})
"""

import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/integrations.log"
DEFAULT_TIMEOUT_SECONDS = 10


def log(level: str, message: str) -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{timestamp} custom-kube-quarantine[{os.getpid()}] {level}: {message}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        sys.stderr.write(line)


def load_hmac_secret(options_arg: str | None) -> str:
    env_secret = os.environ.get("KQ_WAZUH_HMAC_SECRET") or os.environ.get("WAZUH_HMAC_SECRET")
    if env_secret:
        return env_secret.strip()

    if options_arg and os.path.isfile(options_arg):
        with open(options_arg, "r", encoding="utf-8") as fh:
            opts = json.load(fh)
            secret = opts.get("hmac_secret", "")
            if isinstance(secret, str) and secret.strip():
                return secret.strip()

    secret_file = "/var/ossec/etc/kube-quarantine-hmac.key"
    if os.path.isfile(secret_file):
        with open(secret_file, "r", encoding="utf-8") as fh:
            return fh.read().strip()

    return ""


def compute_signature(secret: str, raw_payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def send_alert(hook_url: str, api_token: str, hmac_secret: str, raw_payload: bytes) -> int:
    request_id = str(uuid.uuid4())
    signature = compute_signature(hmac_secret, raw_payload)

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "wazuh-integrator-kube-quarantine/0.1.0",
        "Authorization": f"Bearer {api_token}",
        "X-Wazuh-Signature": signature,
        "X-Request-Id": request_id,
    }

    req = urllib.request.Request(hook_url, data=raw_payload, headers=headers, method="POST")
    timeout = float(os.environ.get("KQ_WEBHOOK_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS))

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        log("INFO", f"Delivered alert (request_id={request_id}) -> HTTP {resp.status}: {body[:200]}")
        return resp.status


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        log("ERROR", "Expected at least 3 arguments: <alert_file> <api_key> <hook_url> [options_file]")
        return 1

    alert_path = argv[1]
    api_token = argv[2].strip()
    hook_url = argv[3].strip()
    options_path = argv[4] if len(argv) > 4 else None

    if not api_token:
        log("ERROR", "Missing <api_key> Bearer token in Wazuh integration configuration")
        return 1

    if not hook_url.startswith(("http://", "https://")):
        log("ERROR", f"Invalid <hook_url>: {hook_url!r}")
        return 1

    hmac_secret = load_hmac_secret(options_path)
    if not hmac_secret:
        log("ERROR", "Missing HMAC secret (set KQ_WAZUH_HMAC_SECRET, options JSON, or /var/ossec/etc/kube-quarantine-hmac.key)")
        return 1

    try:
        with open(alert_path, "rb") as fh:
            raw_payload = fh.read()
        json.loads(raw_payload.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        log("ERROR", f"Failed to read valid JSON alert from {alert_path}: {exc}")
        return 1

    try:
        status = send_alert(hook_url, api_token, hmac_secret, raw_payload)
        return 0 if 200 <= status < 300 else 1
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        log("ERROR", f"kube-quarantine rejected alert with HTTP {exc.code}: {err_body[:300]}")
        return 1
    except urllib.error.URLError as exc:
        log("ERROR", f"Network error posting alert to {hook_url}: {exc.reason}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
