#!/usr/bin/env python3
"""Verify SecAuditLogFormat JSON output for ModSecurity and Coraza (PF-59).

Validates that both WAFs write valid JSONL entries to their audit logs containing:
  1. Request Headers (Part B)
  2. Triggered Rule ID(s) (Parts H/K)
  3. Action / verdict (Part F status + Part H interruption/blocking rules)
  4. X-Correlation-ID header value (Part B)

Usage:
  python lab/scripts/verify_audit_logs.py
  python lab/scripts/verify_audit_logs.py --waf modsecurity
  python lab/scripts/verify_audit_logs.py --waf coraza
  python lab/scripts/verify_audit_logs.py --self-test
"""

import argparse
import http.client
import json
import pathlib
import re
import sys
import time
import urllib.parse
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
LAB_DIR = REPO_ROOT / "lab"

WAF_TARGETS = {
    "modsecurity": {
        "port": 8101,
        "audit_log": LAB_DIR / "logs" / "modsecurity" / "audit.log",
    },
    "coraza": {
        "port": 8201,
        "audit_log": LAB_DIR / "logs" / "coraza" / "audit.log",
    },
}

TAINT_KEY = "taint_key"
BLOCKING_RULE_IDS = {"949110", "959100"}


def normalize_headers(raw_headers):
    """Return a lowercase-keyed header dict with string values.

    ModSecurity serializes headers as {name: "val"};
    Coraza serializes headers as {name: ["val", ...]}.
    """
    if not isinstance(raw_headers, dict):
        return {}
    normalized = {}
    for key, val in raw_headers.items():
        lk = str(key).lower()
        if isinstance(val, list):
            normalized[lk] = ", ".join(str(v) for v in val)
        elif val is not None:
            normalized[lk] = str(val)
    return normalized


def extract_messages(record):
    """Extract matched rule message objects across ModSecurity v3 and Coraza v3 JSON schemas."""
    if not isinstance(record, dict):
        return []
    top_messages = record.get("messages")
    if isinstance(top_messages, list):
        return top_messages
    tx = record.get("transaction")
    if isinstance(tx, dict):
        tx_messages = tx.get("messages")
        if isinstance(tx_messages, list):
            return tx_messages
    return []


def parse_audit_entry(record, waf_name):
    """Parse a single ModSecurity or Coraza JSON audit log object into normalized fields."""
    tx = record.get("transaction")
    if not isinstance(tx, dict):
        raise ValueError(f"{waf_name}: missing 'transaction' object in audit record")

    request = tx.get("request") or {}
    response = tx.get("response") or {}
    headers = normalize_headers(request.get("headers"))
    correlation_id = headers.get("x-correlation-id")

    messages = extract_messages(record)
    rule_ids = []
    actionsets = []
    msg_texts = []

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        if msg.get("message"):
            msg_texts.append(str(msg["message"]))
        if msg.get("actionset"):
            actionsets.append(str(msg["actionset"]))

        # ModSecurity v3: details.ruleId (string)
        details = msg.get("details")
        if isinstance(details, dict):
            rid = details.get("ruleId") or details.get("id")
            if rid is not None and str(rid).strip():
                rule_ids.append(str(rid).strip())

        # Coraza v3: data.id (int or string)
        data = msg.get("data")
        if isinstance(data, dict):
            rid = data.get("id")
            if rid is not None and str(rid).strip():
                rule_ids.append(str(rid).strip())

    # Preserve order while deduplicating
    unique_rule_ids = list(dict.fromkeys(rule_ids))

    http_code = response.get("http_code")
    if http_code is None:
        http_code = response.get("status")

    is_interrupted = tx.get("is_interrupted")
    denied_by_status = http_code == 403
    denied_by_rule = any(rid in BLOCKING_RULE_IDS for rid in unique_rule_ids)
    denied_by_msg = any("access denied" in m.lower() for m in msg_texts)

    if is_interrupted is True or denied_by_status or denied_by_rule or denied_by_msg:
        action = "deny"
    elif unique_rule_ids:
        action = "pass_with_alerts"
    else:
        action = "allow"

    return {
        "waf": waf_name,
        "correlation_id": correlation_id,
        "request_headers": headers,
        "triggered_rule_ids": unique_rule_ids,
        "action": action,
        "http_code": http_code,
        "is_interrupted": is_interrupted,
        "actionsets": actionsets,
        "message_count": len(messages),
    }


def send_request(port, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("localhost", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, raw
    finally:
        conn.close()


def find_audit_entries_by_cid(log_path, waf_name, target_cids, timeout=10.0):
    """Wait until all target correlation IDs appear as valid JSON lines in audit.log."""
    deadline = time.monotonic() + timeout
    found = {}

    while time.monotonic() < deadline:
        if log_path.exists():
            text = log_path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    raw_obj = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise AssertionError(
                        f"{waf_name}: {log_path} line {lineno} is not valid JSON: {exc}"
                    ) from exc
                parsed = parse_audit_entry(raw_obj, waf_name)
                cid = parsed.get("correlation_id")
                if cid in target_cids:
                    found[cid] = parsed
        if len(found) == len(target_cids):
            return found
        time.sleep(0.25)

    missing = sorted(set(target_cids) - set(found.keys()))
    raise AssertionError(
        f"{waf_name}: timed out waiting for correlation IDs in {log_path}: {missing}"
    )


def verify_live_waf(waf_name, timeout=10.0):
    cfg = WAF_TARGETS[waf_name]
    port = cfg["port"]
    log_path = cfg["audit_log"]

    probes = [
        {
            "label": "benign",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {
                "Content-Type": "application/json",
                "X-Audit-Probe": "benign",
            },
            "body": json.dumps({TAINT_KEY: "audit_benign_ok"}),
            "expected_status": 200,
            "expected_action": "allow",
            "expected_rule_prefix": None,
        },
        {
            "label": "sqli",
            "method": "GET",
            "path": f"/waf-audit?{urllib.parse.urlencode({TAINT_KEY: chr(49) + chr(39) + ' OR ' + chr(39) + '1' + chr(39) + '=' + chr(39) + '1 --'})}",
            "headers": {"X-Audit-Probe": "sqli"},
            "body": None,
            "expected_status": 403,
            "expected_action": "deny",
            "expected_rule_prefix": "942",
        },
        {
            "label": "xss",
            "method": "GET",
            "path": f"/waf-audit?{urllib.parse.urlencode({TAINT_KEY: '<script>alert(1)</script>'})}",
            "headers": {"X-Audit-Probe": "xss"},
            "body": None,
            "expected_status": 403,
            "expected_action": "deny",
            "expected_rule_prefix": "941",
        },
    ]

    sent = {}
    for probe in probes:
        cid = str(uuid.uuid4())
        req_headers = dict(probe["headers"])
        req_headers["X-Correlation-ID"] = cid
        status, raw = send_request(port, probe["method"], probe["path"], req_headers, probe["body"])
        assert status == probe["expected_status"], (
            f"{waf_name} ({probe['label']}): expected HTTP {probe['expected_status']}, "
            f"got {status}: {raw[:200]}"
        )
        sent[cid] = probe

    entries = find_audit_entries_by_cid(log_path, waf_name, set(sent.keys()), timeout=timeout)

    for cid, probe in sent.items():
        entry = entries[cid]
        label = f"{waf_name}:{probe['label']}"

        # 1. X-Correlation-ID
        assert entry["correlation_id"] == cid, f"{label}: X-Correlation-ID mismatch"

        # 2. Request Headers
        headers = entry["request_headers"]
        assert "host" in headers, f"{label}: missing 'host' in logged request headers: {headers}"
        assert headers.get("x-audit-probe") == probe["label"], (
            f"{label}: missing/mismatched custom request header 'x-audit-probe': {headers}"
        )

        # 3. Action
        assert entry["action"] == probe["expected_action"], (
            f"{label}: expected action={probe['expected_action']}, got {entry}"
        )

        # 4. Triggered Rule IDs
        rule_ids = entry["triggered_rule_ids"]
        if probe["expected_rule_prefix"] is None:
            assert rule_ids == [], f"{label}: expected no triggered rules, got {rule_ids}"
            assert entry["http_code"] == 200, f"{label}: expected http_code=200 in audit log, got {entry}"
        else:
            assert any(r.startswith(probe["expected_rule_prefix"]) for r in rule_ids), (
                f"{label}: expected rule ID starting with {probe['expected_rule_prefix']} in {rule_ids}"
            )
            assert "949110" in rule_ids, f"{label}: expected blocking rule 949110 in {rule_ids}"

        print(
            f"  PASS {label} | cid={cid} | action={entry['action']} "
            f"| http_code={entry['http_code']} | rules={rule_ids}"
        )


def verify_static_configs():
    """Statically verify docker-compose.yml (ModSecurity) and Caddyfile (Coraza) directives."""
    compose_text = (LAB_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    caddy_text = (LAB_DIR / "wafs" / "coraza" / "Caddyfile").read_text(encoding="utf-8")

    # ModSecurity env directives
    required_modsec = {
        "MODSEC_AUDIT_ENGINE": "On",
        "MODSEC_AUDIT_LOG_TYPE": "Serial",
        "MODSEC_AUDIT_LOG_FORMAT": "JSON",
        "MODSEC_AUDIT_LOG": "/var/log/modsecurity/audit.log",
    }
    for key, val in required_modsec.items():
        pattern = rf'{key}:\s*["\']?{re.escape(val)}["\']?'
        assert re.search(pattern, compose_text), f"docker-compose.yml missing {key}: {val}"

    parts_match = re.search(r'MODSEC_AUDIT_LOG_PARTS:\s*["\']?([A-Z]+)["\']?', compose_text)
    assert parts_match, "docker-compose.yml missing MODSEC_AUDIT_LOG_PARTS"
    modsec_parts = set(parts_match.group(1))
    assert set("ABFHKZ").issubset(modsec_parts), (
        f"ModSecurity MODSEC_AUDIT_LOG_PARTS must include ABFHKZ, got {parts_match.group(1)}"
    )

    # Coraza SecLang directives
    required_coraza = [
        r"SecAuditEngine\s+On",
        r"SecAuditLogType\s+Serial",
        r"SecAuditLogFormat\s+JSON",
        r"SecAuditLog\s+/var/log/coraza/audit\.log",
    ]
    for pattern in required_coraza:
        assert re.search(pattern, caddy_text), f"Caddyfile missing directive matching {pattern}"

    coraza_parts_match = re.search(r"SecAuditLogParts\s+([A-Z]+)", caddy_text)
    assert coraza_parts_match, "Caddyfile missing SecAuditLogParts"
    coraza_parts = set(coraza_parts_match.group(1))
    assert set("ABFHKZ").issubset(coraza_parts), (
        f"Coraza SecAuditLogParts must include ABFHKZ, got {coraza_parts_match.group(1)}"
    )


def run_self_test():
    """Run static config assertions and parser unit tests without requiring Docker."""
    verify_static_configs()

    cid_benign = "11111111-1111-4111-8111-111111111111"
    cid_attack = "22222222-2222-4222-8222-222222222222"

    modsec_benign = {
        "transaction": {
            "request": {
                "method": "POST",
                "uri": "/waf-audit",
                "headers": {
                    "Host": "localhost:8101",
                    "Content-Type": "application/json",
                    "X-Correlation-ID": cid_benign,
                    "X-Audit-Probe": "benign",
                },
            },
            "response": {"http_code": 200, "headers": {"X-Correlation-ID": cid_benign}},
            "messages": [],
        }
    }
    modsec_attack = {
        "transaction": {
            "request": {
                "method": "GET",
                "uri": "/waf-audit?taint_key=1%27+OR+%271%27%3D%271+--",
                "headers": {
                    "Host": "localhost:8101",
                    "X-Correlation-ID": cid_attack,
                    "X-Audit-Probe": "sqli",
                },
            },
            "response": {"http_code": 403, "headers": {}},
            "messages": [
                {
                    "message": "SQL Injection Attack Detected via libinjection",
                    "details": {"ruleId": "942100", "severity": "2"},
                },
                {
                    "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                    "details": {"ruleId": "949110", "severity": "0"},
                },
            ],
        }
    }
    coraza_benign = {
        "transaction": {
            "request": {
                "method": "POST",
                "uri": "/waf-audit",
                "headers": {
                    "host": ["localhost:8201"],
                    "x-correlation-id": [cid_benign],
                    "x-audit-probe": ["benign"],
                },
            },
            "response": {"status": 200, "headers": {"x-correlation-id": [cid_benign]}},
            "is_interrupted": False,
        }
    }
    coraza_attack = {
        "transaction": {
            "request": {
                "method": "GET",
                "uri": "/waf-audit?taint_key=1%27+OR+%271%27%3D%271+--",
                "headers": {
                    "host": ["localhost:8201"],
                    "x-correlation-id": [cid_attack],
                    "x-audit-probe": ["sqli"],
                },
            },
            "response": {"status": 0, "headers": {}},
            "is_interrupted": True,
        },
        "messages": [
            {
                "actionset": "OWASP_CRS/4.0.0",
                "message": "SQL Injection Attack Detected via libinjection",
                "data": {"id": 942100, "severity": "CRITICAL"},
            },
            {
                "actionset": "OWASP_CRS/4.0.0",
                "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                "data": {"id": 949110, "severity": "CRITICAL"},
            },
        ],
    }

    p1 = parse_audit_entry(modsec_benign, "modsecurity")
    assert p1["correlation_id"] == cid_benign and p1["action"] == "allow" and p1["triggered_rule_ids"] == []
    assert p1["request_headers"]["x-audit-probe"] == "benign" and p1["http_code"] == 200

    p2 = parse_audit_entry(modsec_attack, "modsecurity")
    assert p2["correlation_id"] == cid_attack and p2["action"] == "deny"
    assert p2["triggered_rule_ids"] == ["942100", "949110"] and p2["http_code"] == 403

    p3 = parse_audit_entry(coraza_benign, "coraza")
    assert p3["correlation_id"] == cid_benign and p3["action"] == "allow" and p3["triggered_rule_ids"] == []
    assert p3["request_headers"]["x-audit-probe"] == "benign" and p3["http_code"] == 200

    p4 = parse_audit_entry(coraza_attack, "coraza")
    assert p4["correlation_id"] == cid_attack and p4["action"] == "deny"
    assert p4["triggered_rule_ids"] == ["942100", "949110"] and p4["is_interrupted"] is True

    print("SELF-TEST PASSED (static configs + ModSecurity/Coraza JSON parser)")


def main():
    parser = argparse.ArgumentParser(description="Verify ModSecurity & Coraza JSON audit logs (PF-59)")
    parser.add_argument("--waf", choices=list(WAF_TARGETS.keys()), help="Verify only one WAF")
    parser.add_argument("--timeout", type=float, default=10.0, help="Seconds to wait for audit log flush")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Validate static WAF configs and JSON parser without hitting live containers",
    )
    args = parser.parse_args()

    try:
        if args.self_test:
            run_self_test()
            return 0

        verify_static_configs()
        wafs = [args.waf] if args.waf else list(WAF_TARGETS.keys())
        for waf in wafs:
            print(f"Verifying JSON audit log for {waf}...")
            verify_live_waf(waf, timeout=args.timeout)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print("ALL AUDIT LOG CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
