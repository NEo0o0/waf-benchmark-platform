#!/usr/bin/env python3
"""Minimal end-to-end smoke test for 5-Language Echo Matrix (PF-56/PF-57) and 3 Docker WAFs (PF-50..52)."""

import argparse
import http.client
import json
import sys
import urllib.parse
import uuid

ECHO_PORTS = {
    "php": 18081,
    "nodejs": 18082,
    "python": 18083,
    "java": 18084,
    "go": 18085,
}

WAF_PORTS = {
    "modsecurity": {"php": 8101, "nodejs": 8102, "python": 8103, "java": 8104, "go": 8105},
    "coraza": {"php": 8201, "nodejs": 8202, "python": 8203, "java": 8204, "go": 8205},
    "open-appsec": {"php": 8301, "nodejs": 8302, "python": 8303, "java": 8304, "go": 8305},
}

TAINT_KEY = "taint_key"


def send_request(port, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("localhost", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def assert_echo_ok(port, label, method, path, headers=None, body=None, expected_val="smoke_ok"):
    cid = str(uuid.uuid4())
    req_headers = dict(headers or {})
    req_headers["X-Correlation-ID"] = cid
    status, resp_headers, raw = send_request(port, method, path, req_headers, body)
    assert status == 200, f"{label}: expected 200, got {status}: {raw}"
    assert resp_headers.get("x-correlation-id") == cid, f"{label}: missing/mismatched X-Correlation-ID header"
    data = json.loads(raw)
    assert data.get("correlation_id") == cid, f"{label}: JSON correlation_id mismatch"
    taint = data.get("taint") or {}
    assert taint.get("found") is True, f"{label}: expected taint.found=True, got {taint}"
    assert any(expected_val in str(v) for v in taint.get("values", [])), f"{label}: missing {expected_val} in {taint}"


def build_multipart(field, value):
    boundary = "----WafLabBoundary7d9f2a"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"\r\n\r\n'
        f"{value}\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    return f"multipart/form-data; boundary={boundary}", body


def test_direct_echo():
    print("[1/3] Testing direct Echo servers (PF-56)...")
    for name, port in ECHO_PORTS.items():
        status, _, raw = send_request(port, "GET", "/health")
        assert status == 200 and json.loads(raw).get("status") == "ok", f"{name} /health failed: {status} {raw}"

        assert_echo_ok(port, f"{name}:path", "GET", f"/waf-audit/{TAINT_KEY}/path_val", expected_val="path_val")
        assert_echo_ok(port, f"{name}:query", "GET", f"/waf-audit?{urllib.parse.urlencode({TAINT_KEY: 'query_val'})}", expected_val="query_val")
        assert_echo_ok(port, f"{name}:header", "GET", "/waf-audit", headers={TAINT_KEY: "header_val"}, expected_val="header_val")
        assert_echo_ok(
            port, f"{name}:urlencoded", "POST", "/waf-audit",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode({TAINT_KEY: "form_val"}),
            expected_val="form_val",
        )
        assert_echo_ok(
            port, f"{name}:json", "POST", "/waf-audit",
            headers={"Content-Type": "application/json"},
            body=json.dumps({TAINT_KEY: "json_val"}),
            expected_val="json_val",
        )
        mp_ct, mp_body = build_multipart(TAINT_KEY, "multipart_val")
        assert_echo_ok(
            port, f"{name}:multipart", "POST", "/waf-audit",
            headers={"Content-Type": mp_ct},
            body=mp_body,
            expected_val="multipart_val",
        )

        # Malformed JSON must fail native parser cleanly (400, taint.found == False)
        status, _, raw = send_request(
            port, "POST", "/waf-audit",
            headers={"Content-Type": "application/json", "X-Correlation-ID": str(uuid.uuid4())},
            body=f'{{"{TAINT_KEY}": "unclosed',
        )
        assert status == 400, f"{name}: malformed JSON expected 400, got {status}"
        err_data = json.loads(raw)
        assert err_data.get("taint", {}).get("found") is False, f"{name}: malformed JSON must not report taint.found=True"
        print(f"  PASS echo-{name} (port {port})")


def test_wafs(selected_waf=None):
    wafs = {selected_waf: WAF_PORTS[selected_waf]} if selected_waf else WAF_PORTS
    print("[2/3] Testing WAF benign pass-through...")
    for waf_name, backends in wafs.items():
        for backend, port in backends.items():
            assert_echo_ok(
                port, f"{waf_name}->{backend}:benign-json", "POST", "/waf-audit",
                headers={"Content-Type": "application/json"},
                body=json.dumps({TAINT_KEY: "hello_waf_lab"}),
                expected_val="hello_waf_lab",
            )
            print(f"  PASS benign {waf_name} -> {backend} (port {port})")

    print("[3/3] Testing WAF attack blocking (SQLi & XSS)...")
    sqli_q = urllib.parse.urlencode({TAINT_KEY: "1' OR '1'='1 --"})
    xss_q = urllib.parse.urlencode({TAINT_KEY: "<script>alert(1)</script>"})
    attacks = [
        ("sqli", f"/waf-audit?{sqli_q}"),
        ("xss", f"/waf-audit?{xss_q}"),
    ]
    for waf_name, backends in wafs.items():
        for backend, port in backends.items():
            for atk_name, atk_path in attacks:
                cid = str(uuid.uuid4())
                status, _, raw = send_request(port, "GET", atk_path, headers={"X-Correlation-ID": cid})
                assert status == 403, f"{waf_name}->{backend} ({atk_name}): expected 403 block, got {status}: {raw[:200]}"
                print(f"  PASS blocked {atk_name} on {waf_name} -> {backend} (port {port}, status={status})")


def main():
    parser = argparse.ArgumentParser(description="Smoke test for WAF Lab & Echo Matrix")
    parser.add_argument("--direct-only", action="store_true", help="Test only direct Echo endpoints")
    parser.add_argument("--waf", choices=list(WAF_PORTS.keys()), help="Test only a specific WAF")
    args = parser.parse_args()

    try:
        test_direct_echo()
        if not args.direct_only:
            test_wafs(args.waf)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
