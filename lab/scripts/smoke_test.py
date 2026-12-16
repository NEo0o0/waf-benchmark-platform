#!/usr/bin/env python3
"""Minimal end-to-end smoke test for 5-Language Echo Matrix (PF-56/PF-57/PF-58) and 3 Docker WAFs (PF-50..52)."""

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


def assert_echo_ok(port, label, method, path, headers=None, body=None, expected_val="smoke_ok", expected_charset=None):
    cid = str(uuid.uuid4())
    req_headers = dict(headers or {})
    req_headers["X-Correlation-ID"] = cid
    status, resp_headers, raw = send_request(port, method, path, req_headers, body)
    assert status == 200, f"{label}: expected 200, got {status}: {raw}"
    assert resp_headers.get("x-correlation-id") == cid, f"{label}: missing/mismatched X-Correlation-ID header"
    data = json.loads(raw)
    assert data.get("correlation_id") == cid, f"{label}: JSON correlation_id mismatch"
    if expected_charset is not None:
        assert data.get("charset") == expected_charset, f"{label}: expected charset={expected_charset}, got {data.get('charset')}"
    taint = data.get("taint") or {}
    assert taint.get("found") is True, f"{label}: expected taint.found=True, got {taint}"
    assert any(expected_val in str(v) for v in taint.get("values", [])), f"{label}: missing {expected_val!r} in {taint}"


def build_multipart(field, value, raw_bytes_value=None):
    boundary = "----WafLabBoundary7d9f2a"
    val_bytes = raw_bytes_value if raw_bytes_value is not None else value.encode("utf-8")
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"\r\n\r\n'
    ).encode("utf-8") + val_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return f"multipart/form-data; boundary={boundary}", body


def test_direct_echo():
    print("[1/4] Testing direct Echo servers (PF-56 / PF-57)...")
    required_charsets = {"utf-8", "tis-620", "windows-874", "shift_jis", "utf-16le"}
    for name, port in ECHO_PORTS.items():
        status, _, raw = send_request(port, "GET", "/health")
        health = json.loads(raw)
        assert status == 200 and health.get("status") == "ok", f"{name} /health failed: {status} {raw}"
        supported = set(health.get("supported_charsets") or [])
        assert required_charsets.issubset(supported), f"{name} /health missing charsets: {required_charsets - supported}"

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


def test_multi_charset():
    print("[2/4] Testing Multi-Charset decoding (PF-58: TIS-620, Windows-874, Shift-JIS, UTF-16LE)...")
    thai_tis = "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35"
    thai_win874 = "\u0e17\u0e14\u0e2a\u0e2d\u0e1a\u20ac"
    jp_sjis = "\u8868' OR 1=1"
    utf16_val = "hello_utf16"

    for name, port in ECHO_PORTS.items():
        # TIS-620 JSON
        tis_json_body = json.dumps({TAINT_KEY: thai_tis}, ensure_ascii=False).encode("tis-620")
        assert_echo_ok(
            port, f"{name}:tis620-json", "POST", "/waf-audit",
            headers={"Content-Type": "application/json; charset=tis-620"},
            body=tis_json_body, expected_val=thai_tis, expected_charset="tis-620",
        )
        # TIS-620 URL-encoded
        tis_q_val = urllib.parse.quote_from_bytes(thai_tis.encode("tis-620"))
        assert_echo_ok(
            port, f"{name}:tis620-urlencoded", "POST", "/waf-audit",
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=tis-620"},
            body=f"{TAINT_KEY}={tis_q_val}".encode("ascii"),
            expected_val=thai_tis, expected_charset="tis-620",
        )
        # TIS-620 Multipart via X-Charset
        mp_ct, mp_body = build_multipart(TAINT_KEY, thai_tis, raw_bytes_value=thai_tis.encode("tis-620"))
        assert_echo_ok(
            port, f"{name}:tis620-multipart", "POST", "/waf-audit",
            headers={"Content-Type": mp_ct, "X-Charset": "tis-620"},
            body=mp_body, expected_val=thai_tis, expected_charset="tis-620",
        )
        # TIS-620 Query via X-Charset
        assert_echo_ok(
            port, f"{name}:tis620-query", "GET", f"/waf-audit?{TAINT_KEY}={tis_q_val}",
            headers={"X-Charset": "tis-620"},
            expected_val=thai_tis, expected_charset="tis-620",
        )
        # Windows-874 JSON (includes Euro sign 0x80)
        win874_json_body = json.dumps({TAINT_KEY: thai_win874}, ensure_ascii=False).encode("cp874")
        assert_echo_ok(
            port, f"{name}:win874-json", "POST", "/waf-audit",
            headers={"Content-Type": "application/json; charset=windows-874"},
            body=win874_json_body, expected_val=thai_win874, expected_charset="windows-874",
        )
        # Shift-JIS JSON (0x95 0x5C backslash-byte character)
        sjis_json_body = json.dumps({TAINT_KEY: jp_sjis}, ensure_ascii=False).encode("cp932")
        assert_echo_ok(
            port, f"{name}:sjis-json", "POST", "/waf-audit",
            headers={"Content-Type": "application/json; charset=shift_jis"},
            body=sjis_json_body, expected_val=jp_sjis, expected_charset="shift_jis",
        )
        # Shift-JIS URL-encoded
        sjis_q_val = urllib.parse.quote_from_bytes(jp_sjis.encode("cp932"))
        assert_echo_ok(
            port, f"{name}:sjis-urlencoded", "POST", "/waf-audit",
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=shift_jis"},
            body=f"{TAINT_KEY}={sjis_q_val}".encode("ascii"),
            expected_val=jp_sjis, expected_charset="shift_jis",
        )
        # UTF-16LE JSON
        utf16_json_body = json.dumps({TAINT_KEY: utf16_val}, ensure_ascii=False).encode("utf-16-le")
        assert_echo_ok(
            port, f"{name}:utf16le-json", "POST", "/waf-audit",
            headers={"Content-Type": "application/json; charset=utf-16le"},
            body=utf16_json_body, expected_val=utf16_val, expected_charset="utf-16le",
        )
        print(f"  PASS multi-charset echo-{name} (tis-620, windows-874, shift_jis, utf-16le)")


def test_wafs(selected_waf=None):
    wafs = {selected_waf: WAF_PORTS[selected_waf]} if selected_waf else WAF_PORTS
    print("[3/4] Testing WAF benign pass-through...")
    for waf_name, backends in wafs.items():
        for backend, port in backends.items():
            assert_echo_ok(
                port, f"{waf_name}->{backend}:benign-json", "POST", "/waf-audit",
                headers={"Content-Type": "application/json"},
                body=json.dumps({TAINT_KEY: "hello_waf_lab"}),
                expected_val="hello_waf_lab",
            )
            print(f"  PASS benign {waf_name} -> {backend} (port {port})")

    print("[4/4] Testing WAF attack blocking (SQLi & XSS)...")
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
        test_multi_charset()
        if not args.direct_only:
            test_wafs(args.waf)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
