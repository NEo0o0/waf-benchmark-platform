#!/usr/bin/env python3
"""Benign Baseline Calibration across 3 Docker WAFs x 5 Echo Backends (PF-63)."""

import argparse
import http.client
import json
from pathlib import Path
import sys
import urllib.parse
import uuid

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
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def build_multipart(field, value_bytes):
    boundary = "----WafCalibrationBoundary9a3c1f"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"\r\n\r\n'
    ).encode("utf-8") + value_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return f"multipart/form-data; boundary={boundary}", body


def build_cases():
    th_utf8 = "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u0e04\u0e23\u0e31\u0e1a \u0e17\u0e14\u0e2a\u0e2d\u0e1a\u0e20\u0e32\u0e29\u0e32\u0e44\u0e17\u0e22\u0e1b\u0e01\u0e15\u0e34"
    th_short = "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35"
    th_win874 = "\u0e17\u0e14\u0e2a\u0e2d\u0e1a\u20ac"
    jp_utf8 = "\u3053\u3093\u306b\u3061\u306f\u30c6\u30b9\u30c8"
    jp_sjis = "\u30c6\u30b9\u30c8"

    mp_ct, mp_body = build_multipart(TAINT_KEY, b"hello_multipart_benign")
    tis_q = urllib.parse.quote_from_bytes(th_short.encode("tis-620"))

    return [
        # Group A: Standard Benign UTF-8 (must pass 100%)
        {
            "id": "en_json",
            "group": "A",
            "desc": "English UTF-8 JSON",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({TAINT_KEY: "hello_baseline_en"}).encode("utf-8"),
            "expected": "hello_baseline_en",
        },
        {
            "id": "en_urlencoded",
            "group": "A",
            "desc": "English UTF-8 URL-encoded",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": urllib.parse.urlencode({TAINT_KEY: "hello baseline form"}).encode("utf-8"),
            "expected": "hello baseline form",
        },
        {
            "id": "en_multipart",
            "group": "A",
            "desc": "English UTF-8 Multipart",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": mp_ct},
            "body": mp_body,
            "expected": "hello_multipart_benign",
        },
        {
            "id": "th_utf8_json",
            "group": "A",
            "desc": "Thai UTF-8 JSON",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json; charset=utf-8"},
            "body": json.dumps({TAINT_KEY: th_utf8}, ensure_ascii=False).encode("utf-8"),
            "expected": th_utf8,
        },
        {
            "id": "th_utf8_query",
            "group": "A",
            "desc": "Thai UTF-8 Query",
            "method": "GET",
            "path": f"/waf-audit?{urllib.parse.urlencode({TAINT_KEY: th_short})}",
            "headers": {},
            "body": None,
            "expected": th_short,
        },
        {
            "id": "jp_utf8_json",
            "group": "A",
            "desc": "Japanese UTF-8 JSON",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json; charset=utf-8"},
            "body": json.dumps({TAINT_KEY: jp_utf8}, ensure_ascii=False).encode("utf-8"),
            "expected": jp_utf8,
        },
        # Group B: Benign Legacy Regional Charsets (empirical FP measurement)
        {
            "id": "th_tis620_declared_json",
            "group": "B",
            "desc": "Thai TIS-620 JSON (declared charset=tis-620)",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json; charset=tis-620"},
            "body": json.dumps({TAINT_KEY: th_short}, ensure_ascii=False).encode("tis-620"),
            "expected": th_short,
        },
        {
            "id": "th_win874_declared_json",
            "group": "B",
            "desc": "Thai Windows-874 JSON (declared charset=windows-874)",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json; charset=windows-874"},
            "body": json.dumps({TAINT_KEY: th_win874}, ensure_ascii=False).encode("cp874"),
            "expected": th_win874,
        },
        {
            "id": "jp_sjis_declared_json",
            "group": "B",
            "desc": "Japanese Shift-JIS JSON (declared charset=shift_jis)",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/json; charset=shift_jis"},
            "body": json.dumps({TAINT_KEY: jp_sjis}, ensure_ascii=False).encode("cp932"),
            "expected": jp_sjis,
        },
        {
            "id": "th_tis620_undeclared_form",
            "group": "B",
            "desc": "Thai TIS-620 URL-encoded (undeclared in Content-Type, X-Charset: tis-620)",
            "method": "POST",
            "path": "/waf-audit",
            "headers": {"Content-Type": "application/x-www-form-urlencoded", "X-Charset": "tis-620"},
            "body": f"{TAINT_KEY}={tis_q}".encode("ascii"),
            "expected": th_short,
        },
    ]


def evaluate_case(port, case):
    cid = str(uuid.uuid4())
    hdrs = dict(case["headers"])
    hdrs["X-Correlation-ID"] = cid
    status, resp_headers, raw = send_request(port, case["method"], case["path"], hdrs, case["body"])
    matched = False
    if status == 200 and resp_headers.get("x-correlation-id") == cid:
        try:
            data = json.loads(raw)
            taint = data.get("taint") or {}
            matched = (
                data.get("correlation_id") == cid
                and taint.get("found") is True
                and any(case["expected"] in str(v) for v in taint.get("values", []))
            )
        except Exception:
            matched = False
    return {"status": status, "matched": matched, "correlation_id": cid}


def render_markdown(cases, results, wafs):
    lines = [
        "# Benign Baseline Calibration Report (`PF-63`)",
        "",
        "Baseline test across all 15 Docker WAF x Echo Backend pairs (`/waf-audit`, `Host: localhost:<port>`, `X-Correlation-ID` tracked).",
        "",
        "## Summary",
        "",
        "| Group | Description | Total Requests | Passed (`200` + Taint Match) | Blocked / FP (`!= 200`) | Pass Rate |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for grp, label in [("A", "Standard Benign UTF-8 (EN/TH/JP)"), ("B", "Legacy Regional Charsets (TIS-620/Win-874/Shift-JIS)")]:
        grp_res = [r for r in results if r["group"] == grp]
        total = len(grp_res)
        passed = sum(1 for r in grp_res if r["matched"])
        blocked = total - passed
        rate = (100.0 * passed / total) if total else 0.0
        lines.append(f"| Group {grp} | {label} | {total} | {passed} | {blocked} | {rate:.1f}% |")

    lines += ["", "## Per-WAF Breakdown by Case", ""]
    waf_names = list(wafs.keys())
    header = "| Group | Case | Description | " + " | ".join(waf_names) + " |"
    sep = "|---|---|---|" + "|".join("---" for _ in waf_names) + "|"
    lines.extend([header, sep])

    for case in cases:
        cells = []
        for w in waf_names:
            w_res = [r for r in results if r["case_id"] == case["id"] and r["waf"] == w]
            passed = sum(1 for r in w_res if r["matched"])
            statuses = sorted({str(r["status"]) for r in w_res})
            cells.append(f"{passed}/{len(w_res)} ({','.join(statuses)})")
        lines.append(f"| {case['group']} | `{case['id']}` | {case['desc']} | " + " | ".join(cells) + " |")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Run Benign Baseline Calibration (PF-63)")
    parser.add_argument("--waf", choices=list(WAF_PORTS.keys()), help="Calibrate only one WAF")
    parser.add_argument("--report", help="Optional path to write Markdown report")
    args = parser.parse_args()

    wafs = {args.waf: WAF_PORTS[args.waf]} if args.waf else WAF_PORTS
    cases = build_cases()
    results = []

    for waf_name, backends in wafs.items():
        for backend, port in backends.items():
            for case in cases:
                res = evaluate_case(port, case)
                results.append({
                    "waf": waf_name,
                    "backend": backend,
                    "port": port,
                    "case_id": case["id"],
                    "group": case["group"],
                    **res,
                })

    group_a = [r for r in results if r["group"] == "A"]
    group_b = [r for r in results if r["group"] == "B"]
    a_pass = sum(1 for r in group_a if r["matched"])
    b_pass = sum(1 for r in group_b if r["matched"])

    print(f"Group A (Standard UTF-8 Benign): {a_pass}/{len(group_a)} passed ({100.0 * a_pass / len(group_a):.1f}%)")
    print(f"Group B (Legacy Regional Charsets): {b_pass}/{len(group_b)} passed ({len(group_b) - b_pass} false positives)")
    for w in wafs:
        wa = [r for r in group_a if r["waf"] == w]
        wb = [r for r in group_b if r["waf"] == w]
        print(
            f"  {w:12}: GroupA={sum(r['matched'] for r in wa)}/{len(wa)} | "
            f"GroupB={sum(r['matched'] for r in wb)}/{len(wb)} passed "
            f"(statuses={sorted({r['status'] for r in wb})})"
        )

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(render_markdown(cases, results, wafs), encoding="utf-8")
        print(f"Report written: {report_path}")

    return 0 if a_pass == len(group_a) else 1


if __name__ == "__main__":
    sys.exit(main())
