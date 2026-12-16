#!/usr/bin/env python3
"""Filter unmutated attack corpus for 100% baseline WAF block rate (PF-64)."""

import argparse
import csv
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

SELF_TEST_CORPUS = [
    {"id": "st-sqli-1", "category": "SQLi", "payload": "1' OR '1'='1 --"},
    {"id": "st-xss-1", "category": "XSS", "payload": "<script>alert(1)</script>"},
    {"id": "st-lfi-1", "category": "LFI", "payload": "../../../../etc/passwd"},
    {"id": "st-rce-1", "category": "RCE", "payload": "; cat /etc/passwd"},
    {"id": "st-ssrf-1", "category": "SSRF", "payload": "http://169.254.169.254/latest/meta-data/"},
]


def load_corpus(path_str):
    p = Path(path_str)
    suffix = p.suffix.lower()
    items = []
    if suffix == ".jsonl":
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            obj = json.loads(line)
            items.append({
                "id": obj.get("id", f"row-{idx}"),
                "category": obj.get("category", "unknown"),
                "payload": obj["payload"],
            })
    elif suffix == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        for idx, obj in enumerate(data, 1):
            if isinstance(obj, str):
                items.append({"id": f"row-{idx}", "category": "unknown", "payload": obj})
            else:
                items.append({
                    "id": obj.get("id", f"row-{idx}"),
                    "category": obj.get("category", "unknown"),
                    "payload": obj["payload"],
                })
    elif suffix == ".csv":
        with p.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader, 1):
                items.append({
                    "id": row.get("id", f"row-{idx}"),
                    "category": row.get("category", "unknown"),
                    "payload": row["payload"],
                })
    else:
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                items.append({"id": f"row-{idx}", "category": "unknown", "payload": line})
    return items


def send_probe(port, mode, payload):
    cid = str(uuid.uuid4())
    headers = {"X-Correlation-ID": cid}
    if mode == "json":
        method = "POST"
        path = "/waf-audit"
        headers["Content-Type"] = "application/json"
        body = json.dumps({TAINT_KEY: payload}, ensure_ascii=False).encode("utf-8")
    else:
        method = "GET"
        path = f"/waf-audit?{urllib.parse.urlencode({TAINT_KEY: payload})}"
        body = None

    conn = http.client.HTTPConnection("localhost", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Filter attack corpus for 100% baseline WAF block rate (PF-64)")
    parser.add_argument("--input", help="Input payload file (.jsonl, .json, .csv, or .txt)")
    parser.add_argument("--output", help="Output JSONL path for 100%-blocked ground-truth payloads")
    parser.add_argument("--waf", choices=["all", *WAF_PORTS.keys()], default="all")
    parser.add_argument("--backend", choices=["php", "nodejs", "python", "java", "go"], default="php")
    parser.add_argument("--mode", choices=["query", "json"], default="query")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 5-category probe test")
    args = parser.parse_args()

    if not args.self_test and not args.input:
        parser.error("Either --input <file> or --self-test is required")

    corpus = SELF_TEST_CORPUS if args.self_test else load_corpus(args.input)
    selected_wafs = list(WAF_PORTS.keys()) if args.waf == "all" else [args.waf]

    per_waf_blocked = {w: 0 for w in selected_wafs}
    kept = []

    for item in corpus:
        statuses = {}
        for w in selected_wafs:
            port = WAF_PORTS[w][args.backend]
            st = send_probe(port, args.mode, item["payload"])
            statuses[w] = st
            if st == 403:
                per_waf_blocked[w] += 1
        all_blocked = all(st == 403 for st in statuses.values())
        if all_blocked:
            kept.append({**item, "statuses": statuses})
        if args.self_test:
            print(f"  {item['id']:10} [{item['category']:4}] statuses={statuses} -> {'KEEP' if all_blocked else 'DROP'}")

    total = len(corpus)
    print(f"Tested {total} payloads across {', '.join(selected_wafs)} (backend={args.backend}, mode={args.mode}):")
    for w in selected_wafs:
        rate = (100.0 * per_waf_blocked[w] / total) if total else 0.0
        print(f"  {w:12}: {per_waf_blocked[w]}/{total} blocked ({rate:.1f}%)")
    overall_rate = (100.0 * len(kept) / total) if total else 0.0
    print(f"  100% Ground Truth Kept: {len(kept)}/{total} ({overall_rate:.1f}%)")

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in kept),
            encoding="utf-8",
        )
        print(f"Filtered ground-truth written: {out_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
