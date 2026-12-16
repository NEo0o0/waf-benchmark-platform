# Firewall Lab & Echo Server Matrix (Module 1)

Covers Sprint 1–2 tasks `PF-50`, `PF-51`, `PF-52`, `PF-56`, `PF-57`, and `PF-58`.

## Run & Smoke Test

```bash
docker compose -f lab/docker-compose.yml up -d --build
python lab/scripts/smoke_test.py
```

Optional filters for targeted debugging:

```bash
python lab/scripts/smoke_test.py --direct-only
python lab/scripts/smoke_test.py --waf modsecurity
```

Calibration & Ground-Truth Scripts (`PF-13` / `PF-62`–`PF-64`):

```bash
python lab/scripts/baseline_calibration.py --report lab/reports/benign_baseline_calibration.md
python lab/scripts/filter_corpus.py --self-test
```

Inspection & calibration reports are stored under `lab/reports/`.

## 15-Port Routing Matrix (`8<WAF>0<Backend>`)

| WAF | Task | PHP (`x01`) | Node.js (`x02`) | Python (`x03`) | Java (`x04`) | Go (`x05`) |
|---|---|---:|---:|---:|---:|---:|
| **ModSecurity** (`owasp/modsecurity-crs:4.25.2-nginx-alpine-lts`, PL1) | `PF-50` | `8101` | `8102` | `8103` | `8104` | `8105` |
| **Coraza** (`caddy:2-alpine` + `coraza-caddy/v2`, CRS v4 PL1) | `PF-51` | `8201` | `8202` | `8203` | `8204` | `8205` |
| **open-appsec** (`agent` + `nginx-attachment`, `prevent`) | `PF-52` | `8301` | `8302` | `8303` | `8304` | `8305` |

All 15 WAF ports and 5 direct Echo debug ports are active (`18081` PHP, `18082` Node.js, `18083` Python, `18084` Java, `18085` Go).  
Use `localhost` (or a hostname) rather than `127.0.0.1` when sending requests through ModSecurity/Coraza so CRS rule `920350` (numeric IP in `Host` header) does not add a +3 anomaly score baseline.

## Standard Echo JSON Contract (`PF-56` / `PF-57` / `PF-58`)

All Echo backends listen on container port `8080`:

- `GET /health` → `200 OK` (`{"status": "ok", "backend": "<name>", "supported_charsets": ["utf-8", "tis-620", "windows-874", "shift_jis", "utf-16le", "utf-16be"]}`)
- `ALL /*` (recommended test route: `/waf-audit`) → reflects `X-Correlation-ID` response header, detects `Content-Type` `charset=` or `X-Charset` (`utf-8`, `tis-620`, `windows-874`, `shift_jis`, `utf-16le`, `utf-16be`) for decoding, and returns JSON:
  *(Note: avoid `/echo` as the test route because `echo` triggers open-appsec's RCE keyword heuristic in URL path scoring.)*
  - `backend`, `correlation_id`, `method`, `path`, `content_type`, `charset`
  - `headers` (lowercase keys), `query`, `body_parsed` (native runtime parser only), `files`
  - `parse_error` (HTTP `400` with `taint.found = false` when native parsing fails)
  - `raw_body_preview` (first 512 bytes decoded in detected charset for inspection only — **never** used for `taint.found`)
  - `taint`: `{ "key": "taint_key", "found": bool, "locations": [...], "values": [...] }` (configurable via `TAINT_KEY`)

## Audit & Access Log Mounts (for `PF-59` / `PF-60`)

| WAF | Host Directory | Files |
|---|---|---|
| ModSecurity | `lab/logs/modsecurity/` | `access.log` (JSON), `audit.log` (JSON, `ABHZ`) |
| Coraza | `lab/logs/coraza/` | `access.log` (JSON), `audit.log` (JSON, `ABHZ`) |
| open-appsec | `lab/logs/open-appsec/` | `access.log` (JSON), agent logs |
