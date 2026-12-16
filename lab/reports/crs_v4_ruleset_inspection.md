# OWASP CRS v4 Ruleset & Charset Whitelist Inspection (`PF-62`)

- **Target Inspected:** `lab-waf-modsecurity` (`owasp/modsecurity-crs:4.25.2-nginx-alpine-lts`, Paranoia Level 1, `ANOMALY_INBOUND=5`, `ANOMALY_OUTBOUND=4`) and Coraza (`OWASP_CRS/4.25.0`, PL1).
- **Source Paths Inside Container:**
  - `/etc/modsecurity.d/owasp-crs/crs-setup.conf`
  - `/etc/modsecurity.d/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf`
  - `/etc/modsecurity.d/owasp-crs/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf`
  - `/etc/modsecurity.d/owasp-crs/rules/REQUEST-922-MULTIPART-ATTACK.conf`

---

## 1. Default Policy & Charset Whitelists (`REQUEST-901-INITIALIZATION.conf`)

| Rule ID | Line(s) | Variable / Action | Default Value & Implications |
|---|---:|---|---|
| `901162` | L193–L200 | `tx.allowed_request_content_type` | `\|application/x-www-form-urlencoded\| \|multipart/form-data\| \|text/xml\| \|application/xml\| \|application/soap+xml\| \|application/json\|` |
| *(auto +json)* | L456–L496 | `tx.allowed_request_content_type` + `ctl:requestBodyProcessor=JSON` | Auto-allows `application/x-amz-json-1.0/1.1` and any RFC 6839 `application/*+json` (e.g., `application/vnd.api+json`), forcing the JSON body processor. Relevant for PTC mutators. |
| `901168` | L203–L210 | `tx.allowed_request_content_type_charset` | `\|utf-8\| \|iso-8859-1\| \|iso-8859-15\| \|windows-1252\|` — **excludes** `tis-620`, `windows-874`, `shift_jis`, `utf-16le`, `utf-16be`. |
| `901169` | L282–L289 | `tx.crs_validate_utf8_encoding` | `0` (disabled at default PL1; raw non-UTF-8 byte streams are not rejected as invalid UTF-8 unless enabled in `crs-setup.conf`). |

---

## 2. Protocol Enforcement Rules (`REQUEST-920-PROTOCOL-ENFORCEMENT.conf`)

| Rule ID | PL | Line | Severity | Target / Condition | Impact on Benchmark & Regional Charsets |
|---|---:|---:|---|---|---|
| `920270` | 1 | L517 | `CRITICAL` (+5) | `REQUEST_URI_RAW\|REQUEST_HEADERS\|ARGS\|ARGS_NAMES "@validateByteRange 1-255"` | Allows bytes `0x01–0xFF` (blocks only `0x00`). Legacy high bytes (`0xA1–0xFB` Thai, `0x81–0xFC` Shift-JIS) are **not** blocked until PL3 (`920272`, L1680). |
| `920350` | 1 | L757 | `WARNING` (+3) | `REQUEST_HEADERS:Host` numeric IP regex | Adds +3 anomaly score when requests hit `127.0.0.1` instead of a hostname/`localhost`. All lab clients & workers must send `Host: localhost:<port>` (or hostname) to avoid baseline score inflation. |
| `920420` | 1 | L984 | `CRITICAL` (+5) | `Content-Type` MIME type `!@within %{tx.allowed_request_content_type}` | Blocks unsupported `Content-Type` values (note: RFC 6839 `*+json` subtypes are pre-whitelisted at L496). |
| `920480` | 1 | L1012 | `CRITICAL` (+5) | `Content-Type` `charset=<val>` `!@within %{tx.allowed_request_content_type_charset}` | Immediately blocks any request declaring `charset=tis-620`, `windows-874`, `shift_jis`, or `utf-16le` (`5 >= ANOMALY_INBOUND=5`) → direct false positive on benign legacy-charset traffic. |
| `920530` | 1 | L1038 | `CRITICAL` (+5) | `Content-Type` `@rx charset.*?charset` | Blocks duplicate `charset=` parameters in a single `Content-Type` header (relevant for header confusion tests). |

---

## 3. Multipart Attack Rules (`REQUEST-922-MULTIPART-ATTACK.conf`)

| Rule ID | PL | Line | Severity | Condition | Key Finding |
|---|---:|---:|---|---|---|
| `922100` | 1 | L45 | `CRITICAL` (+5) | `ARGS:_charset_` `!@within %{tx.allowed_request_content_type_charset}` | Checks multipart `_charset_` control field against the `tx.allowed_request_content_type_charset` whitelist. |
| `922110` | 1 | L111 | `CRITICAL` (+5) | `MULTIPART_HEADERS_CONTENT_TYPES_*` regex | **Hardcodes** `charset="?(?:iso-8859-15?\|utf-8\|windows-1252)\b"?` directly inside the PCRE instead of reading `tx.allowed_request_content_type_charset`. Even if `crs-setup.conf` widens rule `900280`, per-part `Content-Type; charset=tis-620/shift_jis` headers will **still** trigger rule `922110`. |
| `922120` | 1 | L134 | `CRITICAL` (+5) | `MULTIPART_PART_HEADERS` `@rx content-transfer-encoding:(.*)` | Unconditionally blocks deprecated `Content-Transfer-Encoding` (RFC 7578 §4.7) in multipart part headers (relevant for RSG mutators). |
| `922130` | 1 | L159 | `CRITICAL` (+5) | `MULTIPART_PART_HEADERS` `@rx [^\x21-\x7E][\x21-\x39\x3B-\x7E]*:` | Blocks high/non-ASCII bytes inside multipart part header *names*. |

---

## 4. Research & Testing Implications (Summary)

1. **Asymmetry between Declared vs. Undeclared Legacy Charsets:**
   - **Declared (`Content-Type: ...; charset=tis-620/windows-874/shift_jis/utf-16le`):** Triggers `920480` (or `922110` inside multipart parts) immediately at PL1 (+5 CRITICAL → HTTP `403` false positive on benign requests).
   - **Undeclared (raw legacy bytes without `charset=` parameter):** Passes CRS PL1 because `tx.crs_validate_utf8_encoding=0` (`901169`) and `@validateByteRange 1-255` (`920270`) permits high bytes `0x80–0xFF`. This confirms the research hypothesis: WAFs fail to detect or decode raw regional byte streams when `charset=` is omitted or parsed differently by backend runtimes.
2. **Hardcoded `922110` Regex Limitation:**
   - Widening `tx.allowed_request_content_type_charset` via `900280` in `crs-setup.conf` fixes `920480` and `922100`, **not** `922110` — motivating the pre-WAF `HTTP-Normalizer` (Epic 7 / Epic 8) transcoding design that normalizes regional charsets to `UTF-8` before CRS inspection.
3. **Observed Engine Divergence on Declared Non-UTF-8 JSON (`PF-63` Log Evidence):**
   - On `application/json; charset=tis-620/windows-874/shift_jis` benign payloads, **Coraza** returns HTTP `403` triggering rules `920480` + `949110`, whereas **ModSecurity** returns HTTP `400` triggering `920480` + `200002` (`REQBODY_ERROR` from ModSecurity's strict UTF-8 JSON processor).
   - Meanwhile **open-appsec** is stateful per source IP (`waapUserReputationScore`): on a clean IP it passes all Group B cases `20/20`, whereas running `baseline_calibration.py` right after `smoke_test.py` (30 SQLi/XSS attacks from the same IP) causes `open-appsec` to block `th_tis620_undeclared_form` (`403` across all 5 backends) while Group A UTF-8 remains `30/30 (100%)`. Benign baseline runs must therefore precede attack bursts (or reset `waf-openappsec-agent`).
