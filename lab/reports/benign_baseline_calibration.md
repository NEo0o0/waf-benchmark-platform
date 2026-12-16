# Benign Baseline Calibration Report (`PF-63`)

Baseline test across all 15 Docker WAF x Echo Backend pairs (`/waf-audit`, `Host: localhost:<port>`, `X-Correlation-ID` tracked).

## Summary

| Group | Description | Total Requests | Passed (`200` + Taint Match) | Blocked / FP (`!= 200`) | Pass Rate |
|---|---|---:|---:|---:|---:|
| Group A | Standard Benign UTF-8 (EN/TH/JP) | 90 | 90 | 0 | 100.0% |
| Group B | Legacy Regional Charsets (TIS-620/Win-874/Shift-JIS) | 60 | 30 | 30 | 50.0% |

## Per-WAF Breakdown by Case

| Group | Case | Description | modsecurity | coraza | open-appsec |
|---|---|---|---|---|---|
| A | `en_json` | English UTF-8 JSON | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| A | `en_urlencoded` | English UTF-8 URL-encoded | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| A | `en_multipart` | English UTF-8 Multipart | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| A | `th_utf8_json` | Thai UTF-8 JSON | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| A | `th_utf8_query` | Thai UTF-8 Query | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| A | `jp_utf8_json` | Japanese UTF-8 JSON | 5/5 (200) | 5/5 (200) | 5/5 (200) |
| B | `th_tis620_declared_json` | Thai TIS-620 JSON (declared charset=tis-620) | 0/5 (400) | 0/5 (403) | 5/5 (200) |
| B | `th_win874_declared_json` | Thai Windows-874 JSON (declared charset=windows-874) | 0/5 (400) | 0/5 (403) | 5/5 (200) |
| B | `jp_sjis_declared_json` | Japanese Shift-JIS JSON (declared charset=shift_jis) | 0/5 (400) | 0/5 (403) | 5/5 (200) |
| B | `th_tis620_undeclared_form` | Thai TIS-620 URL-encoded (undeclared in Content-Type, X-Charset: tis-620) | 5/5 (200) | 5/5 (200) | 5/5 (200)* |

> \* **Stateful IP Reputation Note (`open-appsec`):** On a clean source IP, `open-appsec` passes Group B `20/20` (`th_tis620_undeclared_form` = `200`). When `baseline_calibration.py` is run immediately after `smoke_test.py` (30 SQLi/XSS attacks from the same IP), `open-appsec` lowers `waapUserReputationScore` and blocks `th_tis620_undeclared_form` (`403` across all 5 backends → Group B `17/20`), while Group A UTF-8 still passes `30/30 (100%)`. Run benign baseline calibration before attack bursts (or restart `waf-openappsec-agent`).
