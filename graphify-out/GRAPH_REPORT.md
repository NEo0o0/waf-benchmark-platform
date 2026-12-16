# Graph Report - waf-benchmark-platform  (2026-12-16)

## Corpus Check
- 20 files · ~11,683 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 20 file(s) not represented in the graph (top: (none) 16, .conf 2, .properties 1)
- WARNING: 20 of 41 files seen (49%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 397 nodes · 592 edges · 30 communities (24 shown, 6 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 3 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `07cc8970`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- open-appsec Logging Triggers
- open-appsec Threat Prevention Practices
- Node.js Echo Server
- open-appsec Default Policy
- echo-nodejs
- services
- ModSecurity Compose & CRS Config
- Compose Dependencies & Coraza
- smoke_test.py
- Platform Architecture & Lab Docs
- Container Healthchecks
- open-appsec Agent Service
- index.php
- EchoController.java
- main.go
- json
- echo-go
- echo-php
- echo-python
- echo-java
- EchoApplication.java
- context
- TAINT_KEY
- com.waflab:echo-java
- waflab/echo-go
- waf-coraza
- OWASP CRS v4 Ruleset & Charset Whitelist Inspection (`PF-62`)
- Benign Baseline Calibration Report (`PF-63`)
- AGENTS.md
- CLAUDE.md

## God Nodes (most connected - your core abstractions)
1. `EchoController` - 24 edges
2. `echo_all()` - 12 edges
3. `services` - 10 edges
4. `waf-modsecurity` - 10 edges
5. `waf-openappsec-agent` - 10 edges
6. `waf-openappsec-nginx` - 10 edges
7. `handleEcho()` - 10 edges
8. `environment` - 9 edges
9. `default` - 9 edges
10. `threatPreventionPractices` - 9 edges

## Surprising Connections (you probably didn't know these)
- `Lab Port Allocation (15-Port Matrix)` --references--> `15-Port Routing Matrix (8<WAF>0<Backend>)`  [EXTRACTED]
  README.md → lab/README.md
- `Module 3 (PF-3) - Pipeline` --conceptually_related_to--> `Audit & Access Log Mounts (PF-59 / PF-60)`  [INFERRED]
  README.md → lab/README.md
- `Module 3 (PF-3) - Pipeline` --conceptually_related_to--> `Standard Echo JSON Contract (PF-56 / PF-57 / PF-58)`  [INFERRED]
  README.md → lab/README.md
- `Module 1 (PF-1) - Lab` --references--> `Firewall Lab & Echo Server Matrix (Module 1)`  [EXTRACTED]
  README.md → lab/README.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Differential WAF Evaluation Matrix** — lab_readme_modsecurity, lab_readme_coraza, lab_readme_open_appsec [EXTRACTED 1.00]
- **Five-Module Benchmark Platform Architecture** — readme_module_1_lab, readme_module_2_engine, readme_module_3_pipeline, readme_module_4_backend, readme_module_5_frontend [EXTRACTED 1.00]

## Communities (30 total, 6 thin omitted)

### Community 0 - "open-appsec Logging Triggers"
Cohesion: 0.08
Nodes (24): allowEvents, dropEvents, enabled, minSeverity, responseBody, responseCode, allWebRequests, detectEvents (+16 more)

### Community 1 - "open-appsec Threat Prevention Practices"
Cohesion: 0.09
Nodes (22): injectedUris, overrideMode, validatedUris, overrideMode, overrideMode, configmap, files, overrideMode (+14 more)

### Community 2 - "Node.js Echo Server"
Cohesion: 0.09
Nodes (29): dependencies, busboy@^1.6.0, express@^4.21.2, iconv-lite@^0.6.3, main, name, private, version (+21 more)

### Community 3 - "open-appsec Default Policy"
Cohesion: 0.11
Nodes (17): accessControlPractices, apiVersion, customResponses, httpResponseCode, mode, name, accessControlPractices, customResponse (+9 more)

### Community 4 - "echo-nodejs"
Cohesion: 0.40
Nodes (5): container_name, networks, ports, restart, echo-nodejs

### Community 5 - "services"
Cohesion: 0.25
Nodes (7): networks, waf-lab-net, services, volumes, openappsec-conf, openappsec-data, driver

### Community 6 - "ModSecurity Compose & CRS Config"
Cohesion: 0.12
Nodes (16): ANOMALY_INBOUND, ANOMALY_OUTBOUND, BLOCKING_PARANOIA, MODSEC_AUDIT_ENGINE, MODSEC_AUDIT_LOG, MODSEC_AUDIT_LOG_FORMAT, MODSEC_AUDIT_LOG_PARTS, MODSEC_RULE_ENGINE (+8 more)

### Community 7 - "Compose Dependencies & Coraza"
Cohesion: 0.12
Nodes (23): echo-go, echo-java, echo-nodejs, echo-php, echo-python, waf-openappsec-agent, condition, condition (+15 more)

### Community 8 - "smoke_test.py"
Cohesion: 0.14
Nodes (10): collect_taint(), decode_bytes(), echo_all(), extract_charset_from_ct(), health(), normalize_charset(), parse_multipart_charset(), parse_urlencoded_charset() (+2 more)

### Community 9 - "Platform Architecture & Lab Docs"
Cohesion: 0.22
Nodes (14): 15-Port Routing Matrix (8<WAF>0<Backend>), Audit & Access Log Mounts (PF-59 / PF-60), Coraza WAF (PF-51), Firewall Lab & Echo Server Matrix (Module 1), ModSecurity WAF (PF-50), open-appsec WAF (PF-52), Standard Echo JSON Contract (PF-56 / PF-57 / PF-58), Lab Port Allocation (15-Port Matrix) (+6 more)

### Community 10 - "Container Healthchecks"
Cohesion: 0.51
Nodes (13): healthcheck, healthcheck, healthcheck, healthcheck, healthcheck, interval, retries, start_period (+5 more)

### Community 11 - "open-appsec Agent Service"
Cohesion: 0.20
Nodes (10): autoPolicyLoad, waf-openappsec-agent, command, container_name, environment, image, ipc, networks (+2 more)

### Community 12 - "index.php"
Cohesion: 0.25
Nodes (7): collect_taint(), decode_bytes(), extract_charset_from_ct(), iconv_name(), normalize_charset(), parse_urlencoded_charset(), transcode_tree()

### Community 14 - "main.go"
Cohesion: 0.09
Nodes (13): fileInfo, collapseValues(), collectTaint(), decodeBytes(), decoderFor(), detectCharset(), extractCharsetFromCT(), handleEcho() (+5 more)

### Community 15 - "json"
Cohesion: 0.17
Nodes (16): build_cases(), build_multipart(), evaluate_case(), main(), render_markdown(), send_request(), load_corpus(), main() (+8 more)

### Community 16 - "echo-go"
Cohesion: 0.40
Nodes (5): container_name, networks, ports, restart, echo-go

### Community 17 - "echo-php"
Cohesion: 0.33
Nodes (6): build, container_name, networks, ports, restart, echo-php

### Community 18 - "echo-python"
Cohesion: 0.40
Nodes (5): container_name, networks, ports, restart, echo-python

### Community 19 - "echo-java"
Cohesion: 0.33
Nodes (6): build, container_name, networks, ports, restart, echo-java

### Community 21 - "context"
Cohesion: 0.50
Nodes (4): context, build, build, build

### Community 22 - "TAINT_KEY"
Cohesion: 0.33
Nodes (6): environment, environment, environment, environment, environment, TAINT_KEY

### Community 25 - "waf-coraza"
Cohesion: 0.29
Nodes (7): waf-coraza, build, container_name, networks, ports, restart, volumes

### Community 26 - "OWASP CRS v4 Ruleset & Charset Whitelist Inspection (`PF-62`)"
Cohesion: 0.33
Nodes (5): 1. Default Policy & Charset Whitelists (`REQUEST-901-INITIALIZATION.conf`), 2. Protocol Enforcement Rules (`REQUEST-920-PROTOCOL-ENFORCEMENT.conf`), 3. Multipart Attack Rules (`REQUEST-922-MULTIPART-ATTACK.conf`), 4. Research & Testing Implications (Summary), OWASP CRS v4 Ruleset & Charset Whitelist Inspection (`PF-62`)

### Community 27 - "Benign Baseline Calibration Report (`PF-63`)"
Cohesion: 0.50
Nodes (3): Benign Baseline Calibration Report (`PF-63`), Per-WAF Breakdown by Case, Summary

## Knowledge Gaps
- **5 isolated node(s):** `waflab/echo-go`, `com.waflab:echo-java`, `Module 2 (PF-2) - Engine`, `Module 4 (PF-4) - Backend`, `Module 5 (PF-5) - Frontend`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 200 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `services` connect `services` to `echo-nodejs`, `ModSecurity Compose & CRS Config`, `Compose Dependencies & Coraza`, `open-appsec Agent Service`, `echo-go`, `echo-php`, `echo-python`, `echo-java`, `waf-coraza`?**
  _High betweenness centrality (0.052) - this node is a cross-community bridge._
- **What connects `waflab/echo-go`, `com.waflab:echo-java`, `Module 2 (PF-2) - Engine` to the rest of the system?**
  _5 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `open-appsec Logging Triggers` be split into smaller, more focused modules?**
  _Cohesion score 0.08333333333333333 - nodes in this community are weakly interconnected._
- **Why does `waf-modsecurity` connect `ModSecurity Compose & CRS Config` to `Container Healthchecks`, `services`, `Compose Dependencies & Coraza`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `open-appsec Threat Prevention Practices` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `waf-openappsec-nginx` connect `Compose Dependencies & Coraza` to `Container Healthchecks`, `services`?**
  _High betweenness centrality (0.016) - this node is a cross-community bridge._
- **Should `Node.js Echo Server` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._