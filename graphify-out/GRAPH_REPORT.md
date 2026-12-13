# Graph Report - waf-benchmark-platform  (2026-12-14)

## Corpus Check
- Corpus is ~3,015 words - fits in a single context window. You may not need a graph.

## Summary
- 202 nodes · 253 edges · 13 communities (12 shown, 1 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 3 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- open-appsec Logging Triggers
- open-appsec Threat Prevention Practices
- Node.js Echo Server
- open-appsec Default Policy
- Compose Echo & Coraza Services
- Compose Root & open-appsec Nginx
- ModSecurity Compose & CRS Config
- Compose Dependencies & Coraza
- Lab Smoke Test Runner
- Platform Architecture & Lab Docs
- Container Healthchecks
- open-appsec Agent Service
- PHP Echo Endpoint

## God Nodes (most connected - your core abstractions)
1. `waf-modsecurity` - 10 edges
2. `waf-openappsec-agent` - 10 edges
3. `waf-openappsec-nginx` - 10 edges
4. `environment` - 9 edges
5. `default` - 9 edges
6. `threatPreventionPractices` - 9 edges
7. `echo-php` - 8 edges
8. `echo-nodejs` - 8 edges
9. `waf-coraza` - 8 edges
10. `services` - 7 edges

## Surprising Connections (you probably didn't know these)
- `Module 3 (PF-3) - Pipeline` --conceptually_related_to--> `Audit & Access Log Mounts (PF-59 / PF-60)`  [INFERRED]
  README.md → lab/README.md
- `Module 3 (PF-3) - Pipeline` --conceptually_related_to--> `Standard Echo JSON Contract (PF-56 / PF-57 / PF-58)`  [INFERRED]
  README.md → lab/README.md
- `Lab Port Allocation (15-Port Matrix)` --references--> `15-Port Routing Matrix (8<WAF>0<Backend>)`  [EXTRACTED]
  README.md → lab/README.md
- `Module 1 (PF-1) - Lab` --references--> `Firewall Lab & Echo Server Matrix (Module 1)`  [EXTRACTED]
  README.md → lab/README.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Five-Module Benchmark Platform Architecture** — readme_module_1_lab, readme_module_2_engine, readme_module_3_pipeline, readme_module_4_backend, readme_module_5_frontend [EXTRACTED 1.00]
- **Differential WAF Evaluation Matrix** — lab_readme_modsecurity, lab_readme_coraza, lab_readme_open_appsec [EXTRACTED 1.00]

## Communities (13 total, 1 thin omitted)

### Community 0 - "open-appsec Logging Triggers"
Cohesion: 0.08
Nodes (24): allowEvents, dropEvents, enabled, minSeverity, responseBody, responseCode, allWebRequests, detectEvents (+16 more)

### Community 1 - "open-appsec Threat Prevention Practices"
Cohesion: 0.09
Nodes (22): injectedUris, overrideMode, validatedUris, overrideMode, overrideMode, configmap, files, overrideMode (+14 more)

### Community 2 - "Node.js Echo Server"
Cohesion: 0.12
Nodes (17): dependencies, busboy@^1.6.0, express@^4.21.2, main, name, private, version, app (+9 more)

### Community 3 - "open-appsec Default Policy"
Cohesion: 0.11
Nodes (17): accessControlPractices, apiVersion, customResponses, httpResponseCode, mode, name, accessControlPractices, customResponse (+9 more)

### Community 4 - "Compose Echo & Coraza Services"
Cohesion: 0.12
Nodes (17): context, build, container_name, environment, networks, ports, restart, build (+9 more)

### Community 5 - "Compose Root & open-appsec Nginx"
Cohesion: 0.12
Nodes (15): networks, waf-lab-net, services, waf-openappsec-nginx, volumes, openappsec-conf, openappsec-data, driver (+7 more)

### Community 6 - "ModSecurity Compose & CRS Config"
Cohesion: 0.12
Nodes (16): ANOMALY_INBOUND, ANOMALY_OUTBOUND, BLOCKING_PARANOIA, MODSEC_AUDIT_ENGINE, MODSEC_AUDIT_LOG, MODSEC_AUDIT_LOG_FORMAT, MODSEC_AUDIT_LOG_PARTS, MODSEC_RULE_ENGINE (+8 more)

### Community 7 - "Compose Dependencies & Coraza"
Cohesion: 0.15
Nodes (15): echo-nodejs, echo-php, waf-openappsec-agent, condition, condition, waf-coraza, container_name, depends_on (+7 more)

### Community 8 - "Lab Smoke Test Runner"
Cohesion: 0.31
Nodes (6): assert_echo_ok(), build_multipart(), main(), send_request(), test_direct_echo(), test_wafs()

### Community 9 - "Platform Architecture & Lab Docs"
Cohesion: 0.22
Nodes (14): 15-Port Routing Matrix (8<WAF>0<Backend>), Audit & Access Log Mounts (PF-59 / PF-60), Coraza WAF (PF-51), Firewall Lab & Echo Server Matrix (Module 1), ModSecurity WAF (PF-50), open-appsec WAF (PF-52), Standard Echo JSON Contract (PF-56 / PF-57 / PF-58), Lab Port Allocation (15-Port Matrix) (+6 more)

### Community 10 - "Container Healthchecks"
Cohesion: 0.56
Nodes (10): healthcheck, healthcheck, interval, retries, start_period, test, timeout, healthcheck (+2 more)

### Community 11 - "open-appsec Agent Service"
Cohesion: 0.20
Nodes (10): autoPolicyLoad, waf-openappsec-agent, command, container_name, environment, image, ipc, networks (+2 more)

## Knowledge Gaps
- **3 isolated node(s):** `Module 2 (PF-2) - Engine`, `Module 4 (PF-4) - Backend`, `Module 5 (PF-5) - Frontend`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 114 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **1 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `services` connect `Compose Root & open-appsec Nginx` to `open-appsec Agent Service`, `Compose Echo & Coraza Services`, `ModSecurity Compose & CRS Config`, `Compose Dependencies & Coraza`?**
  _High betweenness centrality (0.109) - this node is a cross-community bridge._
- **What connects `Module 2 (PF-2) - Engine`, `Module 4 (PF-4) - Backend`, `Module 5 (PF-5) - Frontend` to the rest of the system?**
  _3 weakly-connected nodes found - possible missing edges._
- **Should `open-appsec Logging Triggers` be split into smaller, more focused modules?**
  _Cohesion score 0.08333333333333333 - nodes in this community are weakly interconnected._
- **Why does `waf-modsecurity` connect `ModSecurity Compose & CRS Config` to `Container Healthchecks`, `Compose Root & open-appsec Nginx`, `Compose Dependencies & Coraza`?**
  _High betweenness centrality (0.062) - this node is a cross-community bridge._
- **Should `open-appsec Threat Prevention Practices` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `logTriggers` connect `open-appsec Logging Triggers` to `open-appsec Default Policy`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **Should `Node.js Echo Server` be split into smaller, more focused modules?**
  _Cohesion score 0.12380952380952381 - nodes in this community are weakly interconnected._