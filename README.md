# WAF Differential Fuzzing & Benchmark Platform

Web-based security assessment and protocol-level differential fuzzing platform for evaluating WAF parsing discrepancies across RFC standards and regional encodings (`TIS-620`, `Windows-874`, `Shift-JIS`, `UTF-16LE`).

## Repository Layout (5 Modules)

| Directory | Module / Epic | Scope |
|---|---|---|
| `lab/` | Module 1 (`PF-1`) | Docker WAFs (ModSecurity, Coraza, open-appsec), 5-Language Echo Matrix, Audit Logs |
| `engine/` | Module 2 (`PF-2`) | Payload Corpus, RFC ABNF AST Builder, Protocol & Charset Mutators, Async Raw Worker |
| `pipeline/` | Module 3 (`PF-3`) | Vector + ClickHouse Telemetry Ingestion, Correlation Joiner, Verdict & Scoring Engine |
| `backend/` | Module 4 (`PF-4`) | Control Plane API, PostgreSQL Schema, Domain Verification, SSRF Guard, Job Queue |
| `frontend/` | Module 5 (`PF-5`) | Onboarding UI, Campaign Configurator, Live Progress, Leaderboard & Evidence Inspector |

## Lab Quickstart (`lab/`)

See [lab/README.md](lab/README.md) for full port mapping, Echo JSON contract, and audit log paths.

```bash
docker compose -f lab/docker-compose.yml up -d --build
python lab/scripts/smoke_test.py
```

## Lab Port Allocation (15-Port Matrix)

| WAF Container | PHP (`x01`) | Node.js (`x02`) | Python (`x03`) | Java (`x04`) | Go (`x05`) |
|---|---:|---:|---:|---:|---:|
| **ModSecurity** (`PF-50`) | `8101` | `8102` | `8103` | `8104` | `8105` |
| **Coraza** (`PF-51`) | `8201` | `8202` | `8203` | `8204` | `8205` |
| **open-appsec** (`PF-52`) | `8301` | `8302` | `8303` | `8304` | `8305` |

All 5 Echo backends (`PF-56` + `PF-57`) are active. Direct Echo debug ports: `18081` (PHP), `18082` (Node.js), `18083` (Python), `18084` (Java), `18085` (Go).

## Knowledge Graph (Graphify)

This repository tracks a shared [Graphify](https://github.com/safishamsi/graphify) knowledge graph under `graphify-out/` plus cross-agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/graphify.mdc`, `.agents/rules/graphify.md`).

```bash
uv tool install graphifyy   # or: pip install graphifyy
graphify query "ModSecurity"
graphify update .           # AST-only incremental refresh after code edits (no LLM needed)
graphify hook install       # optional: auto-refresh graph on local git commits
```
