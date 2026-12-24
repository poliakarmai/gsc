# 🛡️ GSC — Git Security Checker

[![GSC on GitHub Marketplace](https://img.shields.io/badge/Marketplace-GSC%20Security%20Audit-blue)](https://github.com/marketplace/actions/gsc-security-audit)
[![Plugin Security Scan](https://github.com/poliakarmai/gsc/actions/workflows/plugin-scan.yml/badge.svg)](https://github.com/poliakarmai/gsc/actions/workflows/plugin-scan.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![poliakarmai/gsc MCP server](https://glama.ai/mcp/servers/poliakarmai/gsc/badges/score.svg)](https://glama.ai/mcp/servers/poliakarmai/gsc)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.poliakarmai%2Fgsc--scanner-blue)](https://registry.modelcontextprotocol.io/?q=io.github.poliakarmai%2Fgsc-scanner)

[English](#english) · [Русский](#русский)

---

## English

**GSC is a self-learning AppSec platform that proves exploits, verifies fixes, and heals CI.**

```
detect → prove → fix → verify → heal → learn
```

```console
$ gsc scan . --ci --json
[{"rule_id": "GS001", "severity": "CRITICAL", "title": "Hardcoded API key",
  "file_path": "app.py", "line": 1, "fix_suggestion": "Move this value to an env var"}]
```

Most scanners report matches. GSC **proves them**: a finding can be turned into a
runnable proof-of-concept, validated in a sandbox, then fixed and re-verified by
re-running the exploit. Templates cover the classes listed in the MCP section;
findings outside them get an LLM-generated PoC only when a key is configured.

**What makes it different:**

- **75 detectors** (71 rules + 4 engines) across SAST, SCA, secrets and IaC — plus a YAML rule DSL.
- **PoC auto-generation** with a safe-exploitation gate: a finding ships with a runnable exploit template, not just a line number.
- **Proof-of-Fix** — a patch is only accepted after the exploit stops firing in a sandbox.
- **Self-learning** — detectors are re-scored nightly against a calibration network; noisy patterns are auto-deactivated at <30% TP. Federated feedback is privacy-first (`{tenant_hash, rule_id, tp, fp}` + DP noise).
- **Priority by exploitability, not CVSS** — EPSS + CISA KEV + ExploitDB.
- **BYO-LLM** — the engine, detectors and PoC logic are ours; LLM revalidation runs on *your* key (any OpenAI-compatible endpoint, including a local Ollama). No key → fast regex-only mode.

**Who it is for:** platform/DevSecOps teams that need findings *proven* before a PR blocks;
AppSec engineers triaging noisy regex output; AI coding agents that need a scanner tool over MCP.

**Use it as a GitHub Action** (see below), from the **CLI / Docker image**, or as an
**MCP server** for AI coding agents — ten tools (`scan_repo`, `scan_diff`,
`list_findings`, `get_finding`, `get_poc`, `verify_finding`, `verify_findings`,
`verify_fix`, `doctor`, `list_detectors`) over stdio or HTTP.
Read-only towards your repository: no patching, no PRs, no writes to the working tree.
(`verify_finding` does execute a PoC — see the safety notes in the MCP section.)

**Proven on real code:** [HALL_OF_FAME.md](HALL_OF_FAME.md) ·
first public case study: [CASE_STUDY_CYBERBRO.md](CASE_STUDY_CYBERBRO.md)

### Measured on 100 real GitHub projects

The same fixed corpus is re-scanned after detector changes — 100 real repositories
(90 clean + 10 known-vulnerable), pinned to specific commits, **regex-only, no LLM key**.
Same projects every run, so a delta is the fix and not a new dataset.

| | 2026-08-21 (baseline) | 2026-08-28 (after FP fixes) |
|---|---|---|
| Findings | 64,831 | 41,127 |
| CRITICAL | 4,302 | 414 |
| HIGH | 37,246 | 2,187 |
| Known-vulnerable projects flagged | 8 / 10 | **10 / 10** |
| Clean projects with ≥1 false CRITICAL | 48 / 90 | 41 / 90 |

CRITICAL precision on a labeled review of 434 findings: **~4–5% at baseline → 31.1%**
(TP = 135, FP = 299, 2026-08-26). That is still noisy. The remaining false-positive mass is
concentrated in GS001 (secrets), GS005 (SQLi), GS020 (XSS) and GS037 (path traversal) and is
worked down rule by rule — we publish the numbers we have, not the numbers we would like.

*Method note:* corpus, severity counting and per-rule aggregation are ours; the engine ships as
a closed image, so reproducing this means running `gsc scan --ci --json` over the same pinned
projects and aggregating the same way. No clean-room comparison against other vendors is implied.

**License:** this repo (Action, docs, marketing) is **Apache-2.0**. The engine ships as a
closed Docker image `ghcr.io/poliakarmai/gsc-scanner` under **BSL 1.1** (free to scan your own
repos; competing SaaS requires a commercial license; converts to Apache-2.0 on 2030-08-06).

### Case study: XSS in a 698★ OSINT platform (stars as of 2026-10-26)

First public proof — [`stanfrbd/cyberbro`](https://github.com/stanfrbd/cyberbro) (46,677 LOC, 281 files):

| | |
|---|---|
| Finding | **CWE-79** XSS via search highlight — `static/history.js:50`, `p.innerHTML = p.title.replace(...)` |
| Severity | MEDIUM (CVSS 5.4) — reflected XSS, no authentication required |
| Detector | **GS020** (`gs020_xss_injection`) |
| Fix | 9 lines, 1 file — exploit re-run in sandbox confirms it no longer fires |

Full write-up → [CASE_STUDY_CYBERBRO.md](CASE_STUDY_CYBERBRO.md) ·
more findings in production OSS → [HALL_OF_FAME.md](HALL_OF_FAME.md)

### 🚀 Quick start — GitHub Action

Scan a repository in 30 seconds. Add `.github/workflows/gsc.yml`:

```yaml
name: GSC Audit
on:
  pull_request:
    branches: [main, master]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: poliakarmai/gsc@v1   # pin to a commit SHA for reproducibility
        with:
          fail_on_critical: false   # true = block merge on CRITICAL
```

Open a pull request — GSC scans the code, posts a comment with findings
(CRITICAL / HIGH) and a security score. The engine ships as a closed Docker
image `ghcr.io/poliakarmai/gsc-scanner`; its source is not published.

> **Reproducibility.** `@v1` and the image tag are floating references: results can
> change without a change to your workflow. For audit/CI pin
> `poliakarmai/gsc@<commit-sha>` and the image by digest
> (`ghcr.io/poliakarmai/gsc-scanner@sha256:<digest>`).

**Inputs:**

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | What to scan (repository root) |
| `deep_scan` | `true` | Deep scan (Echelon 4, slower) |
| `fail_on_critical` | `false` | `true` — fail on CRITICAL |
| `fail_on_score` | `0` | Fail if the score is below the threshold. `0` = off, range 1–100 |
| `max_findings_to_comment` | `10` | How many rows to show per section in the PR comment |
| `llm_api_key` | `''` | BYO-LLM key for revalidation (no key — regex-only) |
| `llm_base_url` | `''` | Your OpenAI-compatible endpoint (DeepSeek/OpenRouter/Ollama) |
| `llm_model` | `''` | Model name for revalidation |
| `sarif` | `false` | Legacy engine flag: the current build does not emit SARIF (see `upload_sarif`) |
| `upload_sarif` | `false` | Build SARIF from the JSON report and upload it to GitHub Code Scanning (needs `permissions: security-events: write`) |
| `baseline` | `''` | Path to a committed baseline of accepted findings; the gate and the PR comment count only new ones |
| `baseline_write` | `false` | Write current findings into `baseline` (first run on a legacy repository) |
| `reachability` | `false` | Downgrade findings in unreachable files (import graph) |

**Outputs:** `score` (0–100), `grade` (A+ … F), `new_findings` (after the baseline filter).

#### Baseline: the gate fails only on new findings

On a legacy repository the "fail on CRITICAL" gate trips on a hundred old findings on day
one — and gets switched off. A baseline freezes the accepted state: the report, the score
and `fail_on_critical` only see new findings.

```yaml
permissions:
  contents: read
  security-events: write   # only with upload_sarif: true

steps:
  - uses: poliakarmai/gsc@<commit-sha>
    with:
      baseline: .gsc-baseline.json
      upload_sarif: true
```

The first run uses `baseline_write: true` — `.gsc-baseline.json` is created and committed to
the repository; after that the flag is dropped. The finding key is
`rule_id + file + title`, without the line number: moving code does not make known findings
"new".

> The PR comment counts findings **by location** (`file:line`), not by detector hits: one
> secret caught by four rules is one row listing the rules, not four. `Total` in the table
> always equals the sum of the categories.

LLM revalidation runs on your key (BYO-LLM):
```yaml
- uses: poliakarmai/gsc@v1
  with:
    llm_api_key: ${{ secrets.DEEPSEEK_API_KEY }}   # DeepSeek / OpenRouter / GMI / Ollama
```
Without a key — a fast regex-only scan (it finds vulnerabilities; confirmed verdicts need a key).

#### Locally: CLI or Docker

```bash
gsc scan . --ci --json          # JSON findings on stdout
gsc scan . --fail-on-blocking   # exit 1 on CRITICAL/HIGH — a gate for pre-commit / CI
```

```bash
# the same engine without installing anything
docker run --rm -v "$PWD:/repo:ro" ghcr.io/poliakarmai/gsc-scanner:v1 scan /repo --ci --json
```

`scan` is one entry point; `pof` (Proof-of-Fix), `verify-fix`, `report`, `--compliance …`
and the other ~80 subcommands are in `gsc --help`.

### What it does

| Layer | Capabilities |
|---|---|
| **SAST** | 75 detectors (71 rules + 4 engines) across SAST · SCA · Secrets · IaC, YAML rule DSL, LLM triage with confidence scoring |
| **Proof** | PoC auto-generation — a working exploit per finding *(CLI `--with-poc`, MCP `get_poc`/`verify_finding`)* |
| **Fix** | Proof-of-Fix — the patch is verified by re-running the exploit in a sandbox; self-healing CI (auto-PR) *(CLI, explicit flag required)* |
| **Prioritisation** | EPSS + CISA KEV + ExploitDB (not raw CVSS), FSTEC BDU |
| **Recon** | passive reconnaissance: subdomain / tech / DNS / HTTP |
| **Supply chain** | SBOM (CycloneDX / SPDX) + VEX |
| **Compliance** | mapping findings to GOST R 56939-2024, PCI DSS 4.0, SOC2, ISO 27001, CWE, OWASP — a report for FSTEC / CII / audits |
| **Intelligence** | security archaeology, predictive forecasting, NL-policy, federated self-learning |

> **What is available where.** Engine capabilities are not Action/MCP capabilities:
>
> | Capability | Action | MCP | CLI / engine image |
> |---|---|---|---|
> | Scan (SAST/SCA/Secrets/IaC) | ✅ | ✅ | ✅ |
> | PoC auto-generation | — | ✅ (`get_poc`, `verify_finding`) | ✅ (`--with-poc`) |
> | Proof-of-Fix | — | ✅ (`verify_fix`) | ✅ (`pof generate`) |
> | Self-healing CI (auto-PR) | — | — | ✅ (`--create-pr`, human approval) |
>
> MCP deliberately has **no** destructive actions (auto-patch/PR) — they stay in the
> CLI/human loop. `verify_finding` re-runs a PoC in a sandbox, so by side effects it is not
> strictly read-only.

#### What is already inside (code, not a plan)

Engine sources are not published in the public repo (closed image, BSL 1.1) — the "Where"
column names the module, not a path in this repository.

| Mechanism | Where | What it does |
|---|---|---|
| **Mutation re-attack PoF** | engine: PoC mutator → Proof-of-Fix | after a fix the PoC is re-run in mutated forms (url-encode, double-encode, HTML entities, case-swap, tab/space) — catches "the symptom was patched, not the cause". Deterministic, no LLM |
| **Positive control + taint-recheck** | engine: PoF sandbox + taint-recheck tests | the PoC must fire on the vulnerable variant and stay silent on the fixed one |
| **OS isolation for hostile PoCs** | engine: `_isolation_backend()` | docker/podman (`--network none`, read-only, cap-drop, non-root) on the host, **bubblewrap inside the image** (`--unshare-all`: mount/pid/net/user/ipc/uts, `--clearenv`, read-only system trees, writable workspace only, `--die-with-parent`) — no Docker daemon or socket passthrough needed. The isolation level (`docker` / `podman` / `bwrap`) is returned in every result and in the `verify_finding` response (`isolation`); without OS isolation the engine fails closed and answers `unavailable` instead of "not reproducible" |
| **Quick mode without LLM** | CLI: `gsc external-scan --scan-mode quick` | regex-only: findings without LLM verdicts, 0 tokens |

### 🎯 Our differentiator: BYO-LLM — our engine, your judge

GSC is an **engine + detectors + PoC**, not another wrapper around an LLM.

- **From GSC:** 75 detectors, V3 scoring, FP filter, PoC/PoF, self-learning — closed IP in a Docker image.
- **From you:** an LLM key (any OpenAI-compatible one — DeepSeek/OpenRouter/GMI/local Ollama).

Why that pays off for you:
- **No spend on someone else's tokens** — revalidation runs on your key.
- **No provider lock-in** — even a free local Ollama.
- **You pay for detectors and logic**; tokens are not billed by us — LLM calls go to your own provider.

### 🧠 Second pillar: self-learning — detectors update themselves, nightly

Besides BYO-LLM, GSC has a **closed learning loop with no LLM** (0 tokens, deterministic):

```
scan → auto-label findings against the calibration network (21 projects: 9 clean + 12 vuln)
     → auto-deactivate noisy patterns (<30% TP)
     → top up ground truth from security feeds
     → federated feedback (private: only {tenant_hash, rule_id, tp, fp} + DP noise)
```

Detectors learn from **real customer findings** through the federated loop — exactly what
mainstream vendors avoid on purpose (drift risk). GSC sidesteps it with conservative
self-learning: labelling against a fixed network plus discrete deactivations, no weight
rewriting — daily update speed without catastrophic drift.

| Vendor | How rules are updated | Self-learning |
|---|---|---|
| Semgrep | manually (`semgrep-rules`) | ❌ |
| GitHub CodeQL | manually (Security Lab) | ❌ |
| Snyk Code | offline ML, "never customer data" | ❌ |
| SonarQube | manually (SonarSource) | ❌ |
| **GSC** | **daily · 0-LLM · federated** | ✅ |

**Nobody closes the learning loop in production — GSC closes that gap.**
Details and the evidence base (vendor docs + research papers) →
[SELF_LEARNING.md](SELF_LEARNING.md).

> **Honest framing.** GSC does not replace Semgrep/CodeQL: they have broader language
> coverage and more mature rules. GSC does what they don't — proves a finding with a PoC,
> verifies a fix by re-running the exploit, learns from TP/FP. The working setup is both:
> a mature scanner for breadth + GSC to close specific findings.

### 🔌 Integrations

#### MCP — connect GSC to Claude Code / Cursor / Codex

The engine exposes 10 tools over MCP (read-only towards the repository — it does not patch
and does not open PRs; `verify_finding` executes a PoC in a bubblewrap sandbox inside the
image — see the boundaries below): `scan_repo`, `scan_diff`, `list_findings`, `get_finding`,
`get_poc`, `verify_finding`, `verify_findings`, `verify_fix`, `doctor`, `list_detectors`.
The server is already inside the image — `.mcp.json` at the project root (Claude Code):

```json
{
  "mcpServers": {
    "gsc": {
      "command": "docker",
      "args": ["run", "--rm", "-i",
               "--security-opt", "seccomp=unconfined",
               "--security-opt", "apparmor=unconfined",
               "-v", "${PWD}:/repo:ro",
               "-v", "gsc-state:/app/.hermes/state",
               "-e", "GSC_ALLOWED_ROOTS=/repo",
               "ghcr.io/poliakarmai/gsc-scanner:v1", "mcp"]
    }
  }
}
```

Cursor and most other MCP clients use the same shape (`command` + `args`).
Transport is `stdio` by default; everything non-protocol goes to stderr.

**Strix** is the exception: its own config format, `~/.strix/mcp-servers.json`
(an array of servers, not an `mcpServers` object):

```json
[
  {
    "name": "gsc",
    "transport": "stdio",
    "command": "docker",
    "args": ["run", "--rm", "-i",
             "--security-opt", "seccomp=unconfined",
             "--security-opt", "apparmor=unconfined",
             "-v", "/path/to/your/repo:/repo:ro",
             "-v", "gsc-state:/app/.hermes/state",
             "-e", "GSC_ALLOWED_ROOTS=/repo",
             "ghcr.io/poliakarmai/gsc-scanner:v1", "mcp"],
    "notes": "GSC SAST: deterministic detectors + PoC verification in a confined sandbox"
  }
]
```

Three differences from the Claude Code shape — checked against Strix sources
(`tools/mcp/config.py`):

- Strix launches the server as a subprocess **without a shell** → `${PWD}` is not expanded;
  the repository path in `-v` must be absolute (their own docs do the same).
- The `env` field in the Strix config is the environment of the docker CLI, not of the
  container; pass `GSC_ALLOWED_ROOTS` through `-e` in `args`.
- The server description is the `notes` field (not `description`); `allowed_tools` is a list
  of tool names or `null` (omitted = all 10 tools), not `true`.

LLM stages (including LLM-PoC and threat-model) run in the container only with a key: add
`-e DEEPSEEK_API_KEY=***` — without it, regex-only mode (see the boundaries below).

> ⚠️ **Commands from third-party catalogs.** MCP server catalogs (getmcpindex,
> clauderules, Agent Atlas, AI-Powered, Claude Code Agents and others) import the registry
> entry and often drop the `mcp` argument. In the `:v1` image since 2026-12-07 the command is
> `CMD ["mcp"]`, so such a command still starts the server; in older images pinned by digest,
> without `mcp` it prints `usage: gsc ...` and exits. The canonical command always ends in `mcp`.

HTTP (shared server, token required — fail-closed):

```bash
IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:<digest>
docker run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -p 127.0.0.1:8001:8001 \
  -v /data/targets:/data:ro -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN=<random-token> -e GSC_ALLOWED_ROOTS=/data \
  "$IMAGE" mcp --transport http --host 0.0.0.0 --port 8001
```

> ⚠️ `--host 0.0.0.0` listens on every interface of the container: the port is bound to
> `127.0.0.1` on purpose. If you need external access, put a TLS reverse proxy in front and do
> not publish `-p 8001:8001` to the internet: the endpoint executes PoCs.

> ⚠️ **What the sandbox flags cost.** `--security-opt seccomp=unconfined --security-opt
> apparmor=unconfined` are required for bubblewrap user namespaces, and they do weaken the
> container's default kernel-level profiles. Run the container as a non-root user, add
> `--cap-drop ALL`, and add `--network none` whenever LLM revalidation is off — scanning
> local files needs no egress. The PoC sub-sandbox itself stays confined by bubblewrap.

> ⚠️ **There is an agent on the other end — and the boundaries, honestly:**
>
> - No destructive actions: no auto-patch, no PR — those live in the CLI/human loop.
> - `verify_finding` **executes a PoC inside this image** — via bubblewrap
>   (`--unshare-all`: mount/pid/net/user/ipc/uts, `--clearenv`, read-only system trees,
>   writable workspace only). No Docker daemon needed, `docker.sock` passthrough is not needed
>   and is forbidden (that would hand the host daemon to the PoC — equivalent to root).
>   User namespaces require `--security-opt seccomp=unconfined --security-opt
>   apparmor=unconfined`; without them the tool honestly answers `status: "unavailable"`
>   (the PoC did not run — that is not a verdict about the finding).
>   The response carries `isolation` (`bwrap` / `docker` / `podman`) and `exploit_success`.
> - A PoC is attached to a finding **at scan time**: first a deterministic template
>   (a curl payload per vulnerability class — works in regex-only mode too, without an LLM key
>   and without `confidence`), then an LLM-PoC for findings with `confidence ≥ 0.80`.
>   Templates exist for XSS/SSTI, command injection, SQLi, path traversal, SSRF, IDOR,
>   deserialization, XXE, open redirect; DESTRUCTIVE templates are never attached.
>   If there is no PoC at all, `verify_finding` answers `error_code: "UNAVAILABLE"` with the
>   text "no PoC attached" — and that is **not** "not reproducible" either.
> - `scan_repo` is budget-limited: `GSC_SCAN_TIMEOUT` (default 300 s) for the detector sweep,
>   `GSC_MAX_FILES` (default 50 000) for the inventory. Hit the limit and the response says
>   `status: "partial"`, `truncated: true` plus the list of detectors that did not run. Few
>   findings there does **not** mean "clean"; such a scan is not saved to the DB.
> - `GSC_ALLOWED_ROOTS` restricts `scan_repo`/`scan_diff` to mounted paths.
> - `scan_repo` persists findings to the DB (`persisted: true` in the response), so
>   `list_findings` and `get_finding` see them immediately. `get_finding` answers from the DB
>   (`source: "database"`) without rescanning; ~30–60 s only when the DB has no record and it
>   rebuilds the scan.
> - A **writable** volume on `/app/.hermes/state` is required — the SQLite store lives there.
>   The directory already exists in the image and is owned by uid/gid 999, so
>   `-v gsc-state:/app/.hermes/state` works out of the box. A `chown` ritual is needed only for
>   volumes created before v1.4.1 (there the directory is root-owned):
>   `docker run --rm -v gsc-state:/s --user 0 <image> chown -R 999:999 /s`, or simply
>   `docker volume rm gsc-state` and create it again. Without that, `scan_repo` returns
>   `persisted: false` (the scan works, the DB does not), and `--read-only` is not viable at all.
> - Without `llm_api_key`/`DEEPSEEK_API_KEY` only the regex detectors run.

#### ARTEX — autonomous pentest platform

[ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0, self-hosted LLM pentesting platform)
ships a built-in `gsc-sast` skill ([BaaRai/ARTEX#1004](https://github.com/BaaRai/ARTEX/pull/1004),
merged): its agents call GSC over MCP, so code-level findings (SAST/SCA/secrets with PoC
verification) land in the same attack path as the external surface from recon and DAST.

Setup is the HTTP transport above plus a server registration in ARTEX:

- pin the image by digest (never `:latest`), keep
  `--security-opt seccomp=unconfined --security-opt apparmor=unconfined`,
  otherwise `verify_finding` answers `unavailable`;
- set `GSC_MCP_TOKEN` (fail-closed) and `GSC_ALLOWED_ROOTS` to the mounted target tree;
- bind `127.0.0.1:8001` when both services run on one host — the token travels over plain
  HTTP and the endpoint executes PoCs;
- in the ARTEX console: System → MCP → Add Server, transport `http (remote)`, URL
  `http://127.0.0.1:8001/mcp`, headers `Authorization: Bearer <token>`.

Pinned digests, sandbox flags and the `GSC_ALLOWED_ROOTS` policy are documented upstream in
`skills/gsc-sast/SKILL.md` of the ARTEX repository.

#### Paperclip — "hire GSC as your security engineer"

[Paperclip](https://github.com/paperclipai/paperclip) (107K★, open-source AI-agent
orchestrator) connects GSC through the MCP Tool Gateway — any hired agent (Claude Code /
Codex / Hermes) gets the GSC tools and the "Security Engineer" role.

> 📦 The integration goes through the MCP server of the image (see the MCP section above).
> The guide and the `gsc-security-review` skill ship with commercial access (repository
> `gsc-core`, `docs/integrations/paperclip/`) — they are not in the public repo.
- **Transport:** `local_stdio` (subprocess) or `mcp_remote` (HTTP)

Connecting takes minutes: register a `ToolStdioCommandTemplate`, create a gateway — and GSC
scans the repositories of your Paperclip company.

### Telemetry

On scan start the engine sends one anonymous ping (engine version only — no repository name,
paths, code or findings) to a public counter: GitHub Marketplace does not expose
install/usage counts, and adoption is worth measuring. Opt out with `GSC_TELEMETRY=off`.
The ping is fire-and-forget: it never blocks or fails the scan.

### License and access

**This repository (GitHub Action, documentation, marketing) is Apache License 2.0.** Use the
Action in your repositories freely.

The GSC engine (detectors, PoC/PoF, calibration network, LLM layer) ships separately as a
closed Docker image `ghcr.io/poliakarmai/gsc-scanner` under **Business Source License 1.1
(BSL 1.1)**:

- **Free use** — including scanning your own repositories in production — is always permitted.
- **A commercial SaaS/SAST service** for third parties competing with GSC requires a
  commercial license (after NDA).
- **Change Date 2030-08-06** → the engine converts to Apache 2.0 automatically.

For a demo, a pilot or a purchase — contact the author.

**Contributing and security:** [CONTRIBUTING.md](CONTRIBUTING.md) (PRs welcome) ·
[SECURITY.md](SECURITY.md) — a private channel for vulnerabilities, not a public issue.

© 2026 Алексей Поляков.

---

## Русский

**GSC — самообучающаяся AppSec-платформа, которая доказывает эксплойты, верифицирует фиксы и лечит CI.**

```
detect → prove → fix → verify → heal → learn
```

```console
$ gsc scan . --ci --json
[{"rule_id": "GS001", "severity": "CRITICAL", "title": "Hardcoded API key",
  "file_path": "app.py", "line": 1, "fix_suggestion": "Move this value to an env var"}]
```

Большинство сканеров сообщают о совпадениях. GSC их **доказывает**: находку можно
превратить в рабочий proof-of-concept, проверить в песочнице, исправить и перепроверить,
перезапустив тот же эксплойт. Шаблоны покрывают классы, перечисленные в разделе MCP;
для находок вне их PoC генерируется LLM только при наличии ключа.

**Чем отличается:**

- **75 детекторов** (71 правило + 4 движка) в SAST, SCA, secrets и IaC — плюс YAML rule DSL.
- **Автогенерация PoC** с гейтом безопасной эксплуатации: находка идёт с готовым шаблоном эксплойта, а не с номером строки.
- **Proof-of-Fix** — патч принимается только после того, как эксплойт перестаёт срабатывать в песочнице.
- **Self-learning** — детекторы переоцениваются каждую ночь на калибровочной сети; шумные паттерны деактивируются при TP <30%. Federated-обратная связь privacy-first (`{tenant_hash, rule_id, tp, fp}` + DP-шум).
- **Приоритизация по эксплуатируемости, а не по CVSS** — EPSS + CISA KEV + ExploitDB.
- **BYO-LLM** — движок, детекторы и логика PoC наши; LLM-ревалидация идёт на *вашем* ключе (любой OpenAI-совместимый эндпоинт, включая локальный Ollama). Нет ключа — быстрый regex-only режим.

**Для кого:** платформенные и DevSecOps-команды, которым нужно, чтобы находка была
*доказана* до блокировки PR; AppSec-инженеры, которые разбирают шум регулярных выражений;
AI-кодинг-агенты, которым нужен сканер через MCP.

**Как использовать:** GitHub Action (см. ниже), **CLI / Docker-образ** или **MCP-сервер**
для AI-кодинг-агентов — десять инструментов (`scan_repo`, `scan_diff`, `list_findings`,
`get_finding`, `get_poc`, `verify_finding`, `verify_findings`, `verify_fix`, `doctor`,
`list_detectors`) по stdio или HTTP. По отношению к репозиторию — read-only: не патчит,
не делает PR, не пишет в рабочее дерево. (`verify_finding` исполняет PoC — границы
описаны в разделе MCP.)

**Проверено на реальном коде:** [HALL_OF_FAME.md](HALL_OF_FAME.md) ·
первый публичный разбор: [CASE_STUDY_CYBERBRO.md](CASE_STUDY_CYBERBRO.md)

### Замер на 100 реальных GitHub-проектах

Тот же фиксированный корпус пересканируется после каждого изменения детекторов — 100
реальных репозиториев (90 чистых + 10 известных уязвимых), закреплённых по конкретным
коммитам, **regex-only, без LLM-ключа**. Одни и те же проекты в каждом прогоне, поэтому
дельта — это фикс, а не новый датасет.

| | 2026-08-21 (базовая линия) | 2026-08-28 (после FP-фиксов) |
|---|---|---|
| Находок | 64 831 | 41 127 |
| CRITICAL | 4 302 | 414 |
| HIGH | 37 246 | 2 187 |
| Известно уязвимых проектов найдено | 8 / 10 | **10 / 10** |
| Чистых проектов хотя бы с одним ложным CRITICAL | 48 / 90 | 41 / 90 |

Точность CRITICAL на размеченной проверке 434 находок: **~4–5% на базовой линии → 31,1%**
(TP = 135, FP = 299, 2026-08-26). Это всё ещё шумно. Оставшаяся масса ложных срабатываний
сидит в GS001 (secrets), GS005 (SQLi), GS020 (XSS) и GS037 (path traversal) и снимается
правило за правилом — мы публикуем цифры, которые есть, а не те, которые хотелось бы.

*Про методологию:* корпус, подсчёт severity и агрегация по правилам — наши; движок
поставляется закрытым образом, поэтому воспроизвести замер — значит прогнать
`gsc scan --ci --json` по тем же закреплённым проектам и агрегировать так же. Никакого
сравнения «в чистую комнату» с другими вендорами не подразумевается.

**Лицензия:** этот репозиторий (Action, документация, маркетинг) — **Apache-2.0**. Движок
поставляется закрытым Docker-образом `ghcr.io/poliakarmai/gsc-scanner` под **BSL 1.1**
(сканировать свои репозитории — свободно; конкурирующий SaaS требует коммерческой лицензии;
на Apache-2.0 переходит 2030-08-06).

### Разбор: XSS в OSINT-платформе с 698★ (звёзды на 2026-10-26)

Первый публичный пруф — [`stanfrbd/cyberbro`](https://github.com/stanfrbd/cyberbro) (46 677 строк, 281 файл):

| | |
|---|---|
| Находка | **CWE-79** XSS через подсветку поиска — `static/history.js:50`, `p.innerHTML = p.title.replace(...)` |
| Severity | MEDIUM (CVSS 5.4) — reflected XSS без аутентификации |
| Детектор | **GS020** (`gs020_xss_injection`) |
| Фикс | 9 строк, 1 файл — перезапуск эксплойта в песочнице подтверждает, что больше не срабатывает |

Полный разбор → [CASE_STUDY_CYBERBRO.md](CASE_STUDY_CYBERBRO.md) ·
другие находки в продакшн-OSS → [HALL_OF_FAME.md](HALL_OF_FAME.md)

### 🚀 Быстрый старт — GitHub Action

Проверьте свой репозиторий за 30 секунд. Добавьте файл `.github/workflows/gsc.yml`:

```yaml
name: GSC Audit
on:
  pull_request:
    branches: [main, master]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: poliakarmai/gsc@v1   # для воспроизводимости — pin на commit SHA
        with:
          fail_on_critical: false   # true = блокировать merge при CRITICAL
```

Откройте pull request — GSC отсканирует код, пришлёт комментарий с находками
(CRITICAL / HIGH) и поставит оценку безопасности. Ядро поставляется как
закрытый Docker-образ `ghcr.io/poliakarmai/gsc-scanner` — исходный код движка
не публикуется.

> **Воспроизводимость.** `@v1` и тег образа — плавающие ссылки: результат может
> измениться без изменения вашего workflow. Для аудита/CI фиксируйте
> `poliakarmai/gsc@<commit-sha>` и образ по digest
> (`ghcr.io/poliakarmai/gsc-scanner@sha256:<digest>`).

**Входные параметры:**

| Вход | По умолчанию | Что делает |
| --- | --- | --- |
| `path` | `.` | Что сканировать (корень репозитория) |
| `deep_scan` | `true` | Глубокий скан (Echelon 4, медленнее) |
| `fail_on_critical` | `false` | `true` — упасть при CRITICAL |
| `fail_on_score` | `0` | Упасть, если score ниже порога. `0` = выключено, диапазон 1–100 |
| `max_findings_to_comment` | `10` | Сколько строк показывать в комментарии на каждую секцию |
| `llm_api_key` | `''` | BYO-LLM ключ для ревалидации (без него — regex-only) |
| `llm_base_url` | `''` | Свой OpenAI-совместимый эндпоинт (DeepSeek/OpenRouter/Ollama) |
| `llm_model` | `''` | Имя модели для ревалидации |
| `sarif` | `false` | Устаревший флаг движка: в текущей сборке SARIF не отдаёт (см. `upload_sarif`) |
| `upload_sarif` | `false` | Сгенерировать SARIF из JSON-отчёта и загрузить в GitHub Code Scanning (нужно `permissions: security-events: write`) |
| `baseline` | `''` | Путь к закоммиченному baseline принятых находок; гейт и PR-комментарий считают только новые |
| `baseline_write` | `false` | Записать текущие находки в `baseline` (первый прогон на легаси-репозитории) |
| `reachability` | `false` | Понизить находки в недостижимых файлах (import-graph) |

**Выходы:** `score` (0–100), `grade` (A+ … F), `new_findings` (после baseline-фильтра).

#### Baseline: гейт падает только на новом

На легаси-репозитории гейт «упади при CRITICAL» срабатывает на сотне старых находок в первый же день — и его отключают. Baseline фиксирует принятое состояние: в отчёт, score и `fail_on_critical` идут только новые находки.

```yaml
permissions:
  contents: read
  security-events: write   # только если upload_sarif: true

steps:
  - uses: poliakarmai/gsc@<commit-sha>
    with:
      baseline: .gsc-baseline.json
      upload_sarif: true
```

Первый прогон делается с `baseline_write: true` — `.gsc-baseline.json` создаётся и коммитится в репозиторий; дальше флаг убирают. Ключ находки — `rule_id + файл + заголовок`, без номера строки: сдвиг кода не делает известные находки «новыми».

> Комментарий в PR считает находки **по локациям** (`file:line`), а не по
> срабатываниям детекторов: один секрет, пойманный четырьмя правилами, — это
> одна строка с перечислением правил, а не четыре. `Total` в таблице всегда
> равен сумме категорий.

LLM-ревалидация — на вашем ключе (BYO-LLM):
```yaml
- uses: poliakarmai/gsc@v1
  with:
    llm_api_key: ${{ secrets.DEEPSEEK_API_KEY }}   # DeepSeek / OpenRouter / GMI / Ollama
```
Без ключа — быстрый regex-only скан (уязвимости находит; confirmed-вердикты — с ключом).

#### Локально: CLI или Docker

```bash
gsc scan . --ci --json          # JSON-находки в stdout
gsc scan . --fail-on-blocking   # exit 1 при CRITICAL/HIGH — гейт для pre-commit / CI
```

```bash
# тот же движок без установки
docker run --rm -v "$PWD:/repo:ro" ghcr.io/poliakarmai/gsc-scanner:v1 scan /repo --ci --json
```

`scan` — точка входа; `pof` (Proof-of-Fix), `verify-fix`, `report`, `--compliance …`
и остальные ≈80 подкоманд — в `gsc --help`.

### Что умеет

| Слой | Возможности |
|---|---|
| **SAST** | 75 детекторов (71 правило + 4 движка) в SAST · SCA · Secrets · IaC, YAML rule DSL, LLM-триаж с confidence scoring |
| **Доказательство** | PoC auto-generation — рабочий эксплойт для находки *(CLI `--with-poc`, MCP `get_poc`/`verify_finding`)* |
| **Исправление** | Proof-of-Fix — патч верифицируется перезапуском эксплойта в sandbox; self-healing CI (авто-PR) *(CLI, требует явного флага)* |
| **Приоритизация** | EPSS + CISA KEV + ExploitDB (не сырой CVSS), БДУ ФСТЭК |
| **Recon** | passive reconnaissance: subdomain / tech / DNS / HTTP |
| **Supply chain** | SBOM (CycloneDX / SPDX) + VEX |
| **Compliance** | маппинг находок на ГОСТ Р 56939-2024, PCI DSS 4.0, SOC2, ISO 27001, CWE, OWASP — отчёт для ФСТЭК / КИИ / аудита |
| **Интеллект** | security archaeology, predictive forecasting, NL-policy, federated self-learning |

> **Где что доступно.** Возможности движка не равны возможностям Action/MCP:
>
> | Возможность | Action | MCP | CLI / engine image |
> |---|---|---|---|
> | Скан (SAST/SCA/Secrets/IaC) | ✅ | ✅ | ✅ |
> | PoC auto-generation | — | ✅ (`get_poc`, `verify_finding`) | ✅ (`--with-poc`) |
> | Proof-of-Fix | — | ✅ (`verify_fix`) | ✅ (`pof generate`) |
> | Self-healing CI (авто-PR) | — | — | ✅ (`--create-pr`, human-approval) |
>
> В MCP **нет** деструктивных действий (auto-patch/PR) — осознанно, они остаются
> в CLI/human-лупе. `verify_finding` перезапускает PoC в sandbox, то есть по
> побочным эффектам это не «чисто read-only».

#### Что уже внутри (код, а не план)

Исходники движка в публичном репо не публикуются (закрытый образ, BSL 1.1) — колонка «Где» называет модуль, а не путь в этом репозитории.

| Механика | Где | Что делает |
|---|---|---|
| **Мутационный re-attack PoF** | движок: PoC-мутатор → Proof-of-Fix | после фикса PoC перезапускается в мутированных формах (url-encode, double-encode, HTML-entities, case-swap, tab/space) — ловит «закрыли симптом, а не причину». Детерминированно, без LLM |
| **Positive control + taint-recheck** | движок: PoF-sandbox + taint-recheck тесты | PoC обязан срабатывать на уязвимом варианте и молчать на исправленном |
| **OS-изоляция hostile-PoC** | движок: `_isolation_backend()` | docker/podman (`--network none`, read-only, cap-drop, non-root) на хосте, **bubblewrap внутри образа** (`--unshare-all`: mount/pid/net/user/ipc/uts, `--clearenv`, read-only системные деревья, writable только workspace, `--die-with-parent`) — докер-демон и проброс сокета не нужны. Уровень изоляции (`docker` / `podman` / `bwrap`) возвращается в каждом результате и в ответе `verify_finding` (`isolation`); без OS-изоляции движок fail-closed и отвечает `unavailable`, а не «не воспроизводится» |
| **Quick-режим без LLM** | CLI: `gsc external-scan --scan-mode quick` | regex-only: находки без LLM-вердиктов, 0 токенов |

### 🎯 Ключевое отличие: BYO-LLM — движок наш, судья — ваш

GSC — это **движок + детекторы + PoC**, а не очередная обёртка над LLM.

- **От GSC:** 75 детекторов, V3-scoring, FP-фильтр, PoC/PoF, self-learning — закрытый IP в Docker-образе.
- **От вас:** LLM-ключ (любой OpenAI-совместимый — DeepSeek/OpenRouter/GMI/локальный Ollama).

Почему это выгодно вам:
- **Ноль расходов на чужие токены** — ревалидация на вашем ключе.
- **Никакой привязки к провайдеру** — вплоть до бесплатного локального Ollama.
- **Вы платите за детекторы и логику**; за токены мы счёт не выставляем — LLM-вызовы оплачиваются вашему провайдеру.

### 🧠 Второй столп: Self-Learning — детекторы обновляются сами, каждую ночь

Помимо BYO-LLM у GSC есть **замкнутый контур обучения без LLM** (0 токенов, детерминированный):

```
скан → авто-разметка findings по calibration-сети (21 проект: 9 clean + 12 vuln)
     → авто-деактивация шумных паттернов (<30% TP)
     → пополнение эталонов из security-фидов
     → federated feedback (приватно: только {tenant_hash, rule_id, tp, fp} + DP-шум)
```

Детекторы учатся на **реальных находках клиентов** через federated-контур — то,
чего мейнстрим сознательно избегает (риск дрейфа). GSC обходит это консервативным
self-learning: разметка по фиксированной сети + дискретные деактивации, без
переписывания весов — скорость ежедневного апдейта без катастрофического дрейфа.

| Вендор | Как обновляет правила | Self-learning |
|---|---|---|
| Semgrep | вручную (`semgrep-rules`) | ❌ |
| GitHub CodeQL | вручную (Security Lab) | ❌ |
| Snyk Code | офлайн-ML, «never customer data» | ❌ |
| SonarQube | вручную (SonarSource) | ❌ |
| **GSC** | **ежедневно · 0-LLM · federated** | ✅ |

**Никто не замыкает петлю обучения в продакшене — GSC закрывает этот зазор.**
Подробно, с пруф-базой (доки вендоров + research-статьи) →
[SELF_LEARNING.md](SELF_LEARNING.md).

> **Без прикрас.** GSC не заменяет Semgrep/CodeQL: у них шире покрытие языков и
> зрелее правила. GSC закрывает то, чего они не делают — доказывает находку PoC,
> верифицирует фикс перезапуском эксплойта, учится на TP/FP. Рабочая схема — вместе:
> зрелый сканер на массовый охват + GSC на закрытие конкретных находок.

### 🔌 Интеграции

#### MCP — подключи GSC к Claude Code / Cursor / Codex

Движок отдаёт 10 инструментов по MCP (read-only по отношению к репозиторию — не патчит
и не делает PR; `verify_finding` исполняет PoC в bubblewrap-песочнице внутри образа — см. границы ниже): `scan_repo`,
`scan_diff`, `list_findings`, `get_finding`, `get_poc`, `verify_finding`, `verify_findings`,
`verify_fix`, `doctor`, `list_detectors`.
Сервер уже внутри образа — `.mcp.json` в корне проекта (Claude Code):

```json
{
  "mcpServers": {
    "gsc": {
      "command": "docker",
      "args": ["run", "--rm", "-i",
               "--security-opt", "seccomp=unconfined",
               "--security-opt", "apparmor=unconfined",
               "-v", "${PWD}:/repo:ro",
               "-v", "gsc-state:/app/.hermes/state",
               "-e", "GSC_ALLOWED_ROOTS=/repo",
               "ghcr.io/poliakarmai/gsc-scanner:v1", "mcp"]
    }
  }
}
```

Cursor и большинство других MCP-клиентов — та же форма (`command` + `args`).
По умолчанию транспорт `stdio`; всё не-протокольное идёт в stderr.

**Strix** — исключение: свой формат конфига, `~/.strix/mcp-servers.json`
(массив серверов, не объект `mcpServers`):

```json
[
  {
    "name": "gsc",
    "transport": "stdio",
    "command": "docker",
    "args": ["run", "--rm", "-i",
             "--security-opt", "seccomp=unconfined",
             "--security-opt", "apparmor=unconfined",
             "-v", "/path/to/your/repo:/repo:ro",
             "-v", "gsc-state:/app/.hermes/state",
             "-e", "GSC_ALLOWED_ROOTS=/repo",
             "ghcr.io/poliakarmai/gsc-scanner:v1", "mcp"],
    "notes": "GSC SAST: deterministic detectors + PoC verification in a confined sandbox"
  }
]
```

Три отличия от Claude Code-формы — проверены по исходникам Strix (`tools/mcp/config.py`):

- Strix запускает сервер как подпроцесс **без shell** → `${PWD}` не раскрывается;
  путь к репозиторию в `-v` — абсолютный (так же делает и их документация).
- Поле `env` в конфиге Strix — окружение самого docker-CLI, не контейнера;
  `GSC_ALLOWED_ROOTS` передаётся через `-e` в `args`.
- Описание сервера — поле `notes` (не `description`); `allowed_tools` — список
  имён тулов или `null` (опущено = все 10 тулов), не `true`.

LLM-стадии (включая LLM-PoC и threat-model) в контейнере работают только с
ключом: добавьте `-e DEEPSEEK_API_KEY=***` — без него regex-only режим (см. границы ниже).

> ⚠️ **Команды из сторонних каталогов.** Каталоги MCP-серверов (getmcpindex,
> clauderules, Agent Atlas, AI-Powered, Claude Code Agents и др.) импортируют
> запись из реестра и часто теряют аргумент `mcp`. В образе `:v1` с 07.12.2026
> стоит `CMD ["mcp"]`, поэтому такая команда тоже поднимает сервер; в старых
> образах, запиненных по digest, без `mcp` печатается `usage: gsc ...` и процесс
> выходит. Каноническая команда всегда заканчивается на `mcp`.

HTTP (общий сервер, токен обязателен — fail-closed):

```bash
IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:<digest>
docker run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -p 127.0.0.1:8001:8001 \
  -v /data/targets:/data:ro -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN=<random-token> -e GSC_ALLOWED_ROOTS=/data \
  "$IMAGE" mcp --transport http --host 0.0.0.0 --port 8001
```

> ⚠️ `--host 0.0.0.0` слушает все интерфейсы контейнера: порт привязан к `127.0.0.1` намеренно.
> Нужен доступ извне — ставьте перед сервером reverse-proxy с TLS, не публикуйте `-p 8001:8001`
> в интернет: эндпоинт исполняет PoC.

> ⚠️ **Чем платим за флаги песочницы.** `--security-opt seccomp=unconfined --security-opt
> apparmor=unconfined` нужны для user-namespace bubblewrap и при этом ослабляют штатные
> seccomp/AppArmor профили контейнера. Запускайте контейнер не от root, добавьте
> `--cap-drop ALL`, а при выключенной LLM-ревалидации — `--network none`: скану локальных
> файлов сеть не нужна. Сам PoC-субсэндбокс всё равно ограничен bubblewrap.

> ⚠️ **На том конце — агент, и честно о границах:**
>
> - Деструктивных действий нет: ни auto-patch, ни PR — они в CLI/human-лупе.
> - `verify_finding` **исполняет PoC в этом образе** — через bubblewrap
>   (`--unshare-all`: mount/pid/net/user/ipc/uts, `--clearenv`, read-only системные
>   деревья, writable только workspace). Докер-демон не нужен, проброс `docker.sock`
>   не нужен и запрещён (это выдача PoC хостового демона, эквивалент root).
>   Для user-namespace контейнеру нужны `--security-opt seccomp=unconfined
>   --security-opt apparmor=unconfined`; без них тул честно отвечает
>   `status: "unavailable"` (PoC не запускался — это не вердикт о находке).
>   В ответе есть `isolation` (`bwrap` / `docker` / `podman`) и `exploit_success`.
> - PoC прикрепляется к находке **при скане**: сначала детерминированный шаблон
>   (curl-payload под класс уязвимости — работает и в regex-only режиме, без
>   LLM-ключа и без `confidence`), затем LLM-PoC для находок с `confidence ≥ 0.80`.
>   Шаблоны есть под XSS/SSTI, command injection, SQLi, path traversal, SSRF, IDOR,
>   deserialization, XXE, open redirect; DESTRUCTIVE-шаблоны не прикрепляются никогда.
>   Если PoC нет вообще — `verify_finding` отвечает `error_code: "UNAVAILABLE"` с
>   текстом «no PoC attached», и это тоже **не** «не воспроизводится».
> - `scan_repo` ограничен бюджетом: `GSC_SCAN_TIMEOUT` (default 300 с) на свип
>   детекторов, `GSC_MAX_FILES` (default 50 000) на инвентарь. Упёрлись в лимит —
>   в ответе `status: "partial"`, `truncated: true` и список детекторов, которые
>   не запускались. Мало находок там **не значит** «чисто»; такой скан в БД не
>   сохраняется.
> - `GSC_ALLOWED_ROOTS` ограничивает `scan_repo`/`scan_diff` смонтированными путями.
> - `scan_repo` сохраняет находки в БД (`persisted: true` в ответе), поэтому
>   `list_findings` и `get_finding` их видят сразу. `get_finding` отвечает из БД
>   (`source: "database"`), без пересканирования; ~30–60 с — только если ключа
>   в БД нет и он пересобирает скан.
> - Нужен **writable** volume на `/app/.hermes/state` — там SQLite. Каталог уже есть в
>   образе и принадлежит uid/gid 999, поэтому `-v gsc-state:/app/.hermes/state` работает
>   сразу. Ритуал `chown` нужен только для томов, созданных до v1.4.1 (там каталог от root):
>   `docker run --rm -v gsc-state:/s --user 0 <image> chown -R 999:999 /s`, либо просто
>   `docker volume rm gsc-state` и создать заново. Без этого `scan_repo` вернёт
>   `persisted: false` (скан работает, БД — нет), а `--read-only` вообще не годится.
> - Без `llm_api_key`/`DEEPSEEK_API_KEY` работают только regex-детекторы.

#### ARTEX — автономная пентест-платформа

[ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0, self-hosted LLM-платформа пентеста)
поставляет встроенный скилл `gsc-sast` ([BaaRai/ARTEX#1004](https://github.com/BaaRai/ARTEX/pull/1004),
смержен): его агенты вызывают GSC по MCP, поэтому находки уровня кода (SAST/SCA/secrets с
проверкой PoC) попадают в тот же путь атаки, что и внешняя поверхность из recon и DAST.

Подключение — тот же HTTP-транспорт плюс регистрация сервера в ARTEX:

- образ пинить по digest (никогда `:latest`), флаги
  `--security-opt seccomp=unconfined --security-opt apparmor=unconfined` обязательны,
  иначе `verify_finding` отвечает `unavailable`;
- задать `GSC_MCP_TOKEN` (fail-closed) и `GSC_ALLOWED_ROOTS` — смонтированное дерево цели;
- при обоих сервисах на одном хосте биндить `127.0.0.1:8001`: токен идёт по чистому HTTP,
  а эндпоинт исполняет PoC;
- в консоли ARTEX: System → MCP → Add Server, транспорт `http (remote)`, URL
  `http://127.0.0.1:8001/mcp`, заголовок `Authorization: Bearer <token>`.

Запиненные digest'ы, флаги песочницы и политика `GSC_ALLOWED_ROOTS` описаны в
`skills/gsc-sast/SKILL.md` репозитория ARTEX.

#### Paperclip — «найми GSC как сотрудника по безопасности»

[Paperclip](https://github.com/paperclipai/paperclip) (107K★, open-source оркестратор AI-агентов)
подключает GSC через MCP Tool Gateway — любой нанятый агент (Claude Code / Codex / Hermes)
получает GSC-инструменты и роль «Security Engineer».

> 📦 Интеграция идёт через MCP-сервер образа (см. раздел MCP выше). Гайд и skill
> `gsc-security-review` поставляются с коммерческим доступом (репозиторий
> `gsc-core`, `docs/integrations/paperclip/`) — в публичном репо их нет.
- **Транспорт:** `local_stdio` (subprocess) или `mcp_remote` (HTTP)

Подключение за минуты: зарегистрируй `ToolStdioCommandTemplate`, создай gateway — и GSC сканирует репозитории твоей Paperclip-компании.

### Телеметрия

При запуске скана движок отправляет один анонимный пинг (только версия движка — без имени репозитория, путей, кода и находок) на публичный счётчик: GitHub Marketplace не отдаёт счётчик установок/запусков, а измерять адопшен нужно. Отключение: `GSC_TELEMETRY=off`. Пинг fire-and-forget — скан не блокирует и не роняет.

### Лицензия и доступ

**Этот репозиторий (GitHub Action, документация, маркетинг) — Apache License 2.0.** Свободно используйте Action в своих репозиториях.

Движок GSC (детекторы, PoC/PoF, калибровочная сеть, LLM-слой) поставляется отдельно как закрытый Docker-образ `ghcr.io/poliakarmai/gsc-scanner` под **Business Source License 1.1 (BSL 1.1)**:

- **Свободное использование** — включая сканирование собственных репозиториев в production — разрешено всегда.
- **Коммерческий SaaS/SAST-сервис** для третьих лиц, конкурирующий с GSC, — требует коммерческой лицензии (после NDA).
- **Change Date 2030-08-06** → движок автоматически переходит на Apache 2.0.

Для демо, пилота или приобретения — свяжитесь с автором.

**Участие и безопасность:** [CONTRIBUTING.md](CONTRIBUTING.md) (PRs welcome) ·
[SECURITY.md](SECURITY.md) — приватный канал для уязвимостей, не публичный issue.

© 2026 Алексей Поляков.
