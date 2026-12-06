# GSC Detector Precision Brief — self-contained (no repo access required)

> **Goal:** find and fix false-positive (FP) noise in GSC detectors. You must
> return precise, reviewable edits (diff blocks) that reduce FP **without losing
> true positives (recall)**. This brief embeds the full source of every detector,
> the exact `Finding`/`AuditContext` contract, the FP evidence already measured,
> and hard anti-hallucination rules.

---

## 0. What you must deliver

For each noisy detector, produce a self-contained edit proposal with:

- **Which file** and **which pattern/loop** is producing the FP (trace it, don't guess).
- **Before / After** code (exact diff).
- **Rationale** — why the match is NOT a vulnerability.
- **FP-removed** — expected delta on the clean projects (concrete numbers).
- **TP-impact** — proof the real vulnerability cases still match.
- **Verification** — the exact scan command and the expected result.

**You do NOT have repo access.** Everything you need is in this file. If you need
a symbol or file that is not in §3, write `UNKNOWN:<name>` and ask for it — do not
invent it.

---

## 1. Context — precision already measured

Three benchmarks on real projects (`--ci` regex-only). Latest: **Замер 3**
(2026-08-21, 100 real GitHub projects — 90 clean + 10 known-vulnerable).

| Metric | Value |
|---|---|
| Total findings | 64 831 |
| CRITICAL | 4 302 |
| HIGH | 37 246 |
| Recall | 8/10 vulnerable caught |
| Clean projects with CRIT (FP noise) | 48/90 |
| Precision CRITICAL | ~4–5% |

Top CRITICAL generators — all three major FP sources now FIXED (Замер 4, 24.08):

| Rule | CRIT | Diagnosis |
|---|---|---|
| GS008 (eval/exec) | 2 508 → 0 | eval legit in bundlers → **FIXED** (`ba4c2d0` + CRITICAL→HIGH) |
| GS000-LEGACY | 505 → 7 | no-rule_id debt → **FIXED** (remap to quality) |
| GS005 (SQLi) | 4 258 → 29 | f-string/raw-concat → **FIXED** (downgrade all interpolation, `c2cd2a5`) |

**Recall already closed (do NOT re-open):** hardcoded_secret 0/1→1/1,
idor 0/1→1/1, sql_injection 1/3→3/3 (`eec5d42`); legacy attribution GS000-LEGACY
remapped (IP/admin-ID/CIDR → quality, `dd6e6a3`); GS018 payment (lookahead `*100`),
GS014 creds (suppress log/debug) — both in `c2cd2a5`.

**HARD BOUNDARIES (proposed 3× and rejected 3× — do NOT re-propose):**
- Do **NOT** suppress weak passwords `admin`/`admin123`/`root`/`guest`/`test`/`test123`
  (e.g. via `_WEAK_PASSWORD_VALUES`). They are **TP** in calibration: vuln-flask
  (`admin123`), pygoat, `test_regression.py::t14`. Only pure-numeric passwords
  (`isdigit`) and `-----BEGIN` public-key material are safe to suppress.
- Do **NOT** suppress AWS documentation example keys (suffix `...EXAMPLE`) — the
  existing test `test_gs001_hardcoded_secret.py::test_aws_key_still_detected`
  asserts a real AWS access key is still detected as CRITICAL.

**Your job:** hunt the remaining noise. Priority order from the live findings DB
(`sqlite3 ~/.hermes/state/gsc_audit.db`, snapshot 2026-08-24):

| Priority | Rule | Noise | Status / Clue |
|---|---|---|---|
| 1 | GS001 hardcoded secret | 4 920 CRITICAL | PARTIALLY FIXED (numeric passwords, connection-string placeholder, public-key). Left: API-key/token patterns, PAN/IBAN on IDs |
| 2 | GS020 XSS/template | 2 275 HIGH + 68 CRIT | PARTIALLY FIXED (dangerouslySetInnerHTML without taint). Left: reflected/stored without user-input |
| 3 | GS025 AI-provenance | 1 969 HIGH | FIXED (eval_usage→LOW + static eval→suppress). Left: insecure_defaults |
| 4 | GS004 subprocess/shell | 443 CRIT + 704 HIGH | PARTIALLY FIXED (os.system without taint→MEDIUM). Left: shell=True static |

**Critical rule:** a finding that is real code matching an insecure-API name
(e.g. `pickle.loads`, `os.system`, `.execute(`) is **NOT** automatically a
vulnerability. It is only a vulnerability when **user-controlled / untrusted
input** reaches the sink. Regex detectors that match the sink without a taint
source are the #1 FP generator — treat "no taint ⇒ downgrade or suppress" as the
default fix, not "keep the pattern".

---

## 2. Contract (verbatim)

### Finding

```python
class Finding(dict):
    def __init__(self, rule_id, severity="MEDIUM", title="", file_path="",
                 line=0, detail="", fix_suggestion="", references=None,
                 noise_tier="normal", **kwargs):
        sev = kwargs.pop("category", severity)
        line_no = kwargs.pop("line_number", line)
        super().__init__(
            rule_id=rule_id, severity=sev, category=sev, title=title,
            file_path=file_path, line=line_no, line_number=line_no,
            detail=detail, fix_suggestion=fix_suggestion,
            references=references or [], noise_tier=noise_tier or "normal",
            **kwargs)
```

Supported extra keys (via `**kwargs`): `confidence`, `cwe`, `cvss`, `metadata`,
`snippet`, `secret_value`, `pattern_ids`, `finding_key`.

### AuditContext (key fields/methods detectors use)

```python
@dataclass
class AuditContext:
    project: str
    path: Path                       # absolute project root
    files: list[Path]
    file_contents: dict[str, str]
    skipped_detectors: set[str]
    MAX_SCAN_FILE_SIZE: int = 1_000_000
    def get_files(self, extensions=None) -> list[Path]
    def get_source_files(self, extensions=None) -> list[Path]  # excludes tests/non-code
    def read_file(self, filepath: Path) -> str
    def get_disabled_patterns(self, rule_id: str) -> set[str]
    def is_test_file(self, filepath: Path) -> bool
```

Most detectors iterate `ctx.get_source_files(...)` and call `ctx.read_file(fp)`.
A detector returns `list[Finding]`; returning `None` elements is allowed and the
registry filters them out.

---

## 3. Detectors — full embedded source
Each detector is a single module exporting `RULE_ID`, `ECHELON`, `NOISE_TIER`, `description`, and `detect(ctx) -> list[Finding]`.
**The code below is the ONLY source of truth. Do not invent signatures, DB columns, or helper functions not shown here.**
Line numbers are shown as `N|` at the start of each line and match the real source files — cite them as `file:line` in your proposals (no `UNKNOWN` needed).

---

### GS001 — `gs001_hardcoded_secret.py` (echelon 1, noise_tier `normal`, 329 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS001 — Hardcoded secrets in source code.
   7| 
   8| Detects common patterns: API keys, tokens, passwords in string literals.
   9| Inspired by OWASP CVE Lite OA001-orphaned-target pattern.
  10| 
  11| v1.1 — 26.06.2026: new patterns (GitHub, JWT, connection strings),
  12|                   uses AuditContext.get_source_files() for test/non-code filtering.
  13| """
  14| 
  15| import re
  16| from pathlib import Path
  17| 
  18| from . import AuditContext, Finding
  19| 
  20| RULE_ID = "GS001"
  21| ECHELON = 1
  22| 
  23| # ── Patterns ─────────────────────────────────────────────────────────────────
  24| 
  25| _SECRET_PATTERNS: list[tuple[str, str]] = [
  26|     # (regex, label)
  27| 
  28|     # API keys
  29|     (r'(?:api[_-]?key|apikey|API_KEY)\s*[:=]\s*["\'][A-Za-z0-9_\-]{16,}["\']', "Hardcoded API key"),
  30|     (r'(?:access[_-]?key|ACCESS_KEY)\s*[:=]\s*["\'][A-Za-z0-9_\-]{10,}["\']', "Hardcoded access key"),
  31| 
  32|     # Secrets / tokens
  33|     (r'(?:secret(?:[_-]?key)?|jwt[_-]?secret[_-]?key)["\']?\s*\]?\s*[:=]\s*["\'][A-Za-z0-9_\-]{12,}["\']', "Hardcoded secret"),
  34|     (r'(?:token|TOKEN)\s*[:=]\s*["\'][A-Za-z0-9_\-]{16,}["\']', "Hardcoded token"),
  35|     (r'(?:private[_-]?key|PRIVATE_KEY)\s*[:=]\s*["\'][A-Za-z0-9+/=]{32,}["\']', "Hardcoded private key"),
  36| 
  37|     # Passwords
  38|     (r'(?:password|passwd|pwd)\s*[:=]\s*["\'][^"\']{4,}["\']', "Hardcoded password"),
  39| 
  40|     # Cloud / AWS
  41|     (r'AKIA[0-9A-Z]{16}', "AWS Access Key ID"),
  42|     (r'(?:sk-[A-Za-z0-9]{32,})', "Stripe / OpenAI-style secret key"),
  43| 
  44|     # GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_)
  45|     (r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}', "GitHub personal access token"),
  46|     (r'github[_-]?token\s*[:=]\s*["\'][A-Za-z0-9_\-]{20,}["\']', "GitHub token in config"),
  47| 
  48|     # JWT tokens (eyJ... base64url-encoded header)
  49|     (r'eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}', "Hardcoded JWT token"),
  50| 
  51|     # Connection strings
  52|     (r'(?:mongodb|mysql|postgres(?:ql)?|redis)://[^"\'\\s]{10,}', "Hardcoded connection string"),
  53|     (r'(?:DATABASE_URL|DB_URL|MONGO_URI|REDIS_URL)\s*[:=]\s*["\'][^"\']{10,}["\']', "Hardcoded database URL"),
  54| 
  55|     # Generic credential prefixes in strings
  56|     (r'"\s*(?:sk|pk|api|ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\s*"', "Hardcoded credential prefix"),
  57| 
  58|     # Bearer / auth tokens in source
  59|     (r'Bearer\s+[A-Za-z0-9_\-]{20,}', "Hardcoded Bearer token"),
  60|     (r'Authorization\s*[:=]\s*["\']\s*Bearer\s+[A-Za-z0-9_\-]{10,}', "Hardcoded Authorization header"),
  61| 
  62|     # ── PCI-DSS: Card data patterns (2026 Fintech Pentest) ─────────────────
  63|     # PAN — Primary Account Number (13-19 digits with Luhn-checkable structure)
  64|     (r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
  65|      "Potential PAN (Primary Account Number) — PCI-DSS violation"),
  66| 
  67|     # CVV/CVC — 3-4 digit security code
  68|     (r'(?:cvv|cvc|cid|cvv2|cvc2|cvn)[\s:=-]*["\']?\s*(\d{3,4})',
  69|      "Potential CVV/CVC code — PCI-DSS violation"),
  70| 
  71|     # Track data (magnetic stripe) — %B...^...^...?... format
  72|     (r'%[BDE][0-9]{1,19}\^[^^]{1,30}\^[0-9]{4}',
  73|      "Potential Track 1/2 magnetic stripe data — PCI-DSS violation"),
  74| 
  75|     # Full card dump pattern (PAN|EXP|CVV in one block)
  76|     (r'["\'][0-9]{13,19}\|[0-9]{2}/[0-9]{2}\|[0-9]{3,4}["\']',
  77|      "Full card dump (PAN|EXP|CVV) — CRITICAL PCI-DSS violation"),
  78| 
  79|     # IBAN / bank account numbers in plain text
  80|     (r'["\'][A-Z]{2}[0-9]{2}[A-Z0-9]{1,30}["\']',
  81|      "Potential IBAN/bank account number — financial data exposure"),
  82| ]
  83| 
  84| 
  85| # ── False positive filters ──────────────────────────────────────────────────
  86| 
  87| def _is_placeholder(value: str) -> bool:
  88|     """Filter out obvious placeholder values."""
  89|     placeholders = ("***", "your-", "xxxx", "changeme", "replace_me", "TODO",
  90|                     "{}{}", "%s%s", "__yt_dlp_token__",
  91|                     "getpass.getpass",  # prompts user, not hardcoded
  92|                     "min_length=", "max_length=",  # form/validator fields
  93|                     "ImageField", "FileField",  # Django fields, not upload handlers
  94|                     # Vendor test/integration keys (hCaptcha docs, Stripe test mode, etc.)
  95|                     "00000000-", "aaaa-bbbb", "ffff-ffff",  # zero-padded / placeholder UUIDs
  96|                     "0x0000000000000000000000000000000000000000",  # hCaptcha test secret
  97|                     # Очевидные демо/тестовые пароли (не секреты)
  98|                     "example-password", "test-password", "dummy-password",
  99|                     "demo-password", "sample-password", "fake-password",
 100|                     )
 101|     if "{" in value and "}" in value:
 102|         # f-string / template placeholder: password='{password}', token='{token}'
 103|         return True
 104|     return any(p in value.lower() for p in placeholders)
 105| 
 106| 
 107| # Template/interpolation artifacts that the loose password regex can match but
 108| # are never literal secrets: HTML tags (<b>anything), SQL params (%(user)s),
 109| # shell/env refs ($pass), mustache/handlebars ({{ lookup }}). Live FP cluster
 110| # from clean repos (django `alter user %(user)s...`, pygoat `<b>anything`).
 111| _TEMPLATE_ARTIFACT_RE = re.compile(r'[<>]|\$\(|%\(')
 112| 
 113| 
 114| # Famous demo/example password VALUES (never real secrets in clean code).
 115| # Data-driven from the 100-project benchmark: ruff `s3cr3t`×301, sqlalchemy
 116| # `tiger`, fabric `jack`, plus canonical demo creds. Deliberately excludes
 117| # weak-but-real teaching creds (admin123, admin, root, guest, test) that the
 118| # vuln calibration set (vuln-flask `admin123`, pygoat) exercises as TP.
 119| _DEMO_PASSWORD_VALUES = frozenset({
 120|     "s3cr3t", "tiger", "hunter2", "letmein", "qwerty", "qwerty123",
 121|     "monkey", "dragon", "iloveyou", "abc123", "abcd", "password1",
 122|     "password123", "passw0rd", "p@ssw0rd", "iamusedfortesting",
 123|     "my-super-secret-password", "mysekretpa$$word", "test-pass-123",
 124|     "changeme", "changeit", "changethis", "jack", "default",
 125|     # Python parameter-kind markers caught by the loose `password[:=]"..."` regex
 126|     "kwonly", "posonly",
 127|     # Library/context markers, not passwords
 128|     "py-polars", "crates", "twisted@twistedmatrix.com",
 129| })
 130| 
 131| 
 132| def _is_template_artifact(matched: str) -> bool:
 133|     """True when the matched text is a template/interpolation fragment, not a
 134|     literal secret value."""
 135|     return bool(_TEMPLATE_ARTIFACT_RE.search(matched))
 136| 
 137| 
 138| def _extract_quoted_value(matched: str) -> str:
 139|     """Extract the string-literal value from a `key="value"` match."""
 140|     m = re.search(r'["\']([^"\']*)["\']', matched)
 141|     return m.group(1) if m else ""
 142| 
 143| 
 144| def _is_demo_password(matched: str) -> bool:
 145|     """True when the password value is a well-known demo/example credential."""
 146|     return _extract_quoted_value(matched).strip().lower() in _DEMO_PASSWORD_VALUES
 147| 
 148| 
 149| def _is_public_key_material(matched: str) -> bool:
 150|     """True if the value starts with a PEM public key header (not a secret)."""
 151|     return _extract_quoted_value(matched).startswith("-----BEGIN")
 152| 
 153| 
 154| def _luhn_valid(number: str) -> bool:
 155|     """Luhn checksum — mandatory on every real PAN (ISO/IEC 7812).
 156| 
 157|     Rejects 13-16 digit numeric identifiers (Brightcove player IDs, order IDs,
 158|     timestamps) that start with 4/5/3/6 but are not payment card numbers.
 159|     """
 160|     digits = [d for d in number if d.isdigit()]
 161|     if not digits:
 162|         return False
 163|     total = 0
 164|     for i, d in enumerate(reversed(digits)):
 165|         n = int(d) * 2 if i % 2 == 1 else int(d)
 166|         total += n - 9 if n > 9 else n
 167|     return total % 10 == 0
 168| 
 169| 
 170| # A value that is a pure UPPER_WITH_UNDERSCORES identifier is an enum/error-code
 171| # constant, not a secret — e.g. TOKEN = "RESET_PASSWORD_BAD_TOKEN",
 172| # PASSWORD = "REGISTER_INVALID_PASSWORD" (fastapi-users ErrorCode enum).
 173| _SYMBOLIC_VALUE_RE = re.compile(r'[:=]\s*["\'][A-Z][A-Z0-9_]{3,}["\']')
 174| 
 175| 
 176| def _is_symbolic_constant(matched: str) -> bool:
 177|     """True when the secret value is an identifier-shaped symbolic constant."""
 178|     return bool(_SYMBOLIC_VALUE_RE.search(matched))
 179| 
 180| 
 181| # A UUID-shaped value is an identifier (hCaptcha/Stripe test tokens), not a secret.
 182| _UUID_RE = re.compile(
 183|     r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
 184|     re.IGNORECASE,
 185| )
 186| 
 187| 
 188| def _is_uuid(value: str) -> bool:
 189|     """True when the matched value is a UUID-shaped identifier."""
 190|     return bool(_UUID_RE.search(value))
 191| 
 192| 
 193| # Valid ISO 3166-1 alpha-2 country codes that issue IBANs
 194| _IBAN_COUNTRIES = frozenset({
 195|     "AL", "AD", "AT", "AZ", "BH", "BY", "BE", "BA", "BR", "BG",
 196|     "CR", "HR", "CY", "CZ", "DK", "DO", "EG", "SV", "EE", "FO",
 197|     "FI", "FR", "GE", "DE", "GI", "GR", "GL", "GT", "HU", "IS",
 198|     "IQ", "IE", "IL", "IT", "JO", "KZ", "XK", "KW", "LV", "LB",
 199|     "LY", "LI", "LT", "LU", "MK", "MT", "MR", "MU", "MD", "MC",
 200|     "ME", "NL", "NO", "PK", "PS", "PL", "PT", "QA", "RO", "RU",
 201|     "LC", "SM", "ST", "SA", "RS", "SC", "SK", "SI", "ES", "SE",
 202|     "CH", "TL", "TN", "TR", "UA", "AE", "GB", "VA", "VG",
 203| })
 204| 
 205| _IBAN_MIN_LEN = 15
 206| _IBAN_MAX_LEN = 34
 207| 
 208| 
 209| def _is_valid_iban(candidate: str) -> bool:
 210|     """Validate IBAN: country code + length + mod-97 checksum."""
 211|     s = candidate.strip('"').strip("'").replace(" ", "").upper()
 212|     if len(s) < _IBAN_MIN_LEN or len(s) > _IBAN_MAX_LEN:
 213|         return False
 214|     if s[:2] not in _IBAN_COUNTRIES:
 215|         return False
 216|     # mod-97: move first 4 chars to end, convert letters A=10..Z=35
 217|     rearranged = s[4:] + s[:4]
 218|     digits = "".join(
 219|         str(ord(c) - 55) if "A" <= c <= "Z" else c
 220|         for c in rearranged
 221|     )
 222|     try:
 223|         return int(digits) % 97 == 1
 224|     except ValueError:
 225|         return False
 226| 
 227| 
 228| # ── Main detector ───────────────────────────────────────────────────────────
 229| 
 230| _EXCLUDE_PATHS_GS001 = re.compile(
 231|     r'(?:/|^)(?:tests?|fixtures?|examples?|samples?|tutorials?|devscripts?|'
 232|     r'docs?|demo|mock|e2e|extractors?|spiders?|crawlers?|'
 233|     r'migrations?|__pycache__|node_modules|generated|dist|build)(?:/|$)', re.IGNORECASE)
 234| 
 235| _EXCLUDE_FILES_GS001 = re.compile(
 236|     r'(?:^test_|_test\.|tests?\.py|testing\.py|conftest\.|setup\.cfg|\.ini$)', re.IGNORECASE)
 237| 
 238| 
 239| # Internal dev connection hosts (docker-compose services, localhost) without
 240| # credentials are config, not secrets.
 241| _INTERNAL_CONN_HOSTS = re.compile(
 242|     r'(?:://|@)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|'
 243|     r'cache|db|redis|postgres|mysql|mongo|rabbitmq|elasticsearch)[:/]',
 244|     re.IGNORECASE,
 245| )
 246| 
 247| 
 248| def detect(ctx: AuditContext) -> list[Finding]:
 249|     """Scan all source files for hardcoded secrets."""
 250|     if "GS001" in ctx.skipped_detectors:
 251|         return []
 252| 
 253|     findings: list[Finding] = []
 254|     for fp in ctx.get_source_files():
 255|         fpath = str(fp)
 256|         if _EXCLUDE_PATHS_GS001.search(fpath):
 257|             continue
 258|         fname = fp.name
 259|         if _EXCLUDE_FILES_GS001.search(fname):
 260|             continue
 261|         content = ctx.read_file(fp)
 262|         for pattern, label in _SECRET_PATTERNS:
 263|             for m in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
 264|                 matched = m.group(0)
 265|                 # input()/getpass() prompt — value is user-entered, not hardcoded
 266|                 prefix = content[max(0, m.start() - 40):m.start()]
 267|                 if "input(" in prefix or "getpass" in prefix:
 268|                     continue
 269|                 # Internal dev connection string (localhost/docker service) → config
 270|                 if "onnection" in label and _INTERNAL_CONN_HOSTS.search(matched):
 271|                     continue
 272|                 if _is_placeholder(matched):
 273|                     continue
 274|                 # Template/interpolation artifacts (HTML tags, SQL params, env refs)
 275|                 if _is_template_artifact(matched):
 276|                     continue
 277|                 # Pure-numeric passwords (12345678, 111111) are weak defaults —
 278|                 # GS017's job, not a leaked secret. Deliberately NOT suppressing
 279|                 # alphanumeric teaching creds (admin123, admin, root, test): those
 280|                 # are TP in vuln-flask/pygoat calibration.
 281|                 if "assword" in label:
 282|                     val = _extract_quoted_value(matched).strip().lower()
 283|                     if val.isdigit():
 284|                         continue
 285|                 # Connection strings with placeholder passwords (user:password@,
 286|                 # user:test@) are config examples, not production leaks.
 287|                 if "onnection" in label:
 288|                     if re.search(r'://[^:]*:(?:password|test|changeme|admin|root|123456|qwerty|placeholder|example|dummy|fake|pass)@', matched, re.I):
 289|                         continue
 290|                 # Demo/example credential values (scoped to password/secret labels)
 291|                 if _is_demo_password(matched) and ("assword" in label or "secret" in label):
 292|                     continue
 293|                 # PEM public key material (certificates, not secrets)
 294|                 if _is_public_key_material(matched):
 295|                     continue
 296|                 # IBAN validation: require valid country code + mod-97 checksum
 297|                 if "IBAN" in label and not _is_valid_iban(matched):
 298|                     continue
 299|                 # PAN validation: require Luhn checksum (rejects numeric IDs)
 300|                 if "PAN" in label and not _luhn_valid(matched):
 301|                     continue
 302|                 # Symbolic constants: enum/error-code values are not secrets
 303|                 if _is_symbolic_constant(matched):
 304|                     continue
 305|                 # UUID-shaped identifiers are not secrets
 306|                 if _is_uuid(matched):
 307|                     continue
 308|                 findings.append(Finding(
 309|                     rule_id=RULE_ID,
 310|                     category="CRITICAL",
 311|                     title=label,
 312|                     file_path=str(fp),
 313|                     line_number=content[:m.start()].count("\n") + 1,
 314|                     detail=f"Found: {matched[:80]}",
 315|                     fix_suggestion=(
 316|                         "Move this value to environment variables or a secret manager. "
 317|                         "Use `os.getenv('KEY_NAME')` to read at runtime."
 318|                     ),
 319|                     references=[
 320|                         "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
 321|                     ],
 322|                 ))
 323| 
 324|     return findings
 325| 
 326| 
 327| # ── Detector descriptor ─────────────────────────────────────────────────────
 328| 
 329| description = "Hardcoded secrets in source code (API keys, tokens, passwords, JWT, connection strings)"
```

---

### GS002 — `gs002_world_readable.py` (echelon 2, noise_tier `normal`, 91 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS002 — World-readable sensitive files.
   7| 
   8| Detects sensitive files (private keys, certs, credential stores) with
   9| world-readable permissions. Public data (authorized_keys, known_hosts,
  10| generic *.conf/*.config) and code modules (credentials.py) are NOT sensitive.
  11| Inspired by CVE Lite OA002-floating-tag pattern.
  12| """
  13| 
  14| import stat
  15| from pathlib import Path
  16| 
  17| from . import AuditContext, Finding
  18| 
  19| RULE_ID = "GS002"
  20| ECHELON = 2
  21| 
  22| # Sensitive files whose content is a SECRET (not public config/code).
  23| _SENSITIVE_PATTERNS = [
  24|     # Private keys & certificates
  25|     "*.pem", "*.key", "*.crt", "*.cer",
  26|     "*.pkcs12", "*.pfx", "*.p12",
  27|     # Environment / secret stores
  28|     ".env", ".env.*",
  29|     # SSH private keys (exact name — *.pub is public, not sensitive)
  30|     "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
  31|     # Credential/secret DATA files (NOT code: credentials.py is a module)
  32|     "credentials.json", "credentials.txt", "credentials.yml", "credentials.yaml",
  33|     "credentials.env", "credentials.ini", "credentials.cfg",
  34|     "secrets.json", "secrets.txt", "secrets.yml", "secrets.yaml",
  35|     "secrets.env", "secrets.ini",
  36|     # Config files that hold credentials by convention
  37|     ".netrc", ".npmrc", ".pypirc", ".pgpass",
  38| ]
  39| 
  40| # Directories that hold test/demo/sample material (vectors, dummy servers, etc.)
  41| _DEMO_DIRS = frozenset({
  42|     "vectors", "dummyserver", "testdata", "dummy", "demo",
  43|     "examples", "sample", "samples",
  44| })
  45| 
  46| 
  47| def _is_sensitive(filepath: Path) -> bool:
  48|     """Check if file matches sensitive patterns."""
  49|     for p in _SENSITIVE_PATTERNS:
  50|         if filepath.match(p):
  51|             return True
  52|     return False
  53| 
  54| 
  55| def detect(ctx: AuditContext) -> list[Finding]:
  56|     """Check file permissions for sensitive files."""
  57|     if "GS002" in ctx.skipped_detectors:
  58|         return []
  59| 
  60|     findings: list[Finding] = []
  61|     for fp in ctx.get_files():
  62|         # Skip test/demo/vector directories — their certs/keys are expected readable
  63|         if any(d in _DEMO_DIRS for d in fp.parts):
  64|             continue
  65|         if not _is_sensitive(fp):
  66|             continue
  67|         if ctx.is_test_file(fp):
  68|             continue
  69|         try:
  70|             mode = fp.stat().st_mode
  71|             # Check if world-readable (others have read)
  72|             if mode & stat.S_IROTH:
  73|                 perms = stat.filemode(mode)
  74|                 findings.append(Finding(
  75|                     rule_id=RULE_ID,
  76|                     category="HIGH",
  77|                     title="World-readable sensitive file",
  78|                     file_path=str(fp),
  79|                     detail=f"File {fp.name} has permissions {perms.strip()} — readable by any user.",
  80|                     fix_suggestion=f"Run: chmod 600 {fp.name}  (or 640 for group access)",
  81|                     references=[
  82|                         "https://cheatsheetseries.owasp.org/cheatsheets/File_System_Security.html",
  83|                     ],
  84|                 ))
  85|         except OSError:
  86|             pass
  87| 
  88|     return findings
  89| 
  90| 
  91| description = "World-readable sensitive files (keys, certs, env files)"
```

---

### GS003 — `gs003_debug_prints.py` (echelon 1, noise_tier `normal`, 108 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS003 — Debug / diagnostic code left in production.
   7| 
   8| Detects print(), console.log, dump(), and other debug statements.
   9| Inspired by CVE Lite OA005-nested-ineffective pattern.
  10| """
  11| 
  12| import re
  13| from pathlib import Path
  14| 
  15| from . import AuditContext, Finding
  16| 
  17| RULE_ID = "GS003"
  18| ECHELON = 1
  19| 
  20| # Per-language patterns
  21| _PATTERNS: dict[str, list[tuple[str, str]]] = {
  22|     "python": [
  23|         (r'^\s*print\s*\(', "Python print() — debug leftover"),
  24|         (r'^\s*pprint\s*\(', "Python pprint() — debug leftover"),
  25|         (r'^\s*import\s+pdb\b', "Python debugger import (pdb)"),
  26|         (r'^\s*breakpoint\s*\(\s*\)', "Python breakpoint()"),
  27|         (r'^\s*import\s+ipdb\b', "Python ipdb import"),
  28|     ],
  29|     "javascript": [
  30|         (r'console\.(?:log|debug|trace|dir)\s*\(', "JS console.log / debug"),
  31|         (r'debugger\s*;?', "JS debugger statement"),
  32|     ],
  33|     "go": [
  34|         (r'fmt\.(?:Println|Printf|Print)\s*\(', "Go fmt.Println / Printf — debug leftover"),
  35|     ],
  36|     "rust": [
  37|         (r'dbg!\s*\(', "Rust dbg!() — debug leftover"),
  38|         (r'println!\s*\(', "Rust println! — debug leftover"),
  39|     ],
  40| }
  41| 
  42| # Extensions mapping for languages
  43| _LANG_EXTS = {
  44|     "python": (".py", ".pyx", ".pyi"),
  45|     "javascript": (".js", ".jsx", ".mjs", ".cjs"),
  46|     "go": (".go",),
  47|     "rust": (".rs",),
  48| }
  49| 
  50| 
  51| def _is_test_file(filepath: Path, ctx: AuditContext) -> bool:
  52|     """Delegate to AuditContext's file classification."""
  53|     return ctx.is_test_file(filepath)
  54| 
  55| 
  56| def _is_cli_tool(content: str) -> bool:
  57|     """Check if file is a CLI tool where print() is legitimate output."""
  58|     cli_indicators = (
  59|         r'import\s+argparse', r'import\s+click\b', r'import\s+typer\b',
  60|         r'from\s+argparse\s+import', r'from\s+click\s+import',
  61|         r'if\s+__name__\s*==\s*[\'"]__main__[\'"]\s*:',
  62|         r'\.add_argument\s*\(', r'@click\.\w+',
  63|         r'sys\.stdout\.write', r'logging\.basicConfig',
  64|     )
  65|     return any(re.search(p, content) for p in cli_indicators)
  66| 
  67| 
  68| def detect(ctx: AuditContext) -> list[Finding]:
  69|     """Find debug/diagnostic statements in production code."""
  70|     if "GS003" in ctx.skipped_detectors:
  71|         return []
  72| 
  73|     findings: list[Finding] = []
  74|     for lang, patterns in _PATTERNS.items():
  75|         exts = _LANG_EXTS.get(lang, ())
  76|         for fp in ctx.get_files(extensions=exts):
  77|             if _is_test_file(fp, ctx):
  78|                 continue
  79|             content = ctx.read_file(fp)
  80|             if _is_cli_tool(content):
  81|                 continue  # print() is legitimate CLI output
  82|             for pattern, label in patterns:
  83|                 for m in re.finditer(pattern, content, re.MULTILINE):
  84|                     line_no = content[:m.start()].count("\n") + 1
  85|                     # Skip if line has gsc:ignore
  86|                     line_text = content.split("\n")[line_no - 1].strip()
  87|                     if "gsc:ignore" in line_text:
  88|                         continue
  89|                     findings.append(Finding(
  90|                         rule_id=RULE_ID,
  91|                         category="LOW",
  92|                         title=label,
  93|                         file_path=str(fp),
  94|                         line_number=line_no,
  95|                         detail=f"Line {line_no}: {line_text[:80]}",
  96|                         fix_suggestion=(
  97|                             "Replace with proper logging (logging.debug / logger.debug / slog). "
  98|                             "Or add `# gsc:ignore` if intentional."
  99|                         ),
 100|                         references=[
 101|                             "https://docs.python.org/3/howto/logging.html",
 102|                         ],
 103|                     ))
 104| 
 105|     return findings
 106| 
 107| 
 108| description = "Debug / diagnostic statements left in production code"
```

---

### GS004 — `gs004_dangerous_subprocess.py` (echelon 2, noise_tier `normal`, 151 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS004 — Dangerous subprocess usage (command injection risk).
   7| 
   8| Detects:
   9| - shell=True without input sanitization (shlex.quote)
  10| - os.system() / os.popen() with formatted strings
  11| - subprocess with user-controlled strings
  12| 
  13| Inspired by OWASP A03:2021 — Injection.
  14| """
  15| 
  16| import re
  17| from pathlib import Path
  18| 
  19| from . import AuditContext, Finding
  20| 
  21| RULE_ID = "GS004"
  22| ECHELON = 2
  23| 
  24| # ── Patterns ─────────────────────────────────────────────────────────────────
  25| 
  26| _PATTERNS: list[tuple[str, str, str]] = [
  27|     # (regex, title, fix hint)
  28| 
  29|     # Python: shell=True without shlex.quote
  30|     (
  31|         r'subprocess\.\w+\([^)]*shell\s*=\s*True',
  32|         "subprocess with shell=True",
  33|         "Use shell=False with list arguments, or wrap input with shlex.quote()",
  34|     ),
  35|     # Python: os.system() with formatted string
  36|     (
  37|         r'os\.system\s*\(\s*f["\']',
  38|         "os.system() with f-string — command injection risk",
  39|         "Replace with subprocess.run([...], shell=False)",
  40|     ),
  41|     (
  42|         r'os\.system\s*\(\s*["\'][^"\']*%[sd]',
  43|         "os.system() with %-formatting",
  44|         "Replace with subprocess.run([...], shell=False)",
  45|     ),
  46|     (
  47|         r'os\.system\s*\(\s*["\'][^"\']*\.format\(',
  48|         "os.system() with .format() — command injection risk",
  49|         "Replace with subprocess.run([...], shell=False)",
  50|     ),
  51|     # os.popen() — always uses shell
  52|     (
  53|         r'os\.popen\s*\(',
  54|         "os.popen() — deprecated, uses shell",
  55|         "Replace with subprocess.Popen([...], shell=False)",
  56|     ),
  57|     # commands.getoutput() — Python 2 legacy
  58|     (
  59|         r'commands\.(getoutput|getstatusoutput)\s*\(',
  60|         "commands.getoutput() — deprecated shell wrapper",
  61|         "Replace with subprocess.run([...], capture_output=True)",
  62|     ),
  63|     # subprocess with string (not list) — implicit shell on Windows
  64|     (
  65|         r'subprocess\.(call|run|Popen)\s*\(\s*["\'][^"\']+\$',
  66|         "subprocess with string arg containing $variable",
  67|         "Use list arguments to avoid shell expansion",
  68|     ),
  69|     # eval() on command strings
  70|     (
  71|         r'eval\s*\(\s*(?:input\(|.*f["\']|.*\.format\()',
  72|         "eval() with dynamic input — code injection",
  73|         "Never use eval() on user input. Use ast.literal_eval() or a parser.",
  74|     ),
  75|     # exec() on dynamic strings
  76|     (
  77|         r'exec\s*\(\s*(?!["\']{3})\w',
  78|         "exec() on variable — code injection risk",
  79|         "Avoid exec(); use explicit function calls or importlib",
  80|     ),
  81| ]
  82| 
  83| # Static-literal command passed to shell=True / os.popen (no interpolation,
  84| # concat, format, or $-var) is bad practice, not user-controlled injection.
  85| _STATIC_SHELL = re.compile(
  86|     r'(?:subprocess\.\w+\(\s*["\']|os\.popen\s*\(\s*["\'])'
  87|     r'(?![\s\S]*(\$\{|["\']\s*\+|\{[a-zA-Z_]\w*\}|\.format\s*\(|%\s*\(|%[sd]))'
  88| )
  89| 
  90| # Taint sources for command injection / eval / exec context analysis.
  91| # Without untrusted input reaching the sink, os.system()/eval()/exec() on
  92| # internal data is code smell, not a confirmed injection → downgrade to MEDIUM.
  93| _TAINT_SOURCE_RE = re.compile(
  94|     r'(?:request\.(?:args|form|values|json|data|GET|POST|COOKIE|headers)|'
  95|     r'input\s*\(|sys\.argv|os\.environ\[|'
  96|     r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|'
  97|     r'\.(?:get_json|form_data|params)\s*\()',
  98|     re.IGNORECASE,
  99| )
 100| 
 101| 
 102| def detect(ctx: AuditContext) -> list[Finding]:
 103|     """Find dangerous subprocess/shell usage in source code."""
 104|     if "GS004" in ctx.skipped_detectors:
 105|         return []
 106| 
 107|     findings: list[Finding] = []
 108|     for fp in ctx.get_source_files(extensions=(".py",)):
 109|         content = ctx.read_file(fp)
 110|         for pattern, title, fix in _PATTERNS:
 111|             for m in re.finditer(pattern, content, re.MULTILINE):
 112|                 line_no = content[:m.start()].count("\n") + 1
 113|                 line_text = content.split("\n")[line_no - 1].strip()
 114|                 if "gsc:ignore" in line_text:
 115|                     continue
 116|                 severity = "HIGH"
 117|                 # shell=True / os.popen with a static literal command is bad
 118|                 # practice, not user-controlled command injection → downgrade.
 119|                 if ("shell" in pattern or "popen" in pattern) and _STATIC_SHELL.search(line_text):
 120|                     severity = "MEDIUM"
 121|                 # "$variable" in a string arg is shell-env expansion, not user
 122|                 # input → MEDIUM.
 123|                 if r"\$" in pattern:
 124|                     severity = "MEDIUM"
 125|                 # os.system with f-string/format but no taint source in the
 126|                 # surrounding context → MEDIUM (internal command wrapper, not a
 127|                 # confirmed injection). eval/exec stay HIGH: bare code-exec sinks
 128|                 # are higher risk and guarded as HIGH "potential" by test_corpus.
 129|                 if "system" in pattern:
 130|                     ctx_start = max(0, m.start() - 800)
 131|                     ctx_end = min(len(content), m.end() + 200)
 132|                     if not _TAINT_SOURCE_RE.search(content[ctx_start:ctx_end]):
 133|                         severity = "MEDIUM"
 134|                 findings.append(Finding(
 135|                     rule_id=RULE_ID,
 136|                     severity=severity,
 137|                     title=title,
 138|                     file_path=str(fp),
 139|                     line=line_no,
 140|                     detail=f"Line {line_no}: {line_text[:100]}",
 141|                     fix_suggestion=fix,
 142|                     references=[
 143|                         "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/",
 144|                         "https://docs.python.org/3/library/subprocess.html#security-considerations",
 145|                     ],
 146|                 ))
 147| 
 148|     return findings
 149| 
 150| 
 151| description = "Dangerous subprocess/shell usage (command injection, shell=True, os.system, eval)"
```

---

### GS005 — `gs005_sql_injection.py` (echelon 2, noise_tier `precise`, 412 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """GS005 — SQL/NoSQL Injection Detector (v2.0: pattern_id decomposition).
   6| 
   7| 75 patterns across 9 languages. Each pattern has a unique pattern_id.
   8| Per-pattern precision can be tracked and noisy patterns selectively disabled.
   9| """
  10| from __future__ import annotations
  11| 
  12| import re
  13| from pathlib import Path
  14| 
  15| from . import AuditContext, Finding
  16| from .base import make_finding
  17| 
  18| # ── assign_ids (inlined for module-relative import) ────────────────────────
  19| 
  20| import re as _re
  21| 
  22| _TYPE_MAP = {
  23|     "f-string": "FSTR", "format(": "FMT", "%.format": "FMT",
  24|     "concat": "CONCAT", "$where": "NOSQL", "MongoDB": "NOSQL",
  25|     "DynamoDB": "NOSQL", "Redis": "NOSQL",
  26|     "Django": "ORM", "SQLAlchemy": "ORM", "Sequelize": "ORM",
  27|     "Knex": "ORM", "Laravel": "ORM", "ActiveRecord": "ORM",
  28|     "createQuery": "ORM", "JDBC": "JDBC", "Statement": "JDBC",
  29|     "JPA": "JDBC", "Spring": "JDBC", "SqlCommand": "CSHARP",
  30| }
  31| _LANG_CODE = {"python": "PY", "javascript": "JS", "ruby": "RB",
  32|               "php": "PHP", "java": "JAVA", "go": "GO",
  33|               "csharp": "CS", "rust": "RS", "generic": "GEN"}
  34| 
  35| 
  36| def _assign_ids(patterns):
  37|     counters = {}
  38|     result = []
  39|     for regex, title, lang, needs_ctx in patterns:
  40|         ptype = "GEN"
  41|         for key, code in _TYPE_MAP.items():
  42|             if key.lower() in title.lower():
  43|                 ptype = code; break
  44|         lcode = _LANG_CODE.get(lang, "X")
  45|         counters[(ptype, lcode)] = counters.get((ptype, lcode), 0) + 1
  46|         pid = f"GS005-{ptype}-{lcode}-{counters[(ptype, lcode)]:03d}"
  47|         result.append((pid, regex, title, lang, needs_ctx))
  48|     return result
  49| 
  50| RULE_ID = "GS005"
  51| ECHELON = 2
  52| NOISE_TIER = "precise"
  53| description = "GS005: SQL/NoSQL injection — 75 patterns, 9 languages, per-pattern precision tracking (v2.0)"
  54| 
  55| # ── User input sources for context filtering ───────────────────────────────
  56| 
  57| _USER_INPUT_SOURCES = re.compile(
  58|     r'(?:request\.(?:args|form|values|json|data|GET|POST|COOKIE|headers)|'
  59|     r'input\s*\(|sys\.argv|os\.environ\[|'
  60|     r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|'
  61|     r'\.(?:get_json|form_data|params)\s*\()',
  62|     re.IGNORECASE,
  63| )
  64| 
  65| _SQL_KEYWORDS = re.compile(
  66|     r'\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|FROM|WHERE|'
  67|     r'JOIN|INTO|SET|VALUES|TABLE|UNION|ORDER\s+BY|GROUP\s+BY|'
  68|     r'HAVING|LIMIT|OFFSET|EXEC|EXECUTE)\b',
  69|     re.IGNORECASE,
  70| )
  71| 
  72| 
  73| # ── Language extension map ─────────────────────────────────────────────────
  74| 
  75| _LANG_EXTS: dict[str, tuple[str, ...] | None] = {
  76|     "python": (".py", ".pyi", ".pyx"),
  77|     "javascript": (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
  78|     "ruby": (".rb", ".erb"),
  79|     "php": (".php", ".phtml", ".php3", ".php4", ".php5"),
  80|     "java": (".java", ".jsp", ".jspx"),
  81|     "go": (".go",),
  82|     "csharp": (".cs", ".razor", ".cshtml"),
  83|     "rust": (".rs",),
  84|     "generic": None,
  85| }
  86| 
  87| 
  88| # ── _PATTERNS (raw, without pattern_ids) ───────────────────────────────────
  89| 
  90| _RAW_PATTERNS: list[tuple[str, str, str, bool]] = [
  91| 
  92|     # ═══ PYTHON ═══════════════════════════════════════════════════════
  93| 
  94|     (r'(?:execute|cursor\.execute|conn\.execute)\s*\(\s*f["\']',
  95|      "SQL f-string injection in execute()", "python", False),
  96|     (r'(?:execute|cursor\.execute|conn\.execute)\s*\(\s*["\'][^"\']*%[sd]\b[^"\']*["\']\s*%',
  97|      "SQL %-formatting injection in execute()", "python", False),
  98|     (r'(?:execute|cursor\.execute|conn\.execute)\s*\(\s*["\'].*\{.*\}.*["\']\s*\.format\s*\(',
  99|      "SQL .format() injection in execute()", "python", False),
 100|     (r'(?:execute|cursor\.execute|conn\.execute)\s*\(\s*["\'].*["\']\s*\+\s*(?!\s*["\'])',
 101|      "SQL string concatenation in execute()", "python", False),
 102|     (r'executemany\s*\(\s*f["\']',
 103|      "SQL f-string injection in executemany()", "python", False),
 104| 
 105|     # Boolean/Time blind SQLi
 106|     (r'\b(?:UNION)\s+SELECT\b', "UNION SELECT injection", "python", False),
 107|     (r"(?:UNION)\s+(?:ALL\s+)?SELECT\s+.*SELECT",
 108|      "UNION SELECT injection with multi-table", "python", False),
 109|     (r'\bOR\s+[\'"]\d[\'"]\s*=\s*[\'"]\d[\'"]\b', "Boolean-based blind SQLi", "python", False),
 110|     (r'\bAND\s+[\'"]\d[\'"]\s*=\s*[\'"]\d[\'"]\b', "Boolean-based blind SQLi numeric", "python", False),
 111|     (r'(?<![\w.])(?:SLEEP|pg_sleep|WAITFOR\s+DELAY|BENCHMARK)\s*\(', "Time-based blind SQLi", "python", False),
 112| 
 113|     # Stacked queries
 114|     (r';\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b', "Stacked query injection", "python", False),
 115| 
 116|     # Django ORM
 117|     (r'\.raw\s*\(\s*f["\']', "Django raw() with f-string", "python", False),
 118|     (r'\.raw\s*\(\s*["\'][^"\']*%[sd]\b[^"\']*["\']\s*%', "Django raw() with %-formatting", "python", False),
 119|     (r'\.extra\s*\(\s*where\s*=\s*["\'].*["\']\s*[\+%]', "Django extra() with dynamic WHERE", "python", False),
 120|     (r'\.extra\s*\(\s*tables\s*=\s*\[.*["\']\s*\+', "Django extra() with dynamic tables", "python", False),
 121|     (r'cursor\.execute\s*\(\s*.*SELECT.*\{.*\}.*FROM', "Django cursor.execute() with interpolation", "python", False),
 122|     (r'\.annotate\s*\(\s*.*RawSQL\s*\(', "Django RawSQL annotation injection", "python", False),
 123|     (r'\.annotate\s*\(\s*.*Func\s*\(\s*.*Value\s*\(', "Django Func+Value expression injection", "python", False),
 124|     (r'\.filter\s*\(\s*.*__\w+\s*=\s*.*\+', "Django filter() with string concat", "python", False),
 125| 
 126|     # SQLAlchemy
 127|     (r'text\s*\(\s*f["\']', "SQLAlchemy text() with f-string", "python", False),
 128|     (r'text\s*\(\s*["\'].*\{.*\}.*["\']\s*\.format\s*\(', "SQLAlchemy text() with .format()", "python", False),
 129|     (r'text\s*\(\s*["\'][^"\']*%[sd]\b[^"\']*["\']\s*%', "SQLAlchemy text() with %-formatting", "python", False),
 130|     (r'text\s*\(\s*["\'].*["\']\s*\+', "SQLAlchemy text() with string concat", "python", False),
 131|     (r'\.from_statement\s*\(\s*text\s*\(', "SQLAlchemy from_statement(text())", "python", False),
 132|     (r'session\.execute\s*\(\s*text\s*\(\s*f["\']', "SQLAlchemy session.execute(text(f))", "python", False),
 133| 
 134|     # Flask-SQLAlchemy
 135|     (r'db\.engine\.execute\s*\(\s*f["\']', "Flask-SQLAlchemy f-string SQL", "python", False),
 136|     (r'db\.session\.execute\s*\(\s*text\s*\(\s*f["\']', "Flask-SQLAlchemy text(f)", "python", False),
 137| 
 138|     # Second-order SQLi
 139|     (r'(?:SELECT|INSERT|UPDATE|DELETE).*FROM\s+\w+\s+WHERE.*\[.*\]', "Second-order SQLi from stored data", "python", False),
 140|     # Deactivated (20.08.2026): "execute with <collection>[idx]" patterns are
 141|     # dict/list/attribute access — passing a value into execute(), NOT SQLi.
 142|     # 3/3 revalidated FP, 0 TP. The real SQLi case (interpolation around the
 143|     # access) is already caught by the dedicated f-string/format patterns above.
 144| 
 145|     # Pandas
 146|     (r'read_sql_query\s*\(\s*f["\']', "Pandas read_sql_query with f-string", "python", False),
 147|     (r'read_sql\s*\(\s*f["\']', "Pandas read_sql with f-string", "python", False),
 148| 
 149|     # Two-step SQLi: query built by interpolation/concat in a SEPARATE statement
 150|     # from execute()/raw(). e.g. vuln-flask `str_query = "...%s..." % term`,
 151|     # pygoat `sql_query = "SELECT..." + name + ...` then `login.objects.raw(...)`.
 152|     # needs_ctx=True → require a taint source in nearby context (see detect()).
 153|     (r'["\'](?:SELECT|INSERT|UPDATE|DELETE).*%[sd]\b.*["\']\s*%',
 154|      "SQL %-formatting query building", "python", True),
 155|     (r'["\'](?:SELECT|INSERT|UPDATE|DELETE).*["\']\s*\+\s*(?!\s*["\'])',
 156|      "SQL string concat query building", "python", True),
 157| 
 158|     # ═══ JAVASCRIPT / TYPESCRIPT ═══════════════════════════════════════
 159| 
 160|     (r'\.(?:query|execute)\s*\(\s*`.*\$\{.*\}.*`', "Template literal SQL injection", "javascript", False),
 161|     (r'\.(?:query|execute)\s*\(\s*[\"\'].*[\"\']\s*\+\s*', "String concat SQL injection", "javascript", False),
 162|     (r'\.query\s*\(\s*.*SELECT.*\+', "query() with string concat", "javascript", False),
 163|     (r'\.execute\s*\(\s*.*INSERT.*\+', "execute() with INSERT concat", "javascript", False),
 164| 
 165|     # Sequelize
 166|     (r'sequelize\.query\s*\(\s*.*\$\{', "Sequelize query() with template literal", "javascript", False),
 167|     (r'\.findAll\s*\(\s*\{.*where.*:\s*.*\$\{', "Sequelize findAll with dynamic where", "javascript", False),
 168|     (r'\.query\s*\(\s*.*replacements.*\$\{', "Sequelize replacements injection", "javascript", False),
 169| 
 170|     # Knex
 171|     (r'knex\.raw\s*\(\s*`.*\$\{', "Knex raw() with template literal", "javascript", False),
 172|     (r'knex\s*\(.*\)\.whereRaw\s*\(', "Knex whereRaw() injection", "javascript", False),
 173| 
 174|     # MongoDB (NoSQL injection)
 175|     (r'\$where\s*:\s*(?:f["\']|`\$\{)', "MongoDB $where with interpolation", "javascript", False),
 176|     (r'\$regex\s*:\s*(?:request\.|req\.|params\[)', "MongoDB $regex from user input", "javascript", False),
 177|     (r'\.find\s*\(\s*\{\s*\$where\s*:', "MongoDB find() with $where", "javascript", False),
 178|     (r'\.find\s*\(\s*\{\s*\$expr\s*:', "MongoDB find() with $expr injection", "javascript", False),
 179| 
 180|     # ═══ PHP ═══════════════════════════════════════════════════════════
 181| 
 182|     (r'mysql_query\s*\(\s*["\'].*["\']\s*\.', "PHP mysql_query with concat", "php", False),
 183|     (r'mysqli_query\s*\(\s*.*["\']\s*\.', "PHP mysqli_query with concat", "php", False),
 184|     (r'mysqli::query\s*\(\s*.*["\']\s*\.', "PHP mysqli::query with concat", "php", False),
 185|     (r'PDO::query\s*\(\s*["\'].*["\']\s*\.', "PHP PDO::query with concat", "php", False),
 186|     (r'->prepare\s*\(\s*["\'].*["\']\s*\.', "PHP prepare() with concat", "php", False),
 187|     (r'DB::select\s*\(\s*["\'].*["\']\s*\.', "Laravel DB::select with concat", "php", False),
 188|     (r'DB::raw\s*\(\s*["\'].*["\']\s*\.', "Laravel DB::raw with concat", "php", False),
 189|     (r'DB::statement\s*\(\s*["\'].*["\']\s*\.', "Laravel DB::statement with concat", "php", False),
 190|     (r'pg_query\s*\(\s*.*["\']\s*\.', "PHP pg_query with concat", "php", False),
 191| 
 192|     # ═══ RUBY ══════════════════════════════════════════════════════════
 193| 
 194|     (r'\.(?:find_by_sql|find_by_sql)\s*\(\s*["\'].*#\{', "Rails find_by_sql with interpolation", "ruby", False),
 195|     (r'\.where\s*\(\s*["\'].*#\{', "Rails where() with string interpolation", "ruby", False),
 196|     (r'ActiveRecord::Base\.connection\.execute\s*\(\s*["\'].*#\{', "Rails execute() with interpolation", "ruby", False),
 197|     (r'\.(?:select_all|select_rows)\s*\(\s*["\'].*#\{', "Rails select_all with interpolation", "ruby", False),
 198|     (r'\.update_all\s*\(\s*["\'].*#\{', "Rails update_all with interpolation", "ruby", False),
 199|     (r'\.delete_all\s*\(\s*["\'].*#\{', "Rails delete_all with interpolation", "ruby", False),
 200| 
 201|     # ═══ JAVA ════════════════════════════════════════════════════════════
 202| 
 203|     (r'(?:Statement|PreparedStatement)\s*\.\s*execute(?:Query|Update)?\s*\(\s*["\'].*["\']\s*\+\s*',
 204|      "Java JDBC Statement with string concat", "java", False),
 205|     (r'String\s+\w+\s*=\s*["\']SELECT.*["\']\s*\+\s*\w+',
 206|      "Java SQL query built with string concatenation", "java", False),
 207|     (r'(?:jdbcTemplate|namedParameterJdbcTemplate)\.(?:query|update)\s*\(\s*["\'].*["\']\s*\+\s*',
 208|      "Spring JDBC template with string concat", "java", False),
 209|     (r'\.createQuery\s*\(\s*["\'].*["\']\s*\+\s*',
 210|      "JPA/Hibernate createQuery with string concat", "java", False),
 211|     (r'String\s+\w+\s*=\s*["\'](?:SELECT|INSERT|UPDATE|DELETE).*["\']\s*\+\s*\w+',
 212|      "Java SQL built with string concat (INSERT/UPDATE/DELETE)", "java", False),
 213|     (r'(?:Statement|PreparedStatement)\s*\.\s*execute(?:Query|Update)\s*\(\s*\w+\s*\)',
 214|      "Java JDBC executeQuery/executeUpdate with SQL variable", "java", False),
 215| 
 216|     # ═══ GO ═════════════════════════════════════════════════════════════
 217| 
 218|     (r'db\.(?:Query|Exec|QueryRow)\s*\(\s*(?:fmt\.Sprintf|".*"\s*\+\s*)',
 219|      "Go database/sql with fmt.Sprintf or string concat", "go", False),
 220|     (r'fmt\.Sprintf\s*\(\s*["\'](?:SELECT|INSERT|UPDATE|DELETE)',
 221|      "Go fmt.Sprintf building SQL query", "go", False),
 222| 
 223|     # ═══ C# ═════════════════════════════════════════════════════════════
 224| 
 225|     (r'new\s+SqlCommand\s*\(\s*["\'].*["\']\s*\+\s*',
 226|      "C# SqlCommand with string concat", "csharp", False),
 227|     (r'\.Execute(?:Reader|Scalar|NonQuery)\s*\(\s*\)',
 228|      "C# SqlCommand with string concat", "csharp", False),
 229|     (r'string\.Format\s*\(\s*["\'](?:SELECT|INSERT|UPDATE|DELETE)',
 230|      "C# string.Format building SQL query", "csharp", False),
 231| 
 232|     # ═══ RUST ═══════════════════════════════════════════════════════════
 233| 
 234|     (r'sqlx::query\s*\(\s*["\'].*["\']\s*\+\s*',
 235|      "Rust sqlx::query with string concat", "rust", False),
 236|     (r'sqlx::query_as\s*\(\s*["\'].*["\']\s*\+\s*',
 237|      "Rust sqlx::query_as with string concat", "rust", False),
 238| 
 239|     # ═══ NoSQL Injection ═══════════════════════════════════════════════
 240| 
 241|     (r'\$where\s*:\s*(?:f["\']|`\$\{)',
 242|      "MongoDB $where with string interpolation — NoSQL injection", "javascript", False),
 243|     (r'\$regex\s*:\s*(?:request\.|req\.|params\[)',
 244|      "MongoDB $regex from user input — ReDoS / NoSQL injection", "javascript", False),
 245|     (r'\.find\s*\(\s*\{\s*\$where\s*:',
 246|      "MongoDB find() with $where — NoSQL injection", "javascript", False),
 247|     (r'\.find_one_and_update\s*\(\s*\{\s*\$set\s*:',
 248|      "MongoDB find_one_and_update with $set injection", "javascript", False),
 249| ]
 250| 
 251| 
 252| # ── Build _PATTERNS with pattern_ids (deterministic) ───────────────────────
 253| 
 254| _PATTERNS: list[tuple[str, str, str, str, bool]] = _assign_ids(_RAW_PATTERNS)
 255| # Format: (pattern_id, regex, title, language, extra_context_required)
 256| 
 257| 
 258| # ── Sanitizer detection ────────────────────────────────────────────────────
 259| 
 260| _SANITIZER_PATTERNS = re.compile(
 261|     r'\b(?:ident|scrub|escape_identifier|quote_ident|_sqlite_ident|sanitize)'
 262|     r'|\.replace\([\"\']\\[\'\"][\"\'],\s*[\"\']\\1[\"\']\)'
 263|     r'|_safe_\w+',
 264|     re.IGNORECASE,
 265| )
 266| 
 267| _TAINT_SOURCE_PATTERNS = re.compile(
 268|     r'(?:request\.(?:args|form|values|json|data|GET|POST|COOKIE)|'
 269|     r'input\s*\(|sys\.argv|os\.environ\[|'
 270|     r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|'
 271|     r'\.(?:get_json|form_data|params)\s*\()',
 272|     re.IGNORECASE,
 273| )
 274| 
 275| 
 276| # Patterns that only represent SQLi when the query is *built by interpolation*.
 277| # A bare `execute(<collection>[idx])` (prebuilt query) or a hardcoded `IN [...]`
 278| # list inside a static query is NOT injection — skip when no interpolation is present.
 279| _INTERPOLATION_REQUIRED = {
 280|     "GS005-GEN-PY-008",  # Second-order SQLi from stored data
 281| }
 282| 
 283| _REAL_INTERPOLATION = re.compile(
 284|     r'f["\']|\.format\s*\(|["\']\s*%|\+\s*(?!\s*["\'])',
 285| )
 286| 
 287| 
 288| def _has_sanitizer(context: str) -> bool:
 289|     return bool(_SANITIZER_PATTERNS.search(context))
 290| 
 291| 
 292| def _has_taint_source(context: str) -> bool:
 293|     return bool(_TAINT_SOURCE_PATTERNS.search(context))
 294| 
 295| 
 296| def _get_disabled(ctx: AuditContext) -> set[str]:
 297|     """Get disabled pattern IDs from AuditContext (cached per scan)."""
 298|     try:
 299|         return ctx.get_disabled_patterns(RULE_ID)
 300|     except (AttributeError, Exception):
 301|         return set()
 302| 
 303| 
 304| # ── Core detection ─────────────────────────────────────────────────────────
 305| 
 306| def detect(ctx: AuditContext) -> list[Finding]:
 307|     """Detect SQL/NoSQL injection patterns with per-pattern tracking.
 308| 
 309|     v2.0: pattern_ids in metadata, location-based dedup, disabled patterns.
 310|     """
 311|     if RULE_ID in ctx.skipped_detectors:
 312|         return []
 313| 
 314|     disabled = _get_disabled(ctx)
 315|     findings: list[Finding] = []
 316| 
 317|     for fp in ctx.get_source_files():
 318|         # Skip DB migrations (Alembic/Flyway) — SQL there is DDL/DML on
 319|         # constants, not user-facing query construction.
 320|         if "migration" in fp.as_posix().lower():
 321|             continue
 322|         try:
 323|             content = ctx.read_file(fp)
 324|         except Exception:
 325|             continue
 326| 
 327|         lines = content.split("\n")
 328| 
 329|         # Group matches by (line, snippet) → one finding per location
 330|         locations: dict[tuple[int, str], dict] = {}
 331| 
 332|         for pid, regex, title, lang, needs_context in _PATTERNS:
 333|             if pid in disabled:
 334|                 continue
 335| 
 336|             exts = _LANG_EXTS.get(lang)
 337|             if exts is not None and fp.suffix not in exts:
 338|                 continue
 339| 
 340|             for m in re.finditer(regex, content, re.IGNORECASE):
 341|                 matched = m.group(0)
 342|                 line_no = content[:m.start()].count("\n") + 1
 343|                 snippet = matched[:200]
 344|                 line = lines[line_no - 1] if line_no <= len(lines) else ""
 345| 
 346|                 # Safety filters (preserved from v1)
 347|                 if "gsc:ignore" in line or "nosec" in line:
 348|                     continue
 349|                 if "PRAGMA" in line.upper():
 350|                     continue
 351|                 if "reply_text" in line:
 352|                     continue
 353|                 if "text(" in matched and "text(" in line and not _SQL_KEYWORDS.search(line):
 354|                     continue
 355|                 if not needs_context and len(_SQL_KEYWORDS.findall(line)) == 0:
 356|                     if not re.search(r'[%{}]|\$\{|\\+.*SELECT|f["\']', line):
 357|                         continue
 358|                 if re.search(r'(\?|%s)', line) and re.search(r'\.join\s*\(', line):
 359|                     continue
 360|                 if re.search(r'(?:%[sd]|\?|:\w+)\s*["\']\s*,\s*[\[({]', line):
 361|                     continue
 362|                 if pid in _INTERPOLATION_REQUIRED and not _REAL_INTERPOLATION.search(line):
 363|                     continue
 364|                 if needs_context:
 365|                     _ctx = "\n".join(lines[max(0, line_no - 150):line_no + 1])
 366|                     if not _has_taint_source(_ctx):
 367|                         continue
 368| 
 369|                 key = (line_no, snippet)
 370|                 if key not in locations:
 371|                     locations[key] = {"title": title, "pattern_ids": [],
 372|                                       "lang": lang, "line": line}
 373|                 locations[key]["pattern_ids"].append(pid)
 374| 
 375|         # Build findings from grouped locations
 376|         for (line_no, snippet), data in locations.items():
 377|             severity = "CRITICAL"
 378|             if "NoSQL" in data["title"] or "read_sql" in data["title"]:
 379|                 severity = "HIGH"
 380|             if "format!" in data["title"]:
 381|                 severity = "HIGH"
 382| 
 383|             f = make_finding(
 384|                 rule_id=RULE_ID,
 385|                 title=data["title"],
 386|                 severity=severity,
 387|                 confidence=0.85,
 388|                 file=str(fp),
 389|                 line=line_no,
 390|                 snippet=snippet,
 391|                 metadata={
 392|                     "pattern_ids": data["pattern_ids"],
 393|                     "language": data["lang"],
 394|                 },
 395|             )
 396|             if f is None:
 397|                 continue
 398| 
 399|             # Downgrade interpolated SQL if sanitizer or no taint source
 400|             is_interpolated = any(k in f["title"].lower() for k in ("f-string", "format", "%-formatting", "concat", "interpolation", "template literal"))
 401|             if f["severity"] == "CRITICAL" and is_interpolated:
 402|                 context = "\n".join(lines[max(0, line_no - 15):line_no])
 403|                 if _has_sanitizer(context):
 404|                     f["severity"] = "LOW"
 405|                     f["title"] = f["title"] + " [sanitized — verify manually]"
 406|                 elif not _has_taint_source(context):
 407|                     f["severity"] = "MEDIUM"
 408|                     f["title"] = f["title"] + " [no user input — verify]"
 409| 
 410|             findings.append(f)
 411| 
 412|     return findings
```

---

### GS007 — `gs007_idor.py` (echelon 2, noise_tier `normal`, 250 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS007 — Broken Access Control: IDOR + BAC patterns.
   7| 
   8| Detects:
   9| - Direct object reference without ownership/permission check (IDOR)
  10| - Sequential/predictable ID enumeration (auto-increment, no UUID)
  11| - Missing tenant/organization isolation (cross-org access)
  12| - Support/admin/internal panel routes without auth
  13| - Unprotected file/attachment download endpoints
  14| - Operations on behalf of other users/orgs (create/edit/subscribe)
  15| 
  16| OWASP A01:2021 — Broken Access Control.
  17| Inspired by: Meta $78K bounty (2026) — chained BAC in support infrastructure.
  18| """
  19| 
  20| import re
  21| from pathlib import Path
  22| 
  23| from . import AuditContext, Finding
  24| 
  25| RULE_ID = "GS007"
  26| ECHELON = 2
  27| NOISE_TIER = "normal"
  28| 
  29| # ── Patterns ─────────────────────────────────────────────────────────────────
  30| 
  31| _PATTERNS: list[tuple[str, str]] = [
  32|     # ── IDOR: Direct DB access ─────────────────────────────────────────────
  33|     # Python/Django: direct get() without permission check
  34|     (r'\.objects\.get\s*\(\s*pk\s*=\s*request\.', "Django direct PK lookup without auth check"),
  35|     (r'\.objects\.get\s*\(\s*id\s*=\s*request\.', "Django direct ID lookup without auth check"),
  36|     (r'\.objects\.filter\s*\(\s*pk\s*=\s*request\.', "Django direct PK filter without auth check"),
  37|     (r'\.objects\.(?:get|filter)\s*\(\s*\w+\s*=\s*request\.(?:GET|POST|COOKIES|args|data|query_params)', "Django object lookup keyed on request input — verify ownership"),
  38| 
  39|     # FastAPI: path parameter used directly in DB without auth
  40|     (r'@app\.\w+\(.*\{.*id.*\}.*\)\s*\n\s*def\s+\w+\(.*\):\s*\n\s*(?!.*current_user|.*Depends)', "FastAPI route without auth on ID param"),
  41| 
  42|     # Rails: find(params[:id]) without ownership check
  43|     (r'\.find\s*\(\s*params\s*\[\s*:id\s*\]\s*\)\s*\n(?!.*current_user|.*authenticate)', "Rails find(params[:id]) without auth"),
  44| 
  45|     # Express.js: req.params.id used directly in DB without auth middleware
  46|     (r'(?:findById|findByPk|findOne)\s*\(\s*req\.params\.\w+\s*\)', "Express direct ID lookup without auth check"),
  47|     # Laravel: Model::find($request->id) without auth
  48|     (r'(?:\w+)::find\s*\(\s*\$request->\w+\s*\)', "Laravel Model::find without auth check"),
  49| 
  50|     # SQL ORDER BY / LIMIT from request params
  51|     (r'(?:ORDER\s+BY|LIMIT|OFFSET)\s+.*request\.(?:args|GET|POST)\s*\[', "SQL clause from unsanitized request params"),
  52| 
  53|     # ── SEQUENTIAL ID ENUMERATION ──────────────────────────────────────────
  54|     # Auto-increment PK in schema (enables enumeration) — word boundaries to avoid matching serializers/serialize
  55|     (r'\b(?:AUTO_INCREMENT|AUTOINCREMENT|IDENTITY\s*\(\s*1\s*,\s*1\s*\)|nextval\s*\()', "Auto-increment PK enables ID enumeration (consider UUID)"),
  56|     # PostgreSQL SERIAL/BIGSERIAL — with word boundaries (NOT serializers!)
  57|     (r'\b(?:SERIAL|BIGSERIAL)\b', "PostgreSQL SERIAL PK enables ID enumeration"),
  58|     # Integer ID from request without UUID validation
  59|     (r'int\s*\(\s*(?:request\.(?:args|GET|POST|params))\s*\[', "Integer ID from request — predictable, enables enumeration"),
  60|     # Loop iterating through sequential IDs
  61|     (r'for\s+\w+\s+in\s+range\s*\(.*(?:id|ticket|order|user_id)', "Sequential ID iteration (potential enumeration attack)"),
  62| 
  63|     # ── CROSS-TENANT/ORG ISOLATION ─────────────────────────────────────────
  64|     # Query without tenant/org filter
  65|     (r'\.filter\s*\(\s*(?!.*org|.*tenant|.*organization).*\buser\s*=\s*request\.user\b', "User-scoped query missing org/tenant filter — cross-org access possible"),
  66|     # Multi-tenant app: no tenant_id in WHERE clause
  67|     (r'SELECT\s+.*FROM\s+\w+\s+WHERE\s+(?!.*tenant_id|.*org_id|.*organization_id).*\buser_id\s*=', "SQL query filtered by user_id only — missing tenant isolation"),
  68|     # FastAPI: Depends(get_current_user) without Depends(get_current_org)
  69|     (r'Depends\s*\(\s*get_current_user\s*\)\s*(?!.*Depends\s*\(\s*get_current_org)', "FastAPI with user auth but missing organization auth"),
  70| 
  71|     # ── ADMIN/SUPPORT PANEL EXPOSURE ───────────────────────────────────────
  72|     # Admin routes without auth decorator
  73|     (r'@(?:app|router|bp)\.\w+\(\s*[\'\"]/(?:admin|support|internal|staff|moderation)\b', "Admin/support route — verify auth decorator is present"),
  74|     # Django admin-like views without @staff_member_required
  75|     (r'def\s+\w+admin\w*\s*\(request.*\):\s*\n\s*(?!.*@\w+_required|.*permission)', "Django admin view without permission decorator"),
  76|     # Flask blueprint for admin without @login_required
  77|     (r"@\w+_blueprint\.route\s*\(\s*[\'\"]/(?:admin|support|internal)", "Flask admin/support blueprint route — verify auth"),
  78| 
  79|     # ── FILE/ATTACHMENT DOWNLOAD ───────────────────────────────────────────
  80|     # File download endpoint with ID param, no ownership check
  81|     (r'@(?:app|router)\.\w+\(\s*[\'\"].*(?:attachment|file|download|media).*\{.*\w+.*\}', "File/attachment download endpoint — verify ownership check"),
  82|     # Django FileResponse with path from request
  83|     (r'FileResponse\s*\(.*request\.(?:GET|POST).*\[', "File download path from request param — verify access control"),
  84|     # Express: res.sendFile with req.params
  85|     (r'(?:sendFile|download)\s*\(.*req\.(?:params|query)\.', "Express file send from request params — verify auth"),
  86| 
  87|     # ── TICKET/ORDER OPERATIONS ────────────────────────────────────────────
  88|     # Create/update on behalf of another org
  89|     (r'(?:create|update|delete|save)\s*\(.*request\.(?:data|body|POST).*org', "Ticket mutation — verify org membership before operation"),
  90|     # Adding subscribers/participants without permission check
  91|     (r'\badd_subscriber\b\s*\(', "Add subscriber/member operation — verify caller permission"),
  92|     (r'\badd_participant\b\s*\(', "Add participant operation — verify caller permission"),
  93|     # Status transition without ownership check
  94|     (r'(?:status|state)\s*=\s*request\.(?:data|POST|body)\[.*[\"\'](?:status|state)', "Status change from request — verify caller owns this object"),
  95| 
  96|     # ── BATCH OPERATIONS (Gen+Eval PASS #1) ───────────────────────────────
  97|     # Bulk create/update/delete without ownership check (Django, Sequelize, Mongoose, Laravel)
  98|     (r'\b(?:bulk_create|bulk_update|insertMany|insert_many|bulkWrite|batchPut|batchDelete|bulk_save_objects)\s*\(', "Batch operation without ownership check"),
  99| 
 100|     # ── HTTP METHOD OVERRIDE (Gen+Eval PASS #4) ──────────────────────────
 101|     # Method override bypass: X-HTTP-Method / _method → обход ACL
 102|     (r'\b(?:HTTP_METHOD_OVERRIDE|X-HTTP-Method|X-HTTP-Method-Override)\b', "HTTP Method Override header — potential ACL bypass"),
 103|     (r'\b_method\b\s*=', "HTTP method override via _method parameter — potential ACL bypass"),
 104| 
 105|     # ── FINTECH IDOR (2026 Pentest) ───────────────────────────────────────
 106|     # Payment method access without ownership check
 107|     (r'(?:payment_method|PaymentMethod|card|Card)\s*\.\s*(?:get|find|objects\.get)\s*\(\s*(?:id|pk)\s*=\s*',
 108|      "Payment method/card lookup — verify ownership before exposing"),
 109|     # Transaction/statement access by sequential ID
 110|     (r'(?:transaction|Transaction|statement|Statement)\s*\.\s*(?:get|find|objects\.get)\s*\(\s*.*request\.',
 111|      "Transaction/statement lookup from request — verify account ownership"),
 112|     # Bank account operations without ownership verification
 113|     (r'(?:bank_account|BankAccount|account)\s*\.\s*(?:get|find|objects\.get)\s*\(\s*(?:id|pk|number)\s*=',
 114|      "Bank account access — verify customer ownership"),
 115|     # Invoice/bill access by ID
 116|     (r'(?:invoice|Invoice|bill|Bill)\s*\.\s*(?:get|find|objects\.get)\s*\(\s*(?:id|pk|number)\s*=\s*request',
 117|      "Invoice/bill access by request param — verify payer/recipient ownership"),
 118|     # Balance/portfolio lookup by user ID (no auth check)
 119|     (r'(?:balance|Balance|portfolio|Portfolio)\s*\.\s*(?:get|find|objects\.get)\s*\(\s*(?:user_id|account_id)\s*=\s*request',
 120|      "Balance lookup by user_id from request — verify caller is the owner"),
 121| ]
 122| 
 123| # Skip patterns (legitimate use cases)
 124| SKIP_PATTERNS = [
 125|     r'login_required',
 126|     r'permission_required',
 127|     r'@authenticated',
 128|     r'current_user',
 129|     r'request\.user\.',
 130|     r'user\s*=\s*request\.user\b',
 131|     r'\.filter\s*\(.*user\s*=',
 132|     r'\.filter\s*\(.*owner\s*=',
 133|     r'\.filter\s*\(.*org\s*=',
 134|     r'\.filter\s*\(.*tenant\s*=',
 135|     r'\.filter\s*\(.*organization\s*=',
 136|     r'is_authenticated',
 137|     r'has_permission\s*\(',
 138|     r'has_perm\s*\(',
 139|     r'user_passes_test',
 140|     r'@staff_member_required',
 141|     r'@admin_required',
 142|     r'@role_required',
 143|     r'uuid\s*\(\s*',
 144|     r'UUID\s*\(\s*',
 145|     r'isinstance\s*\(.*UUID',
 146|     r'requireAuth|require_auth|withAuth|with_auth',
 147|     r'middleware\s*\(\s*[\'\"]auth[\'\"]\s*\)',
 148|     r'@UseGuards\s*\(\s*AuthGuard',
 149|     r'@Protected\s*\(',
 150|     r'_enforce_\w+',
 151|     r'check_ownership\s*\(',
 152|     r'check_object_permission\s*\(',
 153|     r'has_object_permission\s*\(',
 154|     r'_check_access\s*\(',
 155| ]
 156| 
 157| 
 158| def detect(ctx: AuditContext) -> list[Finding]:
 159|     """Detect IDOR + BAC patterns — object references without auth checks."""
 160|     if "GS007" in ctx.skipped_detectors:
 161|         return []
 162| 
 163|     findings: list[Finding] = []
 164|     for fp in ctx.get_source_files(extensions=(".py", ".rb", ".js", ".ts", ".php", ".sql", ".java", ".go")):
 165|         # Skip vendor/minified/static bundles
 166|         fname = fp.name.lower()
 167|         if any(x in fname for x in (".min.", "-bundle", "bundle.", "vendor", ".pack.")):
 168|             continue
 169|         if "static/" in str(fp) and (fname.endswith(".min.js") or "bundle" in fname):
 170|             continue
 171|         content = ctx.read_file(fp)
 172|         for pattern, title in _PATTERNS:
 173|             for m in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
 174|                 line_no = content[:m.start()].count("\n") + 1
 175|                 line_text = content.split("\n")[line_no - 1].strip()
 176|                 if "gsc:ignore" in line_text:
 177|                     continue
 178| 
 179|                 # Check surrounding context for auth checks
 180|                 ctx_start = max(0, m.start() - 300)
 181|                 ctx_end = min(len(content), m.end() + 150)
 182|                 surrounding = content[ctx_start:ctx_end]
 183| 
 184|                 # Skip if auth check is nearby
 185|                 if any(re.search(s, surrounding, re.I) for s in SKIP_PATTERNS):
 186|                     continue
 187| 
 188|                 # Determine severity based on pattern category
 189|                 severity = "HIGH"
 190|                 if "admin" in title.lower() or "support" in title.lower():
 191|                     severity = "CRITICAL"
 192|                 elif "enumeration" in title.lower() or "auto-increment" in title.lower() or "SERIAL" in title:
 193|                     severity = "INFO"  # facilitator, not vulnerability on its own
 194| 
 195|                 findings.append(Finding(
 196|                     rule_id=RULE_ID,
 197|                     category=severity,
 198|                     title=title,
 199|                     file_path=str(fp),
 200|                     line_number=line_no,
 201|                     detail=f"Line {line_no}: {line_text[:120]}",
 202|                     fix_suggestion=_get_fix_suggestion(title),
 203|                     references=[
 204|                         "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/",
 205|                         "https://whiteauth.com/2026/07/17/broken-access-control-in-meta-com-support-infrastructure/",
 206|                     ],
 207|                 ))
 208| 
 209|     return findings
 210| 
 211| 
 212| def _get_fix_suggestion(title: str) -> str:
 213|     """Return context-aware fix suggestion based on pattern type."""
 214|     if "enumeration" in title.lower() or "auto-increment" in title.lower():
 215|         return (
 216|             "Use UUID/GUID instead of auto-increment IDs for external-facing resources. "
 217|             "If sequential IDs are required, add rate limiting and ownership checks."
 218|         )
 219|     elif "tenant" in title.lower() or "org" in title.lower() or "cross-org" in title.lower():
 220|         return (
 221|             "Add tenant_id/org_id filter to all queries. "
 222|             "Verify current_user belongs to the same organization as the requested resource. "
 223|             "Implement organization-scoped querysets."
 224|         )
 225|     elif "admin" in title.lower() or "support" in title.lower():
 226|         return (
 227|             "Add authentication AND authorization decorators to admin/support routes. "
 228|             "Implement role-based access control (RBAC). "
 229|             "Consider IP allowlisting for admin panels."
 230|         )
 231|     elif "file" in title.lower() or "attachment" in title.lower() or "download" in title.lower():
 232|         return (
 233|             "Verify file ownership before serving. Use signed URLs with expiry. "
 234|             "Implement access control check: does the requesting user own/ have permission to this file?"
 235|         )
 236|     elif "ticket" in title.lower() or "subscriber" in title.lower() or "status" in title.lower():
 237|         return (
 238|             "Verify the caller has permission to perform this operation on this object. "
 239|             "Check organization membership and role before allowing mutations. "
 240|             "Log all administrative operations for audit trail."
 241|         )
 242|     else:
 243|         return (
 244|             "Verify the current user has permission to access this object. "
 245|             "Check ownership: filter by user_id or check object ownership "
 246|             "before returning data."
 247|         )
 248| 
 249| 
 250| description = "Broken Access Control — IDOR, sequential ID enumeration, cross-tenant access, admin panel exposure, unprotected file downloads, unauthorized ticket operations"
```

---

### GS008 — `gs008_dead_code.py` (echelon 1, noise_tier `normal`, 163 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS008 — Dead code: declared but never used.
   7| 
   8| Detects:
   9| - Module-level UPPER_CASE constants referenced only once (declaration)
  10| - Feature flags assigned but never read (VAR = os.environ.get('FLAG') → VAR unused)
  11| 
  12| Inspired by ATR_TP_LEVELS bug (2026-06-28): constants declared, never used,
  13| causing ATR-based TP to never fire.
  14| """
  15| 
  16| import ast
  17| import re
  18| from pathlib import Path
  19| 
  20| from . import AuditContext, Finding
  21| 
  22| RULE_ID = "GS008"
  23| ECHELON = 1
  24| 
  25| # Files to skip for dead-code analysis (test files, __init__ with exports)
  26| _SKIP_PATTERNS = [
  27|     "test_", "_test.", "conftest.py",
  28|     "__init__.py",  # __init__ constants are exports, not dead code
  29| ]
  30| 
  31| # Minimum constant name length to consider
  32| _MIN_CONSTANT_LEN = 4
  33| 
  34| # Known patterns that are never dead code
  35| _ALWAYS_USED = {
  36|     "__all__", "__version__", "__author__", "__doc__", "__file__",
  37| }
  38| 
  39| 
  40| def _extract_constants(source: str) -> list[tuple[str, str, int]]:
  41|     """Extract module-level UPPER_CASE assignments with line numbers."""
  42|     constants = []
  43|     try:
  44|         tree = ast.parse(source)
  45|     except SyntaxError:
  46|         return constants
  47| 
  48|     for node in ast.iter_child_nodes(tree):
  49|         if not isinstance(node, ast.Assign):
  50|             continue
  51|         for target in node.targets:
  52|             if not isinstance(target, ast.Name):
  53|                 continue
  54|             name = target.id
  55|             if not name.isupper() or len(name) < _MIN_CONSTANT_LEN:
  56|                 continue
  57|             if name in _ALWAYS_USED or name.startswith("__"):
  58|                 continue
  59|             line = node.lineno
  60|             line_text = source.split("\n")[line - 1].strip() if source else ""
  61|             constants.append((name, line_text[:120], line))
  62|     return constants
  63| 
  64| 
  65| def _count_occurrences(name: str, source: str) -> int:
  66|     """Count whole-word occurrences of name in source."""
  67|     return len(re.findall(r"\b" + re.escape(name) + r"\b", source))
  68| 
  69| 
  70| def _is_library_module(filepath: Path, content: str) -> tuple[bool, bool]:
  71|     """Check if file is a library module (not application code).
  72|     Returns (is_library, is_main_app).
  73|     Library modules export constants for consumers — dead constant
  74|     detection is noisy here. Feature flags still checked."""
  75|     is_library = (filepath.parent / "__init__.py").exists()
  76|     is_main = bool(re.search(
  77|         r'if\s+__name__\s*==\s*["\']__main__["\']\s*:', content
  78|     ))
  79|     return is_library, is_main
  80| 
  81| 
  82| def detect(ctx: AuditContext) -> list[Finding]:
  83|     """Find dead code in Python source files."""
  84|     if "GS008" in ctx.skipped_detectors:
  85|         return []
  86| 
  87|     findings: list[Finding] = []
  88| 
  89|     for fp in ctx.get_files(extensions=(".py",)):
  90|         # Skip test/init files
  91|         fname = fp.name
  92|         if any(fname.startswith(p) or p in fname for p in _SKIP_PATTERNS):
  93|             continue
  94|         if ctx.is_test_file(fp) or ctx.is_non_code_file(fp):
  95|             continue
  96| 
  97|         content = ctx.read_file(fp)
  98|         if not content:
  99|             continue
 100| 
 101|         # Library modules: skip constant detection (exports = legitimate),
 102|         # but still check feature flags (they're application concerns)
 103|         is_library, is_main = _is_library_module(fp, content)
 104| 
 105|         # ── Check 1: Dead UPPER_CASE constants ──
 106|         # Skip for library modules without a main guard — exported
 107|         # constants are used by consumers, not within the same file.
 108|         if not is_library or is_main:
 109|             for name, line_text, line_no in _extract_constants(content):
 110|                 occurrences = _count_occurrences(name, content)
 111|                 if occurrences == 1:
 112|                     if any(x in name for x in (
 113|                         "FILE", "PATH", "DIR", "_KEY", "_SECRET",
 114|                         "_URL", "_TOKEN", "_PASSWORD"
 115|                     )):
 116|                         continue
 117| 
 118|                     findings.append(Finding(
 119|                         rule_id=RULE_ID,
 120|                         category="LOW",
 121|                         title=f"Dead constant: {name} — declared but never read",
 122|                         file_path=str(fp),
 123|                         line_number=line_no,
 124|                         detail=f"Line {line_no}: {line_text}",
 125|                         fix_suggestion=(
 126|                             f"Remove '{name}' or reference it in the code. "
 127|                             f"If this is an exported constant, move it to __init__.py."
 128|                         ),
 129|                         references=[
 130|                             "dead-code-audit skill",
 131|                         ],
 132|                     ))
 133| 
 134|         # ── Check 2: Feature flags assigned but never read ──
 135|         for m in re.finditer(
 136|             r"^(\w+)\s*=\s*os\.environ\.get\(['\"](\w+)['\"]",
 137|             content, re.MULTILINE,
 138|         ):
 139|             var_name = m.group(1)
 140|             flag_name = m.group(2)
 141|             if flag_name.startswith("BYBIT_") or flag_name.startswith("HERMES_"):
 142|                 count = _count_occurrences(var_name, content)
 143|                 if count == 1:
 144|                     findings.append(Finding(
 145|                         rule_id=RULE_ID,
 146|                         category="MEDIUM",
 147|                         title=f"Dead feature flag: {var_name} = os.environ.get('{flag_name}') — never read",
 148|                         file_path=str(fp),
 149|                         line_number=content[:m.start()].count("\n") + 1,
 150|                         detail=f"Feature flag '{flag_name}' assigned but never used",
 151|                         fix_suggestion=(
 152|                             f"Either use {var_name} in a condition, or remove the flag."
 153|                         ),
 154|                         references=[
 155|                             "dead-code-audit skill",
 156|                             "ATR_TP_ENABLED precedent (auto_tp.py)",
 157|                         ],
 158|                     ))
 159| 
 160|     return findings
 161| 
 162| 
 163| description = "Dead code: constants and feature flags declared but never used"
```

---

### GS009 — `gs009_supply_chain.py` (echelon 2, noise_tier `normal`, 184 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS009 — Supply Chain Scanner (Bumblebee integration).
   7| 
   8| Scans developer endpoint for:
   9| - Package manager artifacts (npm, PyPI, Go, Ruby, Composer, Homebrew)
  10| - Editor extensions (VS Code, Cursor, Windsurf)
  11| - MCP configurations
  12| - Browser extensions
  13| - Agent skills
  14| 
  15| Delegates to bumblebee CLI (Perplexity, Apache 2.0).
  16| """
  17| import json
  18| import subprocess
  19| import os
  20| from typing import List, Optional
  21| 
  22| from . import Finding
  23| 
  24| RULE_ID = "GS009"
  25| ECHELON = 2  # Security echelon — supply chain is a real threat vector
  26| SEVERITY = "HIGH"
  27| CATEGORY = "supply-chain"
  28| description = (
  29|     "Supply chain scanner: detects packages, editor extensions, MCP configs, "
  30|     "and developer-tool metadata across package ecosystems (npm, PyPI, Go, "
  31|     "Ruby, Composer, Homebrew, MCP, editor-extension, browser-extension, agent-skill). "
  32|     "Powered by Perplexity Bumblebee."
  33| )
  34| 
  35| BUMBLEBEE_BIN = os.path.expanduser("~/go/bin/bumblebee")
  36| 
  37| 
  38| def _find_bumblebee() -> Optional[str]:
  39|     """Locate bumblebee binary."""
  40|     if os.path.isfile(BUMBLEBEE_BIN) and os.access(BUMBLEBEE_BIN, os.X_OK):
  41|         return BUMBLEBEE_BIN
  42|     # Try PATH
  43|     for path in os.environ.get("PATH", "").split(":"):
  44|         candidate = os.path.join(path, "bumblebee")
  45|         if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
  46|             return candidate
  47|     return None
  48| 
  49| 
  50| def detect(ctx) -> List[Finding]:
  51|     """Scan with Bumblebee and convert to GSC findings."""
  52|     findings: List[Finding] = []
  53|     
  54|     bumblebee = _find_bumblebee()
  55|     if not bumblebee:
  56|         findings.append(Finding(
  57|             rule_id=RULE_ID,
  58|             severity="LOW",
  59|             category=CATEGORY,
  60|             echelon=ECHELON,
  61|             file="N/A",
  62|             line=0,
  63|             message="Bumblebee not installed. Install: go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest",
  64|             fix_suggestion="Run: go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest",
  65|             references=["https://github.com/perplexityai/bumblebee"],
  66|         ))
  67|         return findings
  68| 
  69|     try:
  70|         # Run bumblebee on the project directory
  71|         scan_dir = str(ctx.path) if getattr(ctx, "path", None) else os.getcwd()
  72|         cmd = [
  73|             bumblebee, "scan",
  74|             "--profile", "baseline",
  75|             "--root", scan_dir,
  76|             "--emit-summary",
  77|         ]
  78|         
  79|         result = subprocess.run(
  80|             cmd,
  81|             capture_output=True,
  82|             text=True,
  83|             timeout=30,
  84|             env={**os.environ, "PATH": os.environ.get("PATH", "") + ":/usr/local/go/bin"},
  85|         )
  86|         
  87|         if result.returncode != 0:
  88|             findings.append(Finding(
  89|                 rule_id=RULE_ID,
  90|                 severity="LOW",
  91|                 category=CATEGORY,
  92|                 echelon=ECHELON,
  93|                 file="N/A",
  94|                 line=0,
  95|                 message=f"Bumblebee scan failed: {result.stderr[:200]}",
  96|                 fix_suggestion="Check Bumblebee installation and permissions.",
  97|                 references=["https://github.com/perplexityai/bumblebee"],
  98|             ))
  99|             return findings
 100| 
 101|         # Parse JSON lines
 102|         packages_by_eco: dict[str, list[dict]] = {}
 103|         for line in result.stdout.strip().split("\n"):
 104|             if not line:
 105|                 continue
 106|             try:
 107|                 record = json.loads(line)
 108|             except json.JSONDecodeError:
 109|                 continue
 110|             
 111|             record_type = record.get("record_type", "")
 112|             if record_type == "package":
 113|                 eco = record.get("ecosystem", "unknown")
 114|                 packages_by_eco.setdefault(eco, []).append(record)
 115|             elif record_type == "scan_summary":
 116|                 summary = record
 117|         
 118|         # Report interesting ecosystems
 119|         interesting = {"mcp", "editor-extension", "browser-extension", "agent-skill"}
 120|         for eco, pkgs in sorted(packages_by_eco.items()):
 121|             count = len(pkgs)
 122|             if eco in interesting:
 123|                 for pkg in pkgs:
 124|                     findings.append(Finding(
 125|                         rule_id=RULE_ID,
 126|                         severity="MEDIUM" if eco == "mcp" else "LOW",
 127|                         category=CATEGORY,
 128|                         echelon=ECHELON,
 129|                         file=pkg.get("source_file", "N/A"),
 130|                         line=0,
 131|                         message=f"[{eco}] {pkg['package_name']}@{pkg.get('version', '?')} — {pkg.get('source_type', '?')}",
 132|                         fix_suggestion=f"Review {eco} package: {pkg['package_name']}",
 133|                         references=[f"https://github.com/perplexityai/bumblebee"],
 134|                     ))
 135|             else:
 136|                 # Summary for non-interesting ecosystems
 137|                 findings.append(Finding(
 138|                     rule_id=RULE_ID,
 139|                     severity="LOW",
 140|                     category=CATEGORY,
 141|                     echelon=ECHELON,
 142|                     file=f"{scan_dir}/",
 143|                     line=0,
 144|                     message=f"[{eco}] {count} packages found (Bumblebee baseline scan)",
 145|                     fix_suggestion="Review supply chain exposure. Use --exposure-catalog for threat intel matching.",
 146|                     references=["https://github.com/perplexityai/bumblebee"],
 147|                 ))
 148|         
 149|         if not findings:
 150|             findings.append(Finding(
 151|                 rule_id=RULE_ID,
 152|                 severity="INFO",
 153|                 category=CATEGORY,
 154|                 echelon=ECHELON,
 155|                 file="N/A",
 156|                 line=0,
 157|                 message="Bumblebee scan completed — no packages found.",
 158|                 fix_suggestion="",
 159|             ))
 160|             
 161|     except subprocess.TimeoutExpired:
 162|         findings.append(Finding(
 163|             rule_id=RULE_ID,
 164|             severity="LOW",
 165|             category=CATEGORY,
 166|             echelon=ECHELON,
 167|             file="N/A",
 168|             line=0,
 169|             message="Bumblebee scan timed out (>30s).",
 170|             fix_suggestion="Consider narrowing scan scope with --root or --ecosystem.",
 171|         ))
 172|     except Exception as e:
 173|         findings.append(Finding(
 174|             rule_id=RULE_ID,
 175|             severity="LOW",
 176|             category=CATEGORY,
 177|             echelon=ECHELON,
 178|             file="N/A",
 179|             line=0,
 180|             message=f"Bumblebee error: {e}",
 181|             fix_suggestion="Check Bumblebee binary and Go installation.",
 182|         ))
 183| 
 184|     return findings
```

---

### GS010 — `gs010_ssh_hardening.py` (echelon 2, noise_tier `normal`, 152 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS010 — Weak SSH Configuration Detector
   7| Echelon: 2 (SECURITY)
   8| Category: CRITICAL
   9| 
  10| Detects dangerous SSH server configurations:
  11| - PermitRootLogin without forced-commands-only
  12| - PasswordAuthentication enabled without 2FA
  13| - Empty AllowedUsers/AllowedGroups
  14| - Weak ciphers/macs/kex
  15| - X11Forwarding enabled
  16| - PermitUserEnvironment enabled (LD_PRELOAD vector)
  17| - AgentForwarding enabled
  18| - MaxAuthTries too high (>6)
  19| 
  20| Sources: SSH Hardening & Offensive Mastery (Redteam Kit)
  21| """
  22| from . import AuditContext, Finding
  23| 
  24| RULE_ID = "GS010"
  25| ECHELON = 2
  26| description = "Weak SSH server configuration — dangerous sshd_config settings"
  27| 
  28| 
  29| def detect(ctx: AuditContext) -> list[Finding]:
  30|     if "GS010" in ctx.skipped_detectors:
  31|         return []
  32|     findings = []
  33| 
  34|     # Only check sshd_config files
  35|     for fp in ctx.get_source_files():
  36|         if fp.name not in ("sshd_config", "sshd_config.dist", "sshd_config.template"):
  37|             continue
  38|         if fp.suffix in (".md", ".txt", ".org", ".rst"):
  39|             continue  # Skip documentation
  40| 
  41|         try:
  42|             content = fp.read_text()
  43|         except Exception:
  44|             continue
  45| 
  46|         lines = content.split("\n")
  47| 
  48|         for lineno, line in enumerate(lines, 1):
  49|             stripped = line.strip()
  50| 
  51|             # Skip comments and empty lines
  52|             if not stripped or stripped.startswith("#"):
  53|                 continue
  54| 
  55|             # CRITICAL: PermitRootLogin without forced-commands-only
  56|             if "PermitRootLogin" in stripped and "without-password" not in stripped.replace(" ", "").lower() \
  57|                and "prohibit-password" not in stripped.replace(" ", "").lower() \
  58|                and "forced-commands-only" not in stripped.replace(" ", "").lower():
  59|                 if "yes" in stripped.lower().split() or "yes" == stripped.split()[-1].lower():
  60|                     findings.append(Finding(
  61|                         rule_id=RULE_ID,
  62|                         file_path=str(fp.relative_to(ctx.path)),
  63|                         line=lineno,
  64|                         severity="CRITICAL",
  65|                         title="SSH root login enabled",
  66|                         detail=f"PermitRootLogin is set to 'yes' — allows direct root SSH access. "
  67|                                f"Use 'prohibit-password' or 'forced-commands-only'.",
  68|                         fix_suggestion="Set 'PermitRootLogin prohibit-password' or 'PermitRootLogin no'",
  69|                         references=["SSH Hardening & Offensive Mastery §3.1.3"]
  70|                     ))
  71| 
  72|             # HIGH: PasswordAuthentication enabled (weak auth)
  73|             if "PasswordAuthentication" in stripped:
  74|                 parts = stripped.lower().split()
  75|                 if "yes" in parts:
  76|                     findings.append(Finding(
  77|                         rule_id=RULE_ID,
  78|                         file_path=str(fp.relative_to(ctx.path)),
  79|                         line=lineno,
  80|                         severity="HIGH",
  81|                         title="SSH password authentication enabled",
  82|                         detail="PasswordAuthentication yes — vulnerable to brute-force and credential stuffing. "
  83|                                "Use key-based authentication + 2FA instead.",
  84|                         fix_suggestion="Set 'PasswordAuthentication no' and use SSH keys",
  85|                         references=["SSH Hardening & Offensive Mastery §3.1.7", "Fail2Ban §3.2.3.1"]
  86|                     ))
  87| 
  88|             # HIGH: PermitUserEnvironment enabled (LD_PRELOAD attack vector)
  89|             if "PermitUserEnvironment" in stripped:
  90|                 if "yes" in stripped.lower().split():
  91|                     findings.append(Finding(
  92|                         rule_id=RULE_ID,
  93|                         file_path=str(fp.relative_to(ctx.path)),
  94|                         line=lineno,
  95|                         severity="HIGH",
  96|                         title="SSH user environment enabled — LD_PRELOAD vector",
  97|                         detail="PermitUserEnvironment yes allows users to set environment variables like "
  98|                                "LD_PRELOAD, which can lead to privilege escalation. CVE-2018-15473 related.",
  99|                         fix_suggestion="Set 'PermitUserEnvironment no'",
 100|                         references=["SSH Hardening & Offensive Mastery §4.1.4", "CVE-2018-15473"]
 101|                     ))
 102| 
 103|             # MEDIUM: X11Forwarding enabled
 104|             if "X11Forwarding" in stripped:
 105|                 if "yes" in stripped.lower().split():
 106|                     findings.append(Finding(
 107|                         rule_id=RULE_ID,
 108|                         file_path=str(fp.relative_to(ctx.path)),
 109|                         line=lineno,
 110|                         severity="MEDIUM",
 111|                         title="SSH X11 forwarding enabled",
 112|                         detail="X11Forwarding yes exposes graphical applications to potential hijacking.",
 113|                         fix_suggestion="Set 'X11Forwarding no'",
 114|                         references=["SSH Hardening & Offensive Mastery §3.1.9"]
 115|                     ))
 116| 
 117|             # MEDIUM: Agent forwarding enabled
 118|             if "AllowAgentForwarding" in stripped and "no" not in stripped.lower().split():
 119|                 findings.append(Finding(
 120|                     rule_id=RULE_ID,
 121|                     file_path=str(fp.relative_to(ctx.path)),
 122|                     line=lineno,
 123|                     severity="MEDIUM",
 124|                     title="SSH agent forwarding enabled",
 125|                     detail="Agent forwarding allows SSH agent keys to be forwarded, enabling lateral movement.",
 126|                     fix_suggestion="Set 'AllowAgentForwarding no'",
 127|                     references=["SSH Hardening & Offensive Mastery §3.2.1"]
 128|                 ))
 129| 
 130|             # MEDIUM: MaxAuthTries too high
 131|             if "MaxAuthTries" in stripped:
 132|                 parts = stripped.split()
 133|                 for p in parts:
 134|                     try:
 135|                         val = int(p)
 136|                         if val > 6:
 137|                             findings.append(Finding(
 138|                                 rule_id=RULE_ID,
 139|                                 file_path=str(fp.relative_to(ctx.path)),
 140|                                 line=lineno,
 141|                                 severity="MEDIUM",
 142|                                 title=f"SSH MaxAuthTries too high ({val})",
 143|                                 detail=f"MaxAuthTries={val} allows excessive authentication attempts, "
 144|                                        f"enabling brute-force attacks. Recommend 3-6.",
 145|                                 fix_suggestion="Set 'MaxAuthTries 3'",
 146|                                 references=["SSH Hardening & Offensive Mastery §3.1.4"]
 147|                             ))
 148|                         break
 149|                     except ValueError:
 150|                         continue
 151| 
 152|     return findings
```

---

### GS011 — `gs011_jwt_vulnerabilities.py` (echelon 2, noise_tier `normal`, 121 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS011 — JWT/JOSE Vulnerability Detector
   7| Echelon: 2 (SECURITY)
   8| Category: CRITICAL
   9| 
  10| Detects JWT/JOSE implementation vulnerabilities:
  11| - Hardcoded JWT secrets
  12| - alg:none bypass patterns
  13| - Weak HMAC secrets (<256 bits)
  14| - Missing signature verification (decode without verify)
  15| - 'none' algorithm allowed in decoding
  16| 
  17| Sources: Hacking APIs (No Starch Press), 2025 Playbooks
  18| """
  19| from . import AuditContext, Finding
  20| import re
  21| 
  22| RULE_ID = "GS011"
  23| ECHELON = 2
  24| description = "JWT/JOSE vulnerabilities — weak signatures, alg:none, hardcoded secrets"
  25| 
  26| 
  27| # Patterns from Hacking APIs and real-world JWT vulnerabilities
  28| JWT_SECRET_PATTERNS = [
  29|     (re.compile(r'(?:jwt|JWT|json.?web.?token)_?(?:secret|key|signing)\s*[:=]\s*[\'"]([^\'"]{8,})[\'"]', re.I),
  30|      "Hardcoded JWT secret/key", "CRITICAL"),
  31|     (re.compile(r'(?:secret|SECRET)_?(?:key|KEY)\s*[:=]\s*[\'"]([^\'"]{1,64})[\'"]', re.I),
  32|      "Potential JWT signing secret (short)", "HIGH"),
  33|     (re.compile(r'(?:config|CONFIG)\s*\[[\'"]?(?:JWT_|JWT)?(?:SECRET|secret)[_\s]?(?:KEY|key)?[\'"]?\s*\]\s*=\s*[\'"]([^\'"]{4,})[\'"]', re.I),
  34|      "Hardcoded JWT secret via config dict-assignment (e.g. app.config['JWT_SECRET_KEY'])", "CRITICAL"),
  35| ]
  36| 
  37| JWT_ALG_PATTERNS = [
  38|     # alg: 'none' or alg: "none"
  39|     (re.compile(r'[\'"]alg[\'"]\s*:\s*[\'"]none[\'"]', re.I),
  40|      "JWT alg:none bypass — algorithm set to 'none'", "CRITICAL"),
  41|     # jwt.decode without verify
  42|     (re.compile(r'jwt\.decode\s*\(\s*.*?verify\s*=\s*False', re.I | re.DOTALL),
  43|      "JWT decode() with verify=False — signature bypass", "CRITICAL"),
  44|     # jwt.decode without options={'verify_signature': True}
  45|     (re.compile(r'jwt\.decode\s*\([^)]*\)', re.I | re.DOTALL),
  46|      "JWT decode() — verify signature is explicitly enabled?", "LOW"),
  47|     # HS256 with weak secret (< 32 chars)
  48|     (re.compile(r'(?:SECRET|secret|KEY|key)\s*[:=]\s*[\'"]([\w\-]{1,31})[\'"]', re.I),
  49|      "Weak JWT HS256 secret (<256 bits)", "HIGH"),
  50| ]
  51| 
  52| JWT_LIB_IMPORTS = re.compile(
  53|     r'(?:import|from)\s+(?:jwt|PyJWT|python-jose|jose|authlib)', re.I
  54| )
  55| 
  56| 
  57| def detect(ctx: AuditContext) -> list[Finding]:
  58|     if "GS011" in ctx.skipped_detectors:
  59|         return []
  60|     findings = []
  61| 
  62|     for fp in ctx.get_source_files(extensions=(".py", ".js", ".ts", ".go", ".java", ".rb")):
  63|         try:
  64|             content = fp.read_text()
  65|         except Exception:
  66|             continue
  67| 
  68|         rel_path = str(fp.relative_to(ctx.path))
  69| 
  70|         # Check if file uses JWT libraries
  71|         has_jwt_import = bool(JWT_LIB_IMPORTS.search(content))
  72| 
  73|         # 1. Check for hardcoded JWT secrets
  74|         for pattern, title, severity in JWT_SECRET_PATTERNS:
  75|             for match in pattern.finditer(content):
  76|                 secret_value = match.group(1)
  77|                 if any(skip in secret_value.lower() for skip in
  78|                        ('***', 'your-', 'changeme', 'secrethere', 'placeholder', 'example')):
  79|                     continue
  80| 
  81|                 lineno = content[:match.start()].count("\n") + 1
  82|                 findings.append(Finding(
  83|                     rule_id=RULE_ID,
  84|                     file_path=rel_path,
  85|                     line=lineno,
  86|                     severity=severity,
  87|                     title=title,
  88|                     detail=f"Found JWT secret in code: '{secret_value[:8]}...'. "
  89|                            f"JWT secrets must be stored in environment variables or vaults.",
  90|                     fix_suggestion="Move secret to environment variable or secrets manager. "
  91|                                    "Rotate exposed secret immediately.",
  92|                     references=["Hacking APIs Ch.8 Attacking Authentication"],
  93|                     secret_value=secret_value,
  94|                 ))
  95| 
  96|         # 2. Check for JWT algorithm vulnerabilities
  97|         for pattern, title, severity in JWT_ALG_PATTERNS:
  98|             for match in pattern.finditer(content):
  99|                 lineno = content[:match.start()].count("\n") + 1
 100| 
 101|                 # Lower severity for files without JWT imports (likely false positive)
 102|                 eff_severity = severity if has_jwt_import else (
 103|                     "LOW" if severity == "HIGH" else "MEDIUM" if severity == "CRITICAL" else severity
 104|                 )
 105| 
 106|                 if eff_severity == "LOW" and not has_jwt_import:
 107|                     continue  # Skip low-severity without JWT imports
 108| 
 109|                 findings.append(Finding(
 110|                     rule_id=RULE_ID,
 111|                     file_path=rel_path,
 112|                     line=lineno,
 113|                     severity=eff_severity,
 114|                     title=title,
 115|                     detail=f"Detected: {match.group(0)[:100]}",
 116|                     fix_suggestion="Use RS256/ES256 instead of HS256. Always verify signatures. "
 117|                                    "Never allow 'none' algorithm.",
 118|                     references=["Hacking APIs Ch.8", "OWASP: JWT Cheat Sheet"]
 119|                 ))
 120| 
 121|     return findings
```

---

### GS012 — `gs012_mass_assignment.py` (echelon 2, noise_tier `normal`, 120 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS012 — Mass Assignment Vulnerability Detector
   7| Echelon: 2 (SECURITY)
   8| Category: HIGH
   9| 
  10| Detects mass assignment vulnerability patterns:
  11| - Django: request.POST in create/update without fields/exclude
  12| - FastAPI/Starlette: request data spread into model without filtering
  13| - Rails: params in create/update without strong_params/permit
  14| - Flask: request.form in model constructor without filtering
  15| - GraphQL: mutations accepting full input objects without allowlists
  16| 
  17| Sources: Hacking APIs Ch.11 Mass Assignment (No Starch Press)
  18| """
  19| from . import AuditContext, Finding
  20| import re
  21| 
  22| RULE_ID = "GS012"
  23| ECHELON = 2
  24| description = "Mass Assignment — unfiltered request data in model create/update"
  25| 
  26| 
  27| # Patterns from Hacking APIs Ch.11 and real-world mass assignment vulns
  28| PATTERNS = [
  29|     # Django: Model.objects.create(**request.POST)
  30|     (re.compile(r'\.objects\.(?:create|update|get_or_create|update_or_create)\s*\(\s*\*\*\s*request\.(?:POST|DATA|body|json)', re.I),
  31|      "Django mass assignment via **request.POST/DATA", "HIGH",
  32|      "Unfiltered request data in model create/update allows role/privilege escalation. "
  33|      "Use ModelForm with 'fields' or serializer with 'fields/exclude'.",
  34|      "Use ModelForm with explicit 'fields' list or DRF serializer with defined fields."),
  35| 
  36|     # Django: instance.field = request.POST.get() then save()
  37|     (re.compile(r'\.(?:save|update)\s*\(\s*\)', re.I),
  38|      "Possible mass assignment — check for unfiltered request.POST", "LOW",
  39|      "Generic save/update — may be safe. Verify surrounding context for request.POST usage.",
  40|      "Review if request data is filtered before assignment."),
  41| 
  42|     # FastAPI/Starlette: **request.json() / **body.dict() spread
  43|     (re.compile(r'\*\*\s*(?:request\.(?:json|body|form|data)|body\.(?:dict|model_dump))\s*\(\s*\)', re.I),
  44|      "FastAPI mass assignment via **request.json() spread", "HIGH",
  45|      "Unpacking request body directly into model enables field injection. "
  46|      "Use Pydantic model with Field(exclude=True) or explicit field whitelist.",
  47|      "Define Pydantic schema with only allowed fields, or use model_dump(exclude={'admin', 'role'})."),
  48| 
  49|     # Rails: Model.new(params) / Model.create(params) / model.update(params) without permit
  50|     (re.compile(r'(?:\.new|\.create|\.update|\.update_attributes|\.assign_attributes)\s*\(\s*(?:params|request\.params)', re.I),
  51|      "Rails mass assignment — params without permit/require", "HIGH",
  52|      "Direct params in model create/update bypasses strong parameters. "
  53|      "Use params.require(:model).permit(:field1, :field2).",
  54|      "Add params.require(:model).permit(:allowed_fields) before model assignment."),
  55| 
  56|     # GraphQL: mutation accepting full input object
  57|     (re.compile(r'mutation\s+\w+\s*\(?\s*\$?\w*\s*:\s*(?:String|Input|JSON)', re.I),
  58|      "GraphQL mutation accepting unrestricted input", "MEDIUM",
  59|      "Unrestricted input type in GraphQL mutation enables mass assignment. "
  60|      "Define explicit input types with only allowed fields.",
  61|      "Use GraphQL input types with allowlisted fields, add field-level authorization."),
  62| 
  63|     # JavaScript: Object.assign(user, req.body)
  64|     (re.compile(r'Object\.(?:assign|spread)\s*\(\s*\w+\s*,\s*(?:req|request)\.(?:body|params|query)', re.I),
  65|      "JS/TS mass assignment via Object.assign/spread with request body", "HIGH",
  66|      "Assigning request body directly to object allows privilege escalation.",
  67|      "Whitelist allowed fields: const {name, email} = req.body; user.name = name; user.email = email."),
  68| ]
  69| 
  70| # Secondary patterns (context-dependent)
  71| CONTEXT_PATTERNS = [
  72|     (re.compile(r'(?:fields|exclude)\s*=\s*\([^)]*\)|fields\s*=\s*\[[^\]]*\]|fields\s*=\s*\{[^}]*\}', re.I),
  73|      "Explicit field whitelist detected — likely safe"),
  74|     (re.compile(r'(?:require|permit)\s*\([^)]*\)', re.I),
  75|      "Strong parameters pattern detected — likely safe"),
  76|     (re.compile(r'(?:schema|Schema|serializer)\s*[:.]\s*(?:\w+Serializer|ModelSchema)', re.I),
  77|      "Serializer/schema usage detected — verify fields are restricted"),
  78| ]
  79| 
  80| 
  81| def detect(ctx: AuditContext) -> list[Finding]:
  82|     if "GS012" in ctx.skipped_detectors:
  83|         return []
  84|     findings = []
  85| 
  86|     for fp in ctx.get_source_files(extensions=(".py", ".rb", ".js", ".ts", ".graphql", ".graphqls")):
  87|         try:
  88|             content = fp.read_text()
  89|         except Exception:
  90|             continue
  91| 
  92|         rel_path = str(fp.relative_to(ctx.path))
  93| 
  94|         # First check for primary mass assignment patterns
  95|         for pattern, title, severity, detail, fix in PATTERNS:
  96|             for match in pattern.finditer(content):
  97|                 lineno = content[:match.start()].count("\n") + 1
  98| 
  99|                 # Skip LOW severity if file is likely safe (has explicit field lists)
 100|                 if severity == "LOW":
 101|                     # Check nearby context for filtering patterns
 102|                     context_ok = any(
 103|                         cp.search(content[max(0, match.start()-200):match.start()+200])
 104|                         for cp, _ in CONTEXT_PATTERNS[:2]
 105|                     )
 106|                     if context_ok:
 107|                         continue
 108| 
 109|                 findings.append(Finding(
 110|                     rule_id=RULE_ID,
 111|                     file_path=rel_path,
 112|                     line=lineno,
 113|                     severity=severity,
 114|                     title=title,
 115|                     detail=detail,
 116|                     fix_suggestion=fix,
 117|                     references=["Hacking APIs Ch.11 Mass Assignment", "OWASP API4:2023"]
 118|                 ))
 119| 
 120|     return findings
```

---

### GS013 — `gs013_graphql_security.py` (echelon 2, noise_tier `normal`, 147 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS013 — GraphQL Security Detector
   7| Echelon: 2 (SECURITY)
   8| Category: HIGH
   9| 
  10| Detects GraphQL security misconfigurations:
  11| - Introspection enabled in production
  12| - No query depth limiting
  13| - No rate limiting on GraphQL endpoint
  14| - Field suggestions enabled
  15| - Debug mode enabled
  16| - Excessive error disclosure
  17| 
  18| Sources: Hacking APIs Ch.14 Attacking GraphQL (No Starch Press)
  19| """
  20| from . import AuditContext, Finding
  21| import re
  22| 
  23| RULE_ID = "GS013"
  24| ECHELON = 2
  25| description = "GraphQL security — introspection, depth limiting, error disclosure"
  26| 
  27| 
  28| PATTERNS = [
  29|     # Apollo Server: introspection enabled
  30|     (re.compile(r'introspection\s*:\s*(?:true|1|yes)', re.I),
  31|      "GraphQL introspection enabled", "HIGH",
  32|      "Introspection exposes entire API schema to attackers, enabling automated attacks. "
  33|      "Disable in production or restrict to authenticated/authorized users.",
  34|      "Set 'introspection: false' in production or use Apollo plugin for conditional introspection."),
  35| 
  36|     # Apollo: debug mode
  37|     (re.compile(r'debug\s*:\s*(?:true|1|yes)', re.I),
  38|      "GraphQL debug mode enabled", "MEDIUM",
  39|      "Debug mode leaks stack traces and internal logic to clients.",
  40|      "Set 'debug: false' in production."),
  41| 
  42|     # No depth limiting
  43|     (re.compile(r'(?:depth|maxDepth|query_depth|MAX_DEPTH)\s*[:=]\s*(\d+)', re.I),
  44|      "GraphQL depth limit check", "INFO",
  45|      "Verify depth limit is reasonable (recommended: 3-10). Current: {match.group(1)}.",
  46|      "Ensure depth limit is < 10 to prevent recursive query DoS."),
  47| 
  48|     # Graphene-Django: introspection enabled
  49|     (re.compile(r'graphql_view\s*\([^)]*graphiql\s*=\s*True', re.I),
  50|      "Graphene-Django GraphiQL enabled", "HIGH",
  51|      "GraphiQL in production exposes schema introspection and query interface.",
  52|      "Set 'graphiql=False' in production Django settings."),
  53| 
  54|     # Hasura: no admin secret
  55|     (re.compile(r'HASURA_GRAPHQL_ADMIN_SECRET\s*[:=]\s*[\'\"]?\s*[\'\"]?', re.I),
  56|      "Hasura admin secret may be empty", "CRITICAL",
  57|      "Empty HASURA_GRAPHQL_ADMIN_SECRET allows unauthenticated admin access.",
  58|      "Set a strong HASURA_GRAPHQL_ADMIN_SECRET environment variable."),
  59| 
  60|     # GraphQL Yoga: cors
  61|     (re.compile(r'cors\s*:\s*\{[^}]*origin\s*:\s*[\'\"]\*[\'\"]', re.I),
  62|      "GraphQL CORS origin wildcard", "LOW",
  63|      "CORS origin='*' allows cross-origin GraphQL queries from any domain.",
  64|      "Restrict CORS origin to specific domains in production."),
  65| 
  66|     # Excessive error disclosure
  67|     (re.compile(r'(?:stacktrace|stack_trace|include_stacktrace)\s*:\s*(?:true|1)', re.I),
  68|      "GraphQL error stack traces exposed", "MEDIUM",
  69|      "Including stack traces in GraphQL errors leaks internal paths and logic.",
  70|      "Set 'includeStacktraceInErrorResponses: false' in production."),
  71| 
  72|     # Disable suggestions
  73|     (re.compile(r'(?:fieldSuggestions|suggestions)\s*:\s*(?:true|1)', re.I),
  74|      "GraphQL field suggestions enabled", "LOW",
  75|      "Field suggestions help attackers discover field names via trial and error.",
  76|      "Disable field suggestions in production."),
  77| ]
  78| 
  79| # Files that indicate GraphQL is in use
  80| GRAPHQL_FILES = {
  81|     ".graphql", ".graphqls",
  82|     "schema.graphql", "schema.graphqls",
  83|     "apollo-server.js", "apollo-server.ts", "apollo.config.js",
  84|     "graphene.py",
  85| }
  86| 
  87| 
  88| def detect(ctx: AuditContext) -> list[Finding]:
  89|     if "GS013" in ctx.skipped_detectors:
  90|         return []
  91|     findings = []
  92| 
  93|     for fp in ctx.get_source_files(extensions=(".py", ".js", ".ts", ".yaml", ".yml", ".json", ".graphql", ".graphqls")):
  94|         # Skip if not a GraphQL-related file
  95|         is_graphql_file = (
  96|             fp.suffix in (".graphql", ".graphqls") or
  97|             fp.name in ("schema.graphql", "schema.graphqls", "apollo-server.js",
  98|                         "apollo-server.ts", "apollo.config.js") or
  99|             "apollo" in fp.name.lower() or
 100|             "graphql" in fp.name.lower() or
 101|             "hasura" in fp.name.lower()
 102|         )
 103| 
 104|         try:
 105|             content = fp.read_text()
 106|         except Exception:
 107|             continue
 108| 
 109|         # Check if file references GraphQL
 110|         has_graphql_ref = bool(re.search(
 111|             r'(?:graphql|GraphQL|apollo|Apollo|hasura|Hasura|graphene|Graphene)',
 112|             content, re.I
 113|         ))
 114| 
 115|         if not is_graphql_file and not has_graphql_ref:
 116|             continue  # Skip non-GraphQL files
 117| 
 118|         rel_path = str(fp.relative_to(ctx.path))
 119| 
 120|         for pattern, title, severity, detail, fix in PATTERNS:
 121|             for match in pattern.finditer(content):
 122|                 lineno = content[:match.start()].count("\n") + 1
 123| 
 124|                 # For depth limit pattern, only report if value is > 10
 125|                 if "depth limit" in title.lower():
 126|                     try:
 127|                         depth_val = int(match.group(1))
 128|                         if depth_val <= 10:
 129|                             continue  # OK
 130|                     except ValueError:
 131|                         pass
 132| 
 133|                 # Manual {match.group(N)} substitution — str.format() doesn't support method calls
 134|                 formatted_detail = re.sub(r'\{match\.group\((\d+)\)\}', lambda m: (match.group(int(m.group(1))) or ""), detail)
 135| 
 136|                 findings.append(Finding(
 137|                     rule_id=RULE_ID,
 138|                     file_path=rel_path,
 139|                     line=lineno,
 140|                     severity=severity,
 141|                     title=title,
 142|                     detail=formatted_detail,
 143|                     fix_suggestion=fix,
 144|                     references=["Hacking APIs Ch.14 Attacking GraphQL"]
 145|                 ))
 146| 
 147|     return findings
```

---

### GS014 — `gs014_credential_exposure.py` (echelon 2, noise_tier `normal`, 308 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS014 — Credential Exposure Detector
   7| Echelon: 2 (SECURITY)
   8| Category: HIGH
   9| 
  10| Detects credential exposure patterns from Redteam Kit:
  11| - Unquoted service paths (Windows)
  12| - Stored credentials in config files
  13| - SAM/SYSTEM backup files
  14| - Credential files in home directories
  15| - AlwaysInstallElevated registry equivalent (Linux sudoers)
  16| - DPAPI/Credential Manager files
  17| - MacAfee SiteList.xml passwords
  18| - Unattended installation files (autounattend.xml, kickstart)
  19| 
  20| Sources: Window Privilege Escalation, SSH Hardening & Offensive Mastery,
  21| 2025 Playbooks (Credential Stuffing)
  22| """
  23| from . import AuditContext, Finding
  24| import re
  25| from pathlib import Path
  26| 
  27| RULE_ID = "GS014"
  28| ECHELON = 2
  29| description = "Credential exposure — stored credentials, backup auth files, weak sudoers"
  30| 
  31| 
  32| # Files that indicate credential exposure.
  33| # Entry shape: (patterns, title, severity, detail, fixture_sensitive).
  34| # `fixture_sensitive=True` → skip test/fixture paths (vectors/, test/, tests/,
  35| # fixtures/, dummyserver/, *.example/*.sample/*.template/*.test) — those are
  36| # test fixtures / public materials, not real committed credentials.
  37| CREDENTIAL_FILE_PATTERNS = [
  38|     # Windows-like credential files
  39|     (["*.sam", "*.sam.bak", "SYSTEM", "SYSTEM.bak", "ntds.dit"],
  40|      "Potential SAM/SYSTEM backup — Windows credential database",
  41|      "CRITICAL", "SAM/SYSTEM backups allow offline credential extraction.", False),
  42| 
  43|     # DPAPI master keys
  44|     (["*/DPAPI/*", "*/Microsoft/Protect/*"],
  45|      "DPAPI master key file — encrypted credential storage",
  46|      "MEDIUM", "DPAPI keys may contain decryptable credentials if user password is known.", False),
  47| 
  48|     # Credential manager files
  49|     (["*.rdp", "*.rdg", "credentials.xml", "SiteList.xml"],
  50|      "Stored credential file (RDP/MacAfee/credential manager)",
  51|      "HIGH", "RDP and credential manager files may contain saved passwords.", False),
  52| 
  53|     # SSH keys with weak paths
  54|     (["id_rsa", "id_ed25519", "id_ecdsa", "*.pem", "*.key"],
  55|      "Private key file — verify proper permissions and no passphrase",
  56|      "MEDIUM", "Private keys should have 600 permissions and passphrase protection.", True),
  57| 
  58|     # Config files with potential credentials
  59|     (["*.env", ".env.*", "*.envrc", ".credentials", "credentials.yml",
  60|       "credentials.json", "credentials.ini", ".netrc"],
  61|      "Environment/credential file — check for hardcoded secrets",
  62|      "LOW", "These files should be gitignored. Verify no secrets are committed.", True),
  63| 
  64|     # Unattended installation files
  65|     (["autounattend.xml", "unattend.xml", "Unattend.xml",
  66|       "*.kickstart", "preseed.cfg", "answerfile*"],
  67|      "Unattended installation file — may contain encoded passwords",
  68|      "CRITICAL", "Unattended files often contain base64-encoded admin passwords.", False),
  69| 
  70|     # Shell history files (shouldn't be in repo)
  71|     ([".bash_history", ".zsh_history", ".fish_history", ".psql_history", ".mysql_history"],
  72|      "Shell history file in repo — may contain credentials in command lines",
  73|      "MEDIUM", "Shell history files may contain passwords passed as command arguments.", False),
  74| ]
  75| 
  76| # PostgreSQL connection strings, extracted from CONTENT_PATTERNS so they get
  77| # dedicated FP filters (self-reference, variable interpolation, placeholder
  78| # passwords, documentation/docstring) instead of the old single-lookahead.
  79| POSTGRES_CONN_RE = re.compile(
  80|     r'postgres(?:ql)?://(?P<pg_user>[^:@]+):(?P<pg_pass>[^@]+)@',
  81|     re.I,
  82| )
  83| 
  84| # Placeholder/example passwords — PREFIX match, not exact token: password123@,
  85| # your_password@, test_password@ are all documentation, not real creds. The old
  86| # lookahead `(?!token@)` only matched the exact token@ and let these slip.
  87| PG_PLACEHOLDER_RE = re.compile(
  88|     r'(?:\*\*\*|passw(?:or)?d|pass|pwd|secret|change[_-]?me|example|your|xxx|'
  89|     r'scott|tiger|user|test|admin|postgres(?:ql)?|demo|sample|dummy|'
  90|     r'foo|bar|baz|redacted|placeholder)',
  91|     re.I,
  92| )
  93| 
  94| # Content-based patterns
  95| CONTENT_PATTERNS = [
  96|     # Base64-encoded admin password in autounattend
  97|     (re.compile(r'<AdministratorPassword>.*?<Value>([^<]{20,})</Value>', re.I | re.DOTALL),
  98|      "Base64-encoded admin password in unattend file", "CRITICAL",
  99|      "Windows autounattend.xml contains encoded Administrator password. "
 100|      "This is trivially decodable (base64)."),
 101| 
 102|     # WireGuard/OpenVPN keys in config
 103|     (re.compile(r'PrivateKey\s*=\s*[A-Za-z0-9+/]{20,}={0,2}', re.I),
 104|      "WireGuard private key in config", "HIGH",
 105|      "WireGuard PrivateKey exposed in configuration file. "
 106|      "Use external key storage or environment variable."),
 107| 
 108|     # sudoers: NOPASSWD for ALL commands
 109|     (re.compile(r'^\s*\S+\s+ALL\s*=\s*\(\s*(?:ALL|root)\s*\)\s*NOPASSWD\s*:\s*ALL', re.I | re.MULTILINE),
 110|      "sudoers NOPASSWD:ALL — unrestricted sudo without password", "HIGH",
 111|      "NOPASSWD on ALL commands allows privilege escalation without re-authentication. "
 112|      "Restrict to specific commands with NOPASSWD."),
 113| 
 114|     # sudoers: user with ALL=(ALL) ALL
 115|     (re.compile(r'^\s*(\S+)\s+ALL\s*=\s*\(\s*(?:ALL|root)\s*\)\s*ALL', re.I | re.MULTILINE),
 116|      "sudoers: full sudo access — verify it's intentional", "LOW",
 117|      "Full sudo access detected. Verify user requires full privileges."),
 118| ]
 119| 
 120| # Public cert/key PEM headers — these are NOT private keys and must not be flagged.
 121| PUBLIC_KEY_MARKERS = (
 122|     "BEGIN CERTIFICATE", "BEGIN PUBLIC KEY", "BEGIN X509",
 123|     "BEGIN TRUSTED CERTIFICATE", "BEGIN RSA PUBLIC KEY",
 124|     "BEGIN EC PUBLIC KEY", "BEGIN DSA PUBLIC KEY",
 125| )
 126| 
 127| # Directory components that mark a test/fixture path (not real credentials).
 128| TEST_FIXTURE_COMPONENTS = {
 129|     "vectors", "testdata", "fixtures", "__fixtures__", "tests", "test", "dummyserver",
 130| }
 131| 
 132| 
 133| def _match_glob(path: Path, pattern: str) -> bool:
 134|     """Simple glob matching for credential file patterns."""
 135|     import fnmatch
 136|     # Handle path patterns like */DPAPI/*
 137|     if "/" in pattern or "\\" in pattern:
 138|         return fnmatch.fnmatch(str(path).replace("\\", "/"), pattern)
 139|     return fnmatch.fnmatch(path.name, pattern)
 140| 
 141| 
 142| def _is_test_fixture_path(rel_path: str) -> bool:
 143|     """True if rel_path is a test vector / fixture / example file, not a real credential."""
 144|     p = rel_path.replace("\\", "/").lower()
 145|     parts = p.split("/")
 146|     for comp in parts[:-1]:                     # directory components only
 147|         if comp in TEST_FIXTURE_COMPONENTS:
 148|             return True
 149|     name = parts[-1]
 150|     if name == "test.env":
 151|         return True
 152|     return name.endswith((".example", ".sample", ".template", ".test"))
 153| 
 154| 
 155| def _in_docstring(content: str, pos: int) -> bool:
 156|     """True if `pos` sits inside a \"\"\"...\"\"\" / '''...''' docstring block.
 157| 
 158|     Quote-parity is an approximation (acceptable per the brief's "context
 159|     analysis" tool): a URL inside a string literal is an example, not a real
 160|     credential, so a false "in docstring" only ever suppresses an FP.
 161|     """
 162|     for quote in ('"""', "'''"):
 163|         if content[:pos].count(quote) % 2 == 1:
 164|             return True
 165|     return False
 166| 
 167| 
 168| def _is_public_key_material(fp: Path) -> bool:
 169|     """True if a .pem/.key file is a public certificate/key (not a private key).
 170| 
 171|     Covers three cases:
 172|     1. binary (DER) content — a PEM private key is always ASCII/base64, so a
 173|        binary .pem/.key is a DER certificate/public key;
 174|     2. PEM headers that mark a public cert/key (BEGIN CERTIFICATE / PUBLIC KEY);
 175|     3. raw OpenSSH public keys (ssh-rsa AAAA…, ssh-ed25519 …) stored in *.key.
 176|     """
 177|     try:
 178|         head = fp.read_bytes()[:2048]
 179|     except Exception:
 180|         return False
 181|     if not head:
 182|         return False
 183|     # Binary (DER) content cannot be a PEM private key (those are always ASCII).
 184|     printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127)
 185|     if printable / len(head) < 0.9:
 186|         return True
 187|     text = head.decode("utf-8", errors="ignore")
 188|     if any(m in text for m in PUBLIC_KEY_MARKERS):
 189|         return True
 190|     # OpenSSH public key without a PEM header (sometimes stored in *.key)
 191|     stripped = text.lstrip()
 192|     return stripped.startswith(("ssh-rsa ", "ssh-ed25519 ", "ssh-dss ",
 193|                                 "ecdsa-sha2-", "sk-ssh-ed25519 ", "sk-ecdsa-"))
 194| 
 195| 
 196| def detect(ctx: AuditContext) -> list[Finding]:
 197|     if "GS014" in ctx.skipped_detectors:
 198|         return []
 199|     findings = []
 200| 
 201|     # Get ALL files (not just source — credential files may be in any location)
 202|     all_files = ctx.get_files()
 203| 
 204|     for fp in all_files:
 205|         rel_path = str(fp.relative_to(ctx.path))
 206| 
 207|         # 1. Check filename patterns
 208|         for patterns, title, severity, detail, fixture_sensitive in CREDENTIAL_FILE_PATTERNS:
 209|             if not any(_match_glob(fp, pat) for pat in patterns):
 210|                 continue
 211| 
 212|             # Don't flag SSH keys in .ssh/ directories (user home)
 213|             if (fp.suffix in (".pem", ".key") or fp.name.startswith("id_")) and ".ssh/" in str(fp):
 214|                 continue
 215| 
 216|             # Skip test vectors / fixtures / examples (not real credentials)
 217|             if fixture_sensitive and _is_test_fixture_path(rel_path):
 218|                 continue
 219| 
 220|             # .pem/.key that are public certs/keys — not private keys
 221|             if fp.suffix in (".pem", ".key") and _is_public_key_material(fp):
 222|                 continue
 223| 
 224|             findings.append(Finding(
 225|                 rule_id=RULE_ID,
 226|                 file_path=rel_path,
 227|                 line=1,
 228|                 severity=severity,
 229|                 title=title,
 230|                 detail=detail,
 231|                 fix_suggestion="Remove from repository. Add to .gitignore. "
 232|                                "Rotate any exposed credentials.",
 233|                 references=["Window Privilege Escalation Guide",
 234|                             "SSH Hardening & Offensive Mastery"]
 235|             ))
 236| 
 237|         # 2. Check content-based patterns (only for text files)
 238|         if fp.suffix in (".xml", ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json",
 239|                          ".txt", ".md", ".sh", ".bash", ".py", ".rb", ""):
 240|             try:
 241|                 content = fp.read_text()
 242|             except Exception:
 243|                 continue
 244| 
 245|             for pattern, title, severity, detail in CONTENT_PATTERNS:
 246|                 for match in pattern.finditer(content):
 247|                     lineno = content[:match.start()].count("\n") + 1
 248| 
 249|                     findings.append(Finding(
 250|                         rule_id=RULE_ID,
 251|                         file_path=rel_path,
 252|                         line=lineno,
 253|                         severity=severity,
 254|                         title=title,
 255|                         detail=detail,
 256|                         fix_suggestion="Remove hardcoded credential. Use environment variables "
 257|                                        "or secrets manager. Rotate exposed secrets.",
 258|                         references=["Redteam Kit", "2025 Playbooks - Credential Stuffing"]
 259|                     ))
 260| 
 261|             # 3. PostgreSQL connection strings — dedicated FP filters.
 262|             # Skip documentation files (examples, not real creds).
 263|             if fp.suffix.lower() not in (".md", ".txt", ".rst"):
 264|                 for match in POSTGRES_CONN_RE.finditer(content):
 265|                     pg_user = match.group("pg_user").strip()
 266|                     pg_pass = match.group("pg_pass").strip()
 267|                     # user:user@ / postgres:postgres@ / remnawave:remnawave@ — stub self-reference
 268|                     if pg_pass.lower() == pg_user.lower():
 269|                         continue
 270|                     # ${ENV} / %(VAR) / {vault} / <password> — variable reference, no secret
 271|                     if pg_pass.startswith(("$", "%", "{", "<")):
 272|                         continue
 273|                     # placeholder/example passwords (prefix match)
 274|                     if PG_PLACEHOLDER_RE.match(pg_pass):
 275|                         continue
 276|                     # regex-pattern self-flagging: a password containing regex
 277|                     # alternation/groups is a detector's own pattern, not a URL
 278|                     if "|" in pg_pass or "(?:" in pg_pass:
 279|                         continue
 280|                     # URL in a commented-out line (example, not a live credential)
 281|                     line_start = content.rfind("\n", 0, match.start()) + 1
 282|                     if content[line_start:match.start()].lstrip().startswith(("#", "//", "--")):
 283|                         continue
 284|                     # URL inside a docstring (example, not a credential)
 285|                     if fp.suffix.lower() == ".py" and _in_docstring(content, match.start()):
 286|                         continue
 287|                     # URL inside a log/debug/print statement (diagnostic, not a live credential)
 288|                     line_start = content.rfind("\n", 0, match.start()) + 1
 289|                     line_end = content.find("\n", match.end())
 290|                     if line_end == -1:
 291|                         line_end = len(content)
 292|                     line_text = content[line_start:line_end]
 293|                     if re.search(r'\b(?:logger|logging|log|print|debug|sys\.stdout|app\.logger)\b', line_text, re.I):
 294|                         continue
 295|                     lineno = content[:match.start()].count("\n") + 1
 296|                     findings.append(Finding(
 297|                         rule_id=RULE_ID,
 298|                         file_path=rel_path,
 299|                         line=lineno,
 300|                         severity="HIGH",
 301|                         title="PostgreSQL connection string with embedded password",
 302|                         detail="Database URL contains password in plaintext. Use environment variable.",
 303|                         fix_suggestion="Remove hardcoded credential. Use environment variables "
 304|                                        "or secrets manager. Rotate exposed secrets.",
 305|                         references=["Redteam Kit", "2025 Playbooks - Credential Stuffing"]
 306|                     ))
 307| 
 308|     return findings
```

---

### GS015 — `gs015_entry_points.py` (echelon 1, noise_tier `noisy`, 158 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS015 — Python Entry Point Coverage Detector (Inspired by Deepsec)
   7| Echelon: 1 (SOURCE)
   8| Noise Tier: noisy
   9| 
  10| Marks every Python HTTP handler as a candidate for AI review.
  11| Does NOT flag vulnerabilities — just ensures the AI sees every entry point.
  12| 
  13| Covers: Flask, FastAPI, Django, Sanic, Tornado, aiohttp, Falcon, Bottle
  14| """
  15| from . import AuditContext, Finding
  16| import re
  17| from pathlib import Path
  18| 
  19| RULE_ID = "GS015"
  20| ECHELON = 1
  21| NOISE_TIER = "noisy"
  22| description = "Entry-point coverage — marks HTTP handlers for AI review (noisy matcher)"
  23| 
  24| 
  25| # Entry point patterns for Python frameworks
  26| ENTRY_PATTERNS = [
  27|     # FastAPI / Starlette
  28|     (re.compile(r'@\w+\.(?:get|post|put|delete|patch|options|head|route)\s*\(', re.I),
  29|      "FastAPI/Starlette route handler", "fastapi"),
  30|     
  31|     # Flask
  32|     (re.compile(r'@\w+\.(?:route|get|post|put|delete|patch)\s*\(', re.I),
  33|      "Flask route handler", "flask"),
  34|     
  35|     # Django views (class-based)
  36|     (re.compile(r'class\s+\w+\((?:APIView|ViewSet|ModelViewSet|GenericAPIView)', re.I),
  37|      "Django REST class-based view", "django"),
  38|     
  39|     # Django views (function-based)
  40|     (re.compile(r'@api_view\s*\(', re.I),
  41|      "Django REST function-based view", "django"),
  42|     
  43|     # Sanic
  44|     (re.compile(r'@\w+\.(?:get|post|put|delete|patch|route|websocket)\s*\(', re.I),
  45|      "Sanic route handler", "sanic"),
  46|     
  47|     # Tornado
  48|     (re.compile(r'class\s+\w+\s*\(\s*(?:tornado\.web\.)?RequestHandler', re.I),
  49|      "Tornado request handler", "tornado"),
  50|     
  51|     # aiohttp
  52|     (re.compile(r'async\s+def\s+\w+\s*\(\s*request\s*:\s*(?:aiohttp\.)?\w*Request', re.I),
  53|      "aiohttp request handler", "aiohttp"),
  54|     
  55|     # Falcon
  56|     (re.compile(r'class\s+\w+\s*\(\s*:\s*Resource', re.I),
  57|      "Falcon resource handler", "falcon"),
  58| 
  59|     # Generic HTTP method handlers
  60|     (re.compile(r'def\s+(?:do_GET|do_POST|do_PUT|do_DELETE|do_PATCH)\s*\(', re.I),
  61|      "BaseHTTPServer handler", "generic"),
  62|     
  63|     # WSGI/ASGI apps
  64|     (re.compile(r'(?:app|application)\s*=\s*\w+\(', re.I),
  65|      "WSGI/ASGI application entry", "generic"),
  66| ]
  67| 
  68| # Paths to skip — not real entry points, just demo/test/sample code
  69| _SKIP_PATH_PATTERNS = re.compile(
  70|     r'(?:/|\A)(?:tests?|fixtures?|examples?|samples?|demo|docs?)/',
  71|     re.IGNORECASE)
  72| TARGET_GLOBS = [
  73|     "**/routes/**/*.py",
  74|     "**/views/**/*.py", 
  75|     "**/handlers/**/*.py",
  76|     "**/api/**/*.py",
  77|     "**/endpoints/**/*.py",
  78|     "**/controllers/**/*.py",
  79|     "**/routers/**/*.py",
  80|     "**/app.py",
  81|     "**/main.py",
  82|     "**/server.py",
  83|     "**/urls.py",
  84|     "**/wsgi.py",
  85|     "**/asgi.py",
  86| ]
  87| 
  88| 
  89| def detect(ctx: AuditContext) -> list[Finding]:
  90|     if "GS015" in ctx.skipped_detectors:
  91|         return []
  92|     findings = []
  93| 
  94|     # Only target Python files in entry-point directories
  95|     for fp in ctx.get_files(extensions=(".py",)):
  96|         rel_path = str(fp.relative_to(ctx.path))
  97|         
  98|         # Check if file is in an entry-point location
  99|         is_entry_point = any(
 100|             fp.match(glob) for glob in TARGET_GLOBS
 101|         )
 102|         
 103|         # Also check files that aren't in obvious entry-point dirs but contain routes
 104|         if not is_entry_point:
 105|             continue
 106| 
 107|         # Skip tests and non-code
 108|         if ctx.is_test_file(fp) or ctx.is_non_code_file(fp):
 109|             continue
 110|         # Skip demo/test/sample directories
 111|         if _SKIP_PATH_PATTERNS.search(rel_path):
 112|             continue
 113| 
 114|         try:
 115|             content = fp.read_text()
 116|         except Exception:
 117|             continue
 118| 
 119|         found_framework = None
 120|         for pattern, title, framework in ENTRY_PATTERNS:
 121|             matches = list(pattern.finditer(content))
 122|             if matches:
 123|                 found_framework = framework
 124|                 
 125|                 # Report up to 10 entry points per file
 126|                 for match in matches[:10]:
 127|                     lineno = content[:match.start()].count("\n") + 1
 128|                     matched_text = match.group(0)[:60]
 129|                     
 130|                     findings.append(Finding(
 131|                         rule_id=RULE_ID,
 132|                         file_path=rel_path,
 133|                         line=lineno,
 134|                         severity="INFO",
 135|                         title=title,
 136|                         detail=f"Entry point detected: {matched_text}. "
 137|                                f"Marked for AI security review.",
 138|                         fix_suggestion="AI review will check for auth, rate limiting, input validation.",
 139|                         noise_tier=NOISE_TIER,
 140|                         references=["Deepsec-inspired entry-point coverage"]
 141|                     ))
 142| 
 143|         # If file is in entry-point dir but no patterns matched, mark whole file
 144|         if not found_framework and is_entry_point:
 145|             findings.append(Finding(
 146|                 rule_id=RULE_ID,
 147|                 file_path=rel_path,
 148|                 line=1,
 149|                 severity="INFO",
 150|                 title="Entry-point directory file — AI review recommended",
 151|                 detail=f"File in entry-point directory ({rel_path.split('/')[0]}) "
 152|                        f"with no recognized framework patterns. Manual review needed.",
 153|                 fix_suggestion="AI will review for custom framework security patterns.",
 154|                 noise_tier=NOISE_TIER,
 155|                 references=["Deepsec-inspired entry-point coverage"]
 156|             ))
 157| 
 158|     return findings
```

---

### GS016 — `gs016_linux_priv_esc.py` (echelon 2, noise_tier `normal`, 154 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS016 — Linux Privilege Escalation Paths Detector
   7| Echelon: 2 (SECURITY)
   8| Category: CRITICAL
   9| 
  10| Detects privilege escalation vectors learned from:
  11| - OverTheWire Bandit levels 0-12
  12| - Common Linux misconfigurations
  13| - SUID/GUID/capability abuse patterns
  14| - Writable cron/systemd paths
  15| - World-readable sensitive configs
  16| - Command obfuscation techniques (spaces, dashes, hidden files)
  17| 
  18| Sources: Bandit wargame, CIS Benchmarks, OWASP Linux Hardening
  19| """
  20| import re
  21| from pathlib import Path
  22| from . import AuditContext, Finding
  23| 
  24| RULE_ID = "GS016"
  25| ECHELON = 2
  26| NOISE_TIER = "normal"
  27| description = "Linux privilege escalation paths — SUID, cron, sudo, capabilities, world-readable secrets"
  28| 
  29| # ── Regex patterns ──────────────────────────────────────────────────────────
  30| 
  31| # SUID/GUID binaries that shouldn't have it
  32| SUID_BINARIES = re.compile(
  33|     r'chmod\s+[47]\d{2,3}\s+/(?!usr/local|tmp/).*'
  34|     r'|chmod\s+u\+s\s+/(?!usr/local|tmp/).*'
  35|     r'|-rwsr-xr-x.*/(?!usr/(bin|lib|libexec|sbin)|sbin/|bin/).*',
  36|     re.MULTILINE,
  37| )
  38| 
  39| # Sudo NOPASSWD for non-root users
  40| SUDO_NOPASSWD = re.compile(
  41|     r'^\s*[^#\s]+\s+ALL\s*=\s*\(ALL\)\s*NOPASSWD\s*:\s*ALL',
  42|     re.MULTILINE,
  43| )
  44| 
  45| # World-readable files matching password/shadow/key patterns
  46| WORLD_READABLE_SECRETS = re.compile(
  47|     r'^-r..r..r[-x].*\s+(/etc/(?:shadow|gshadow)\b'
  48|     r'|/home/[^/]+/\.(ssh|gnupg|aws|config/gcloud)/\S+'
  49|     r'|.*\.(pem|key|p12|pfx|jks|keystore)$)',
  50|     re.MULTILINE,
  51| )
  52| 
  53| # Cron jobs or systemd timers with writable scripts
  54| WRITABLE_CRON = re.compile(
  55|     r'^\s*[^#].*\s+(/home/|/tmp/|/var/tmp/|/opt/)\S+\.(sh|py|rb|pl)\b',
  56|     re.MULTILINE,
  57| )
  58| 
  59| # Files with leading dashes or special characters (Bandit L2 obfuscation)
  60| OBFUSCATED_FILENAMES = re.compile(
  61|     r'^\s*(-[rwx-]{9}|[rwx-]{9})\s+.*\s+'
  62|     r'(--[\w\s-]+|\.\.\.[\w-]+|[^\w./-][^\w./-][\w\s.-]+)\s*$',
  63|     re.MULTILINE,
  64| )
  65| 
  66| # Dangerous capabilities on binaries (cap_setuid, cap_sys_admin, etc.)
  67| DANGEROUS_CAPABILITIES = re.compile(
  68|     r'cap_setuid\+e[ip]|cap_sys_admin\+e[ip]|cap_dac_override\+e[ip]'
  69|     r'|cap_net_raw\+e[ip]|cap_sys_ptrace\+e[ip]',
  70| )
  71| 
  72| # PATH hijack — writable directories early in PATH
  73| WRITABLE_PATH = re.compile(
  74|     r'(export\s+)?PATH\s*=\s*["\']?(\.:?|/tmp|/var/tmp|/dev/shm)[^"\']*["\']?',
  75| )
  76| 
  77| # Python eval/exec with user input (Bandit-style code injection)
  78| DANGEROUS_EVAL = re.compile(
  79|     r'\b(eval|exec|__import__)\s*\(\s*(input|sys\.argv|request\.\w+|raw_input)',
  80| )
  81| 
  82| # Password in command line arguments (visible in ps)
  83| PASSWORD_IN_CMD = re.compile(
  84|     r'(passwd|password|pass|pwd|secret|token|key)\s*=\s*["\'][^\s]{4,}["\']'
  85|     r'\s+(ssh|mysql|psql|curl|wget|aws|gcloud)\b',
  86| )
  87| 
  88| 
  89| def _check_line(line: str, lineno: int, file_path: str) -> list[Finding]:
  90|     """Check a single line against all patterns."""
  91|     findings = []
  92| 
  93|     checks = [
  94|         (SUID_BINARIES, "CRITICAL", "SUID binary outside standard system paths — potential privilege escalation"),
  95|         (SUDO_NOPASSWD, "CRITICAL", "Sudo NOPASSWD:ALL — unrestricted root access without password"),
  96|         (WORLD_READABLE_SECRETS, "CRITICAL", "World-readable credential file — secrets exposed to all users"),
  97|         (DANGEROUS_CAPABILITIES, "HIGH", "Dangerous Linux capability on binary — container escape or privilege escalation"),
  98|         (WRITABLE_CRON, "HIGH", "Writable script in user directory executed by cron — privilege escalation via cron hijack"),
  99|         (DANGEROUS_EVAL, "HIGH", "eval/exec with untrusted input — arbitrary code execution"),
 100|         (WRITABLE_PATH, "MEDIUM", "Writable directory in PATH early entry — PATH hijacking risk"),
 101|         (PASSWORD_IN_CMD, "MEDIUM", "Password in command-line argument — visible in /proc and ps output"),
 102|         (OBFUSCATED_FILENAMES, "LOW", "Obfuscated filename (leading dashes, triple dots) — anti-forensics or hiding technique"),
 103|     ]
 104| 
 105|     for pattern, severity, message in checks:
 106|         if pattern.search(line):
 107|             findings.append(Finding(
 108|                 rule_id=RULE_ID,
 109|                 severity=severity,
 110|                 file_path=file_path,
 111|                 line=lineno,
 112|                 detail=message,
 113|                 fix_suggestion=f"Review and remove the privilege escalation vector: {line.strip()[:100]}",
 114|                 cwe="CWE-269" if severity == "CRITICAL" else "CWE-732" if severity == "HIGH" else "CWE-668",
 115|             ))
 116| 
 117|     return findings
 118| 
 119| 
 120| def detect(ctx: AuditContext) -> list[Finding]:
 121|     """Detect privilege escalation paths in shell scripts, configs, playbooks."""
 122|     if RULE_ID in ctx.skipped_detectors:
 123|         return []
 124| 
 125|     findings = []
 126|     target_extensions = {'.sh', '.bash', '.py', '.rb', '.pl',
 127|                          '.conf', '.cfg', '.ini', '.service',
 128|                          '.yaml', '.yml', '.toml',
 129|                          'sshd_config', 'sudoers', 'crontab',
 130|                          'Dockerfile', 'Makefile'}
 131| 
 132|     for fp in ctx.get_source_files():
 133|         # Check by extension or filename
 134|         ext = fp.suffix.lower()
 135|         name = fp.name.lower()
 136|         if ext not in target_extensions and name not in target_extensions:
 137|             continue
 138|         if ext in ('.md', '.txt', '.org', '.rst'):
 139|             continue
 140|         # Provisioning/migration scripts legitimately set SUID/chmod during setup
 141|         if any(k in name for k in ("provision", "migrate", "setup", "install", "deploy", "bootstrap")):
 142|             continue
 143| 
 144|         try:
 145|             content = fp.read_text()
 146|         except Exception:
 147|             continue
 148| 
 149|         for lineno, line in enumerate(content.split('\n'), 1):
 150|             if not line.strip() or line.strip().startswith('#'):
 151|                 continue
 152|             findings.extend(_check_line(line, lineno, str(fp)))
 153| 
 154|     return findings
```

---

### GS017 — `gs017_weak_passwords.py` (echelon 2, noise_tier `normal`, 343 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS017 — Weak & Default Passwords Detector
   7| Echelon: 2 (SECURITY)
   8| Category: CRITICAL
   9| 
  10| Detects weak and default credentials — a top-3 fintech vulnerability per 2026 pentests:
  11| - Hardcoded default passwords (admin:admin, root:root)
  12| - Weak password policies (no complexity, short minimums)
  13| - Default credentials in configs, Dockerfiles, .env files
  14| - Common Russian/enterprise default passwords
  15| - Database connection strings with weak passwords
  16| 
  17| Sources: 2026 Fintech Pentest Report, OWASP ASVS V2.1, PCI-DSS 8.3
  18| """
  19| import re
  20| from pathlib import Path
  21| from . import AuditContext, Finding
  22| 
  23| RULE_ID = "GS017"
  24| ECHELON = 2
  25| NOISE_TIER = "normal"
  26| description = (
  27|     "Weak & default passwords — admin:admin, default creds, "
  28|     "weak password policies, hardcoded DB passwords"
  29| )
  30| 
  31| # Paths that can never hold a real production credential — benchmark/calibration
  32| # corpora (deliberately vulnerable), tutorials/examples, vendored deps. Mirrors the
  33| # EXCLUDE_PATH_RE of sibling detectors (GS029/GS034/GS035/GS040); get_source_files()
  34| # only drops tests/fixtures, so these leak into the scan.
  35| EXCLUDE_PATH_RE = re.compile(
  36|     r'(?:^|[/\\])'
  37|     r'(?:benchmark|calibration|examples?|samples?|tutorials?|mock|__mocks__|'
  38|     r'node_modules|vendor|\.git|venv|\.venv|third[_-]party)'
  39|     r'(?:[/\\]|$)',
  40|     re.IGNORECASE,
  41| )
  42| 
  43| # ── Default credential pairs ─────────────────────────────────────────────────
  44| 
  45| # Common Russian/enterprise default:password pairs
  46| DEFAULT_CREDS = re.compile(
  47|     r'(?:^|\n)\s*'
  48|     r'(?:'
  49|     r'(?:admin|administrator|root|sa|postgres|mysql|guest|test|user|operator|manager|supervisor|support)'
  50|     r')\s*[:=]\s*'
  51|     r'[\'"](?:admin|password|passw0rd|123456|12345678|qwerty|root|test|guest|changeme|P@ssw0rd|'
  52|     r'secret|default|temp|temp123|Welcome1|Summer202[0-9]|Winter202[0-9])[\'"]\s*',
  53|     re.IGNORECASE,
  54| )
  55| 
  56| # Connection strings with weak passwords
  57| WEAK_DB_PASSWORDS = re.compile(
  58|     r'(?:mongodb|mysql|postgres(?:ql)?|sqlite|oracle|mssql|redis)://'
  59|     r'[^:]*:'
  60|     r'(?:admin|password|root|123456|qwerty|test|guest|changeme|secret|passw0rd)'
  61|     r'@',
  62|     re.IGNORECASE,
  63| )
  64| 
  65| # Docker ENV with weak password defaults
  66| DOCKER_DEFAULT_PASSWORDS = re.compile(
  67|     r'^\s*(?:ENV|ARG)\s+'
  68|     r'(?:MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|SA_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|'
  69|     r'REDIS_PASSWORD|RABBITMQ_DEFAULT_PASS|ADMIN_PASSWORD|DEFAULT_PASSWORD)\s+'
  70|     r'(?:admin|password|root|123456|qwerty|changeme|secret)\s*$',
  71|     re.IGNORECASE | re.MULTILINE,
  72| )
  73| 
  74| # Hardcoded passwords in variable assignments. The key is captured so a value
  75| # equal to its own key (SECRET = "SECRET") can be filtered as a placeholder stub.
  76| HARDCODED_PASSWORD_VARS = re.compile(
  77|     r'^\s*(?P<k>PASSWORD|PASSWD|PASS|PWD|SECRET|ADMIN_PASS|DB_PASS|DB_PASSWORD|API_SECRET)'
  78|     r'\s*[:=]\s*[\'"](?P<v>[^\'"]{1,20})[\'"]\s*$',
  79|     re.IGNORECASE | re.MULTILINE,
  80| )
  81| 
  82| # Weak password policy (min length < 8, no complexity)
  83| WEAK_PASSWORD_POLICY = re.compile(
  84|     r'(?:min(?:imum)?[_\s]*(?:password|pwd)[_\s]*(?:length|len|size))\s*[:=]\s*([0-7])\b',
  85|     re.IGNORECASE,
  86| )
  87| 
  88| # .env files with short passwords (< 8 chars). The bare KEY token is dropped — it
  89| # was a documented noise source (KEY=dev, key=s, …) — in favour of explicit *_KEY
  90| # tokens that are actually secrets. Longest alternatives first so SECRET_KEY= is
  91| # not consumed as SECRET.
  92| SHORT_ENV_PASSWORDS = re.compile(
  93|     r'^\s*(?P<k>PASSWORD|PASS|PWD|SECRET_KEY|SECRET|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|ENCRYPTION_KEY)'
  94|     r'\s*=\s*[\'"]?(?P<v>[A-Za-z0-9_@#.\-]{1,7})[\'"]?\s*$',
  95|     re.IGNORECASE | re.MULTILINE,
  96| )
  97| 
  98| # Known weak password hashes (unsalted MD5, SHA1)
  99| WEAK_HASH_ALGORITHMS = re.compile(
 100|     r'\b(?:md5|sha1|crypt)\s*\(\s*[\'"]\$password[\'"]',
 101|     re.IGNORECASE,
 102| )
 103| 
 104| # Password in comments/documentation
 105| COMMENTED_PASSWORDS = re.compile(
 106|     r'^\s*(?:#|//|<!--|;)\s*'
 107|     r'(?:password|пароль)\s*[:=]\s*(?P<v>\S+)\s*$',
 108|     re.IGNORECASE | re.MULTILINE,
 109| )
 110| 
 111| 
 112| def _is_placeholder(value: str) -> bool:
 113|     """Filter out placeholder/example values."""
 114|     return any(skip in value.lower() for skip in (
 115|         '***', 'your-', 'changeme', 'placeholder', 'example',
 116|         'test', 'xxxx', 'secrethere', 'put_your', 'replace',
 117|         'ваш_', 'пример',
 118|     ))
 119| 
 120| 
 121| # Values that are never passwords — default args (password=None), booleans,
 122| # and numeric sentinels that leak through short-value rules.
 123| ENV_SENTINELS = frozenset({
 124|     "none", "null", "nil", "true", "false", "undefined", "nan", "inf",
 125| })
 126| 
 127| 
 128| # Common weak/default passwords. HARDCODED_PASSWORD_VARS only fires when the
 129| # value looks plausibly WEAK — flagging strong hardcoded secrets is out of
 130| # scope for a "Weak & Default Passwords" detector and was producing a flood of
 131| # benchmark-corpus FP (`password = 'SuperSecret331'`).
 132| WEAK_VALUE_WORDS = frozenset({
 133|     "admin", "admin123", "administrator", "root", "root123", "toor",
 134|     "password", "password1", "password123", "pass", "passwd", "pwd",
 135|     "passw0rd", "123456", "12345678", "123456789", "1234567890",
 136|     "qwerty", "qwerty123", "secret", "secret123", "changeme", "default",
 137|     "temp", "test", "test123", "guest", "demo", "demopassword",
 138|     "letmein", "welcome", "welcome1", "iloveyou", "monkey", "dragon",
 139|     "p@ssw0rd", "pa55word", "p@ssword",
 140|     "master", "login", "abc123", "000000", "111111", "123123", "654321",
 141|     "football", "baseball", "superman", "batman", "sunshine", "princess",
 142| })
 143| 
 144| 
 145| def _is_weak_value(value: str) -> bool:
 146|     """True if `value` plausibly looks like a WEAK/default password.
 147| 
 148|     In scope: all-digit values, short values (<8 chars), single-case words,
 149|     and short word+digits patterns. Out of scope: long (>12) mixed-case values
 150|     with digits/punctuation (hardcoded-secret detectors' job), and mixed-case
 151|     word+digits longer than 10 chars (SuperSecret5 — a deliberate password, not
 152|     a default stub). This cuts the synthetic benchmark FP (`password =
 153|     'SuperSecret331'`) while keeping Pass1234 / Summer2024 / P@ssw0rd in scope.
 154|     """
 155|     v = value.strip()
 156|     if not v:
 157|         return False
 158|     low = v.lower()
 159|     if low in ENV_SENTINELS:
 160|         return False                              # None/true/false/null — not a password
 161|     if low in WEAK_VALUE_WORDS:
 162|         return True
 163|     if v.isdigit():
 164|         return True                               # all-digit → weak regardless of length
 165|     if len(v) > 12:
 166|         return False                              # long mixed → not weak (heuristic)
 167|     if len(v) < 8:
 168|         return True                               # short → weak
 169|     if v.isalpha() and (v.islower() or v.isupper()):
 170|         return True                               # single-case word → weak
 171|     if re.fullmatch(r"[a-z]+[0-9]{1,4}", low):    # word + trailing digits (Pass1234/Summer2024)
 172|         # Mixed-case forms long enough are deliberate, not default stubs —
 173|         # only short ones stay in scope for a *weak* password detector.
 174|         is_mixed_case = any(c.isupper() for c in v) and any(c.islower() for c in v)
 175|         if is_mixed_case and len(v) > 10:
 176|             return False
 177|         return True
 178|     return False
 179| 
 180| 
 181| def _lineno(content: str, pos: int) -> int:
 182|     return content[:pos].count("\n") + 1
 183| 
 184| 
 185| def detect(ctx: AuditContext) -> list[Finding]:
 186|     if "GS017" in ctx.skipped_detectors:
 187|         return []
 188|     findings = []
 189| 
 190|     scan_extensions = (".py", ".js", ".ts", ".go", ".java", ".rb", ".php",
 191|                        ".env", ".toml", ".yaml", ".yml", ".json", ".cfg",
 192|                        ".ini", ".conf", ".cnf", ".xml", ".sh", ".bash",
 193|                        ".sql", "Dockerfile", ".dockerfile")
 194| 
 195|     for fp in ctx.get_source_files(extensions=scan_extensions):
 196|         if re.search(r'(?:^|/)(?:tests?|fixtures?|examples?|samples?|e2e|__tests__)/', str(fp), re.I):
 197|             continue
 198|         if re.search(r'(?:^test_|_test\.|tests?\.py|testing\.py|conftest\.)', fp.name, re.I):
 199|             continue
 200|         try:
 201|             content = fp.read_text()
 202|         except Exception:
 203|             continue
 204|         rel_path = str(fp.relative_to(ctx.path))
 205| 
 206|         # Path exclusion: benchmark/calibration/examples/vendor can never hold
 207|         # a real production credential.
 208|         if EXCLUDE_PATH_RE.search(rel_path):
 209|             continue
 210| 
 211|         # 1. Default credential pairs
 212|         for match in DEFAULT_CREDS.finditer(content):
 213|             m = match.group(0)
 214|             # Enum member like `ADMIN = "admin"` (UPPER lhs, self-referential value)
 215|             # inside `class X(Enum)` is a role name, not a credential pair — skip.
 216|             # Lowercase `admin = "admin"` stays a real default-credential pair.
 217|             lhs = re.search(r'(?:^|\n)\s*(\w+)\s*[:=]', m)
 218|             rhs = re.search(r'["\'](\w+)["\']', m)
 219|             if lhs and rhs and lhs.group(1).isupper() and lhs.group(1).lower() == rhs.group(1).lower():
 220|                 continue
 221|             findings.append(Finding(
 222|                 rule_id=RULE_ID, file_path=rel_path,
 223|                 line=_lineno(content, match.start()),
 224|                 severity="CRITICAL",
 225|                 title=f"Default credentials: {match.group(0).strip()[:80]}",
 226|                 detail="Hardcoded default credential pair detected. Common in pentests.",
 227|                 fix_suggestion="Remove hardcoded credentials. Use secrets manager or env vars with strong unique passwords.",
 228|                 noise_tier="precise",
 229|             ))
 230| 
 231|         # 2. Weak DB connection strings
 232|         for match in WEAK_DB_PASSWORDS.finditer(content):
 233|             findings.append(Finding(
 234|                 rule_id=RULE_ID, file_path=rel_path,
 235|                 line=_lineno(content, match.start()),
 236|                 severity="CRITICAL",
 237|                 title="Database connection string with weak password",
 238|                 detail=f"Weak DB password in connection string: {match.group(0)[:100]}",
 239|                 fix_suggestion="Use strong randomly-generated passwords for all DB connections. Store in secure vault.",
 240|                 noise_tier="precise",
 241|             ))
 242| 
 243|         # 3. Docker default passwords
 244|         for match in DOCKER_DEFAULT_PASSWORDS.finditer(content):
 245|             findings.append(Finding(
 246|                 rule_id=RULE_ID, file_path=rel_path,
 247|                 line=_lineno(content, match.start()),
 248|                 severity="HIGH",
 249|                 title="Docker default password in ENV/ARG",
 250|                 detail=match.group(0).strip(),
 251|                 fix_suggestion="Use build-time secrets or docker secrets instead of hardcoded defaults.",
 252|                 noise_tier="precise",
 253|             ))
 254| 
 255|         # 4. Hardcoded password variables (short + weak values only)
 256|         for match in HARDCODED_PASSWORD_VARS.finditer(content):
 257|             password_key = match.group("k")
 258|             password_value = match.group("v")
 259|             if _is_placeholder(password_value):
 260|                 continue
 261|             if password_value.strip().lower() == password_key.strip().lower():
 262|                 continue  # self-reference placeholder (SECRET = "SECRET")
 263|             if len(password_value) >= 20:
 264|                 continue  # Skip long random-looking strings
 265|             if password_value.startswith("$"):
 266|                 continue  # shell expansion (${N:-...} / $VAR), not a literal
 267|             if password_value.startswith(("/", "./", "../", "~")) or re.match(r"^[A-Za-z]:[\\/]", password_value):
 268|                 continue  # path value (PWD = "/app"), not a credential
 269|             if not _is_weak_value(password_value):
 270|                 continue  # strong/non-weak value — out of scope for GS017
 271|             findings.append(Finding(
 272|                 rule_id=RULE_ID, file_path=rel_path,
 273|                 line=_lineno(content, match.start()),
 274|                 severity="HIGH",
 275|                 title=f"Hardcoded password variable: {match.group(0).strip()[:100]}",
 276|                 detail=f"Password variable with short value ({len(password_value)} chars).",
 277|                 fix_suggestion="Move to secure secrets manager. Use env vars with fallback to generated secrets.",
 278|                 noise_tier="normal",
 279|             ))
 280| 
 281|         # 5. Weak password policy
 282|         for match in WEAK_PASSWORD_POLICY.finditer(content):
 283|             min_len = int(match.group(1))
 284|             findings.append(Finding(
 285|                 rule_id=RULE_ID, file_path=rel_path,
 286|                 line=_lineno(content, match.start()),
 287|                 severity="HIGH",
 288|                 title=f"Weak password policy: min length = {min_len}",
 289|                 detail=f"Password minimum length set to {min_len} (PCI-DSS requires 8+, ASVS 12+).",
 290|                 fix_suggestion="Enforce minimum 12 characters with complexity requirements per ASVS V2.1.",
 291|                 noise_tier="normal",
 292|             ))
 293| 
 294|         # 6. Short .env passwords — only for .env-named files
 295|         if ".env" in fp.name.lower():
 296|             for match in SHORT_ENV_PASSWORDS.finditer(content):
 297|                 env_value = match.group("v")
 298|                 env_key = match.group("k").lower()
 299|                 if _is_placeholder(env_value):
 300|                     continue  # PASSWORD=xxxx, SECRET=test — unfilled templates
 301|                 if len(env_value) < 5:
 302|                     if env_value.lower() in ENV_SENTINELS:
 303|                         continue  # default arg / boolean / numeric sentinel
 304|                     if env_value.lower() == env_key:
 305|                         continue  # self-reference: KEY="key"
 306|                     findings.append(Finding(
 307|                         rule_id=RULE_ID, file_path=rel_path,
 308|                         line=_lineno(content, match.start()),
 309|                         severity="HIGH",
 310|                         title=f"Very short password in .env: {match.group(0).strip()[:80]}",
 311|                         detail=f"Password length = {len(env_value)} chars.",
 312|                         fix_suggestion="Use minimum 20+ character random passwords for all secrets.",
 313|                         noise_tier="precise",
 314|                     ))
 315| 
 316|         # 7. Commented passwords
 317|         for match in COMMENTED_PASSWORDS.finditer(content):
 318|             commented_value = match.group("v")
 319|             if _is_placeholder(commented_value) or commented_value.startswith(("$", "{", "%", "<", "(")):
 320|                 continue  # placeholder/reference in docs, not a literal credential
 321|             findings.append(Finding(
 322|                 rule_id=RULE_ID, file_path=rel_path,
 323|                 line=_lineno(content, match.start()),
 324|                 severity="LOW",
 325|                 title="Password visible in comment",
 326|                 detail=match.group(0).strip(),
 327|                 fix_suggestion="Remove passwords from comments. Use references to secrets manager.",
 328|                 noise_tier="normal",
 329|             ))
 330| 
 331|         # 8. Weak hash algorithms for passwords
 332|         for match in WEAK_HASH_ALGORITHMS.finditer(content):
 333|             findings.append(Finding(
 334|                 rule_id=RULE_ID, file_path=rel_path,
 335|                 line=_lineno(content, match.start()),
 336|                 severity="HIGH",
 337|                 title="Weak password hashing algorithm (MD5/SHA1/CRYPT)",
 338|                 detail=match.group(0).strip(),
 339|                 fix_suggestion="Use bcrypt, argon2id, or scrypt for password hashing.",
 340|                 noise_tier="precise",
 341|             ))
 342| 
 343|     return findings
```

---

### GS018 — `gs018_payment_abuse.py` (echelon 2, noise_tier `normal`, 331 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS018 — Payment Logic Abuse Detector
   7| Echelon: 2 (SECURITY)
   8| Category: CRITICAL
   9| 
  10| Detects business-logic vulnerabilities in payment/fintech code —
  11| the #2 finding in 2026 fintech pentest reports (scanners are blind to these):
  12| 
  13| - Missing idempotency on payment callbacks (double cashback)
  14| - Promo code abuse (redeem without locking)
  15| - Race conditions in balance updates (no SELECT FOR UPDATE)
  16| - Cancel/refund after payment without state validation
  17| - Negative amount/price validation missing
  18| - Float arithmetic for money (rounding exploit)
  19| - Webhook handlers without signature verification (replay attacks)
  20| - SMS/notification abuse in payment flows
  21| 
  22| Sources: 2026 Fintech Pentest Report, OWASP ASVS V5 (Business Logic)
  23| """
  24| import re
  25| from pathlib import Path
  26| from . import AuditContext, Finding
  27| 
  28| RULE_ID = "GS018"
  29| ECHELON = 2
  30| NOISE_TIER = "normal"
  31| description = (
  32|     "Payment logic abuse — double cashback, promo code abuse, "
  33|     "race conditions, rounding, missing idempotency"
  34| )
  35| 
  36| # ── Regex patterns ──────────────────────────────────────────────────────────
  37| 
  38| # 1. Missing idempotency keys on payment/callback endpoints
  39| MISSING_IDEMPOTENCY = re.compile(
  40|     r'(?:@(?:app|router|bp|blueprint)\\.(?:route|post|get|put).*\n'
  41|     r'^(?!.*(?:idempotenc|idempotent|idempotency_key|idempotencyKey|'
  42|     r'X-Idempotency|duplicate_check|already_processed))'
  43|     r'.*def\s+(?:payment_?callback|payout_?callback|webhook|'
  44|     r'charge_?callback|transaction_?callback|cashback))',
  45|     re.IGNORECASE | re.MULTILINE,
  46| )
  47| 
  48| # 2. Promo code / coupon redeem without locking
  49| PROMO_REDEEM_NO_LOCK = re.compile(
  50|     r'def\s+(?:redeem|apply|activate|use)[_(].*(?:promo|coupon|discount|code|voucher)',
  51|     re.IGNORECASE,
  52| )
  53| 
  54| PROMO_WITHOUT_LOCK_CHECK = re.compile(
  55|     r'promo.*(?:count|usage|uses|redeemed).*\\+=|'
  56|     r'promo.*\\.save\\s*\\(\\)(?!.*select_for_update|with transaction|atomic)',
  57|     re.IGNORECASE | re.DOTALL,
  58| )
  59| 
  60| # 3. Balance/account update without atomic locking
  61| BALANCE_RACE_CONDITION = re.compile(
  62|     r'(?:balance|amount|credit|debit|wallet)\\s*[+\\-]?=\\s*'
  63|     r'(?!.*(?:\\.select_for_update|SELECT.*FOR UPDATE|'
  64|     r'BEGIN.*COMMIT|with.*transaction|@transaction\\.atomic|'
  65|     r'UPDATE.*WHERE.*balance))',
  66|     re.IGNORECASE | re.DOTALL,
  67| )
  68| 
  69| # Simple balance increment without protection
  70| RAW_BALANCE_INCREMENT = re.compile(
  71|     r'(?:balance|wallet|account)\\s*\\.\\s*(?:balance|amount|sum)\\s*\\+=\\s*',
  72|     re.IGNORECASE,
  73| )
  74| 
  75| # 4. Cancel/refund after payment without state validation
  76| CANCEL_MISSING_STATE_CHECK = re.compile(
  77|     r'def\s+(?:cancel|refund|void|chargeback|reverse|rollback)\b',
  78|     re.IGNORECASE,
  79| )
  80| 
  81| # Payment-domain signal required inside a cancel/refund/rollback function body.
  82| # DB-driver rollback()/cancel() (peewee/django/twisted) carry none of these and
  83| # are filtered out (see DETECTOR_BRIEF_GS018.md, Лид 4).
  84| PAYMENT_CONTEXT = re.compile(
  85|     r'\b(?:payment|invoice|checkout|cashback|subscription|billing)(?:_\w+)?\b|'
  86|     r'\border[._](?:id|number|status|state|total|amount|line)|'
  87|     r'\bcharge[._](?:id|amount|status)|'
  88|     r'\brefund[._](?:amount|id|status|reason)|'
  89|     r'\btransaction[._]id|'
  90|     r'\bpurchase[._](?:id|order|total)',
  91|     re.IGNORECASE,
  92| )
  93| 
  94| STATE_CHECK_MISSING = re.compile(
  95|     r'(?:cancel|refund|void|reverse).*'
  96|     r'(?!.*(?:\\.status\\s*==|\\.state\\s*==|if.*status|'
  97|     r'can_be_cancelled|can_be_refunded|is_refundable|is_cancellable))',
  98|     re.IGNORECASE | re.DOTALL,
  99| )
 100| 
 101| # 5. Float arithmetic for money (should use Decimal)
 102| FLOAT_MONEY = re.compile(
 103|     r'(?:price|amount|sum|total|balance|cost|fee|tax|commission|'
 104|     r'cashback|bonus|discount|payment|charge|refund|deposit|withdrawal)'
 105|     r'\s*=\s*float\s*\(.*?\)\s*[-+*/%](?!\s*100\b)',
 106|     re.IGNORECASE,
 107| )
 108| 
 109| # Float operations on money
 110| FLOAT_MONEY_OP = re.compile(
 111|     r'(?:float|int)\\(.*(?:price|amount|sum|total|balance|cost|fee|tax|'
 112|     r'commission|cashback|bonus|payment)\\)',
 113|     re.IGNORECASE,
 114| )
 115| 
 116| # 6. Webhook handler without signature verification
 117| WEBHOOK_NO_SIGNATURE = re.compile(
 118|     r'@(?:app|router|bp|blueprint)\\.(?:route|post).*(?:webhook|callback|hook)',
 119|     re.IGNORECASE,
 120| )
 121| 
 122| NO_SIG_VERIFY = re.compile(
 123|     r'webhook|callback.*'
 124|     r'(?!.*(?:verify.*signature|verify_signature|validate.*signature|'
 125|     r'hmac|X-Signature|X-Hub-Signature|webhook.*secret|sha256|sha512|'
 126|     r'signature_header))',
 127|     re.IGNORECASE | re.DOTALL,
 128| )
 129| 
 130| # 7. Rate limiting missing on sensitive payment ops
 131| NO_RATE_LIMIT_PAYMENT = re.compile(
 132|     r'@(?:app|router|bp)\\.(?:route|post).*(?:payment|payout|transfer|'
 133|     r'withdraw|deposit|charge|redeem|checkout|topup)'
 134|     r'(?!.*(?:rate_limit|RateLimit|throttle|Throttle|limiter))',
 135|     re.IGNORECASE | re.DOTALL,
 136| )
 137| 
 138| # 8. Negative amount validation missing
 139| MISSING_NEGATIVE_CHECK = re.compile(
 140|     r'(?:amount|price|sum|total)\s*=\s*(?:float|int|Decimal)\s*\(.*request',
 141|     re.IGNORECASE,
 142| )
 143| 
 144| 
 145| def _lineno(content: str, pos: int) -> int:
 146|     return content[:pos].count("\n") + 1
 147| 
 148| 
 149| def detect(ctx: AuditContext) -> list[Finding]:
 150|     if "GS018" in ctx.skipped_detectors:
 151|         return []
 152|     findings = []
 153| 
 154|     scan_extensions = (".py", ".js", ".ts", ".go", ".java", ".rb", ".php")
 155| 
 156|     for fp in ctx.get_source_files(extensions=scan_extensions):
 157|         try:
 158|             content = fp.read_text()
 159|         except Exception:
 160|             continue
 161|         rel_path = str(fp.relative_to(ctx.path))
 162| 
 163|         # Skip if file has no payment-related keywords at all
 164|         if not re.search(r'payment|payout|cashback|promo|coupon|'
 165|                          r'balance|wallet|refund|chargeback|webhook|'
 166|                          r'checkout|invoice|transaction|billing',
 167|                          content, re.IGNORECASE):
 168|             continue
 169| 
 170|         # 1. Missing idempotency on payment callbacks
 171|         # (We use a combined approach: find payment callback functions,
 172|         #  then check if they have idempotency logic)
 173|         payment_endpoints = re.finditer(
 174|             r'def\s+(payment_?callback|payout_?callback|webhook|'
 175|             r'charge_?callback|transaction_?callback|cashback)\s*\(',
 176|             content, re.IGNORECASE,
 177|         )
 178|         for match in payment_endpoints:
 179|             # Get ~20 lines around the function
 180|             func_start = match.start()
 181|             func_end = min(func_start + 2000, len(content))
 182|             func_body = content[func_start:func_end]
 183| 
 184|             if not re.search(r'idempotenc|duplicate|already.processed|'
 185|                             r'unique.*constraint|once.*only', func_body, re.I):
 186|                 findings.append(Finding(
 187|                     rule_id=RULE_ID, file_path=rel_path,
 188|                     line=_lineno(content, match.start()),
 189|                     severity="HIGH",
 190|                     title=f"Payment callback without idempotency: {match.group(0)}",
 191|                     detail="No idempotency key or duplicate check found. Risk: double cashback/charge.",
 192|                     fix_suggestion="Add idempotency key (UUID per transaction). Check before processing. Use DB unique constraint on payment_id.",
 193|                     noise_tier="normal",
 194|                 ))
 195| 
 196|         # 2. Promo code redeem without locking
 197|         promo_funcs = PROMO_REDEEM_NO_LOCK.finditer(content)
 198|         for match in promo_funcs:
 199|             name_m = re.match(r'def\s+(\w+)', content[match.start():])
 200|             fname = name_m.group(1).lower() if name_m else ''
 201|             # read-only check (has_/is_/get_/check_/can_/pending), not a redeem action
 202|             if re.search(r'(?:^|_)(?:is|has|have|get|check|can|exists|pending)(?:_|$)', fname):
 203|                 continue
 204|             func_end = min(match.start() + 3000, len(content))
 205|             func_body = content[match.start():func_end]
 206|             if not re.search(r'select_for_update|SELECT.*FOR UPDATE|'
 207|                             r'with.*transaction|@transaction\.atomic|'
 208|                             r'BEGIN|lock|Lock|mutex|Mutex',
 209|                             func_body):
 210|                 findings.append(Finding(
 211|                     rule_id=RULE_ID, file_path=rel_path,
 212|                     line=_lineno(content, match.start()),
 213|                     severity="HIGH",
 214|                     title=f"Promo code redeem without locking: {match.group(0)}",
 215|                     detail="Promo code redemption without DB lock or transaction. Risk: concurrent reuse.",
 216|                     fix_suggestion="Use SELECT FOR UPDATE on promo code row. Wrap in transaction with commit on success.",
 217|                     noise_tier="normal",
 218|                 ))
 219| 
 220|         # 3. Balance update without atomic protection
 221|         for match in RAW_BALANCE_INCREMENT.finditer(content):
 222|             ctx_end = min(match.start() + 1000, len(content))
 223|             ctx_body = content[match.start():ctx_end]
 224|             if not re.search(r'select_for_update|SELECT.*FOR UPDATE|'
 225|                             r'with.*transaction|@transaction|'
 226|                             r'atomic|lock|Lock|Mutex',
 227|                             ctx_body):
 228|                 findings.append(Finding(
 229|                     rule_id=RULE_ID, file_path=rel_path,
 230|                     line=_lineno(content, match.start()),
 231|                     severity="CRITICAL",
 232|                     title=f"Balance update without atomic locking — race condition risk",
 233|                     detail=f"Direct balance += at line {_lineno(content, match.start())} without SELECT FOR UPDATE or transaction isolation.",
 234|                     fix_suggestion="Use SELECT ... FOR UPDATE before balance modification. Or use UPDATE ... SET balance = balance + ? WHERE ... RETURNING balance.",
 235|                     noise_tier="normal",
 236|                 ))
 237| 
 238|         # 4. Cancel/refund without state check
 239|         cancel_funcs = CANCEL_MISSING_STATE_CHECK.finditer(content)
 240|         for match in cancel_funcs:
 241|             func_end = min(match.start() + 3000, len(content))
 242|             func_body = content[match.start():func_end]
 243|             if not PAYMENT_CONTEXT.search(func_body):
 244|                 continue
 245|             if not re.search(r'\.status\s*==|\.state\s*==|if\s+.*status|'
 246|                             r'can_be_cancelled|can_be_refunded|'
 247|                             r'is_refundable|is_cancellable|allowed_states',
 248|                             func_body):
 249|                 findings.append(Finding(
 250|                     rule_id=RULE_ID, file_path=rel_path,
 251|                     line=_lineno(content, match.start()),
 252|                     severity="HIGH",
 253|                     title=f"Cancel/refund without state validation: {match.group(0)}",
 254|                     detail="Cancel/refund function lacks state check. Risk: refund after completion.",
 255|                     fix_suggestion="Validate order status before processing cancel/refund. Define allowed transition states explicitly.",
 256|                     noise_tier="normal",
 257|                 ))
 258| 
 259|         # 5. Float for money
 260|         for match in FLOAT_MONEY.finditer(content):
 261|             findings.append(Finding(
 262|                 rule_id=RULE_ID, file_path=rel_path,
 263|                 line=_lineno(content, match.start()),
 264|                 severity="HIGH",
 265|                 title=f"Float used for monetary value: {match.group(0).strip()[:80]}",
 266|                 detail="Float arithmetic for money leads to rounding errors exploitable for arbitrage.",
 267|                 fix_suggestion="Use Decimal(str(amount)) for all monetary calculations. Never use float for money.",
 268|                 noise_tier="precise",
 269|             ))
 270| 
 271|         # 6. Webhook without signature verification
 272|         webhook_routes = WEBHOOK_NO_SIGNATURE.finditer(content)
 273|         for match in webhook_routes:
 274|             func_end = min(match.start() + 3000, len(content))
 275|             func_body = content[match.start():func_end]
 276|             if not re.search(r'verify.*signature|verify_signature|'
 277|                             r'validate.*signature|hmac|X-Signature|'
 278|                             r'X-Hub-Signature|webhook.*secret|sha256|sha512|'
 279|                             r'signature_header|compute_signature',
 280|                             func_body, re.I):
 281|                 findings.append(Finding(
 282|                     rule_id=RULE_ID, file_path=rel_path,
 283|                     line=_lineno(content, match.start()),
 284|                     severity="CRITICAL",
 285|                     title=f"Webhook handler without signature verification",
 286|                     detail="Webhook/callback endpoint lacks HMAC signature validation. Vulnerable to forged callbacks.",
 287|                     fix_suggestion="Validate webhook signature using shared secret (HMAC-SHA256). Compare constant-time. Include timestamp to prevent replay.",
 288|                     noise_tier="precise",
 289|                 ))
 290| 
 291|         # 7. Rate limiting missing on payment endpoints
 292|         payment_routes = list(re.finditer(
 293|             r'@(?:app|router|bp|blueprint)\\.(?:route|post|get).*'
 294|             r'(?:payment|payout|transfer|withdraw|deposit|charge|redeem|checkout|topup)',
 295|             content, re.IGNORECASE,
 296|         ))
 297|         for match in payment_routes:
 298|             route_end = min(match.end() + 2000, len(content))
 299|             route_body = content[match.start():route_end]
 300|             if not re.search(r'rate_limit|RateLimit|throttle|Throttle|'
 301|                             r'limiter|@limiter|@rate', route_body):
 302|                 findings.append(Finding(
 303|                     rule_id=RULE_ID, file_path=rel_path,
 304|                     line=_lineno(content, match.start()),
 305|                     severity="MEDIUM",
 306|                     title=f"Payment endpoint without rate limiting",
 307|                     detail="Sensitive payment endpoint lacks rate limit protection.",
 308|                     fix_suggestion="Add rate limiting: max 5-10 requests/minute per user for payment endpoints. Use token bucket or sliding window.",
 309|                     noise_tier="normal",
 310|                 ))
 311| 
 312|         # 8. Negative amount validation
 313|         amount_lines = MISSING_NEGATIVE_CHECK.finditer(content)
 314|         for match in amount_lines:
 315|             ctx_end = min(match.end() + 500, len(content))
 316|             ctx_body = content[match.end():ctx_end]
 317|             if not re.search(r'(?:if|assert).*(?:>\\s*0|>=|positive|'
 318|                             r'amount.*>[^=]|price.*>[^=]|validate.*amount|'
 319|                             r'raise.*ValueError)',
 320|                             ctx_body, re.I):
 321|                 findings.append(Finding(
 322|                     rule_id=RULE_ID, file_path=rel_path,
 323|                     line=_lineno(content, match.start()),
 324|                     severity="HIGH",
 325|                     title=f"Amount from request without negative validation",
 326|                     detail="Amount/price taken from request without checking > 0. Negative amounts can exploit refund logic.",
 327|                     fix_suggestion="Validate all amounts: must be > 0, within allowed range. Add explicit check before processing.",
 328|                     noise_tier="normal",
 329|                 ))
 330| 
 331|     return findings
```

---

### GS019 — `gs019_auth_session.py` (echelon 2, noise_tier `normal`, 401 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS019 — Authentication & Session Weaknesses Detector
   7| Echelon: 2 (SECURITY)
   8| Category: HIGH
   9| 
  10| Detects auth/session vulnerabilities — #5 in fintech pentest reports:
  11| 
  12| - SMS exhaustion / no rate limiting on OTP sends
  13| - Session fixation (no regeneration after login)
  14| - Weak session token generation (predictable)
  15| - Missing HttpOnly/Secure flags on session cookies
  16| - JWT without expiration (immortal tokens)
  17| - Hardcoded session secrets
  18| - Missing MFA for sensitive operations
  19| - Auth bypass via missing decorators
  20| - OTP brute-force protection missing
  21| - Password reset token weaknesses
  22| 
  23| Sources: 2026 Fintech Pentest Report, OWASP ASVS V2/V3, PCI-DSS 8
  24| """
  25| import re
  26| from pathlib import Path
  27| from . import AuditContext, Finding
  28| 
  29| RULE_ID = "GS019"
  30| ECHELON = 2
  31| NOISE_TIER = "normal"
  32| description = (
  33|     "Auth/session weaknesses — SMS exhaustion, session fixation, "
  34|     "weak tokens, missing cookie flags, immortal JWT, OTP brute-force"
  35| )
  36| 
  37| # ── Regex patterns ──────────────────────────────────────────────────────────
  38| 
  39| # 1. OTP/SMS send without rate limiting
  40| OTP_SEND_PATTERNS = re.compile(
  41|     r'def\s+(?:send_otp|send_sms|send_code|send_verification|'
  42|     r'request_otp|otp_request)',
  43|     re.IGNORECASE,
  44| )
  45| 
  46| NO_COOLDOWN_CHECK = re.compile(
  47|     r'(?:send_otp|send_sms|send_code).*'
  48|     r'(?!.*(?:cooldown|rate_limit|RateLimit|throttle|last_sent|'
  49|     r'resend.*(?:second|minute|hour)|wait|delay|backoff))',
  50|     re.IGNORECASE | re.DOTALL,
  51| )
  52| 
  53| # 2. Session fixation — login without session regeneration
  54| LOGIN_PATTERNS = re.compile(
  55|     r'def\s+(?:login|signin|sign_in|log_in)\s*\(',
  56|     re.IGNORECASE,
  57| )
  58| 
  59| NO_SESSION_REGENERATION = re.compile(
  60|     r'(?:login|signin|sign_in|log_in).*'
  61|     r'(?!.*(?:session\\.regenerate|session_regenerate_id|'
  62|     r'new_session|clear_session|session\\.clear|logout.*before|'
  63|     r'request\\.session\\.clear|flush.*session|rotate.*session|'
  64|     r'contrib\.auth\.login|login\(request|cycle_key))',
  65|     re.IGNORECASE | re.DOTALL,
  66| )
  67| 
  68| # 3. Missing HttpOnly/Secure/SameSite on cookies
  69| SET_COOKIE_PATTERNS = re.compile(
  70|     r'(?:set_cookie|Set-Cookie|response\.set_cookie|'
  71|     r'response\.headers\[.Set-Cookie|make_response.*set_cookie)',
  72|     re.IGNORECASE,
  73| )
  74| 
  75| MISSING_COOKIE_FLAGS = re.compile(
  76|     r'set_cookie\\([^)]+\\)'
  77|     r'(?!.*(?:httponly|HttpOnly|secure|Secure|samesite|SameSite))',
  78|     re.IGNORECASE | re.DOTALL,
  79| )
  80| 
  81| # 4. JWT without expiration
  82| JWT_NO_EXPIRATION = re.compile(
  83|     r'(?:jwt\\.encode|jwt\\.sign|create_access_token|'
  84|     r'create_refresh_token|JWT\\.encode)\\([^)]*\\)',
  85|     re.IGNORECASE,
  86| )
  87| 
  88| NO_EXP_CHECK = re.compile(
  89|     r'(?:jwt\\.encode|create_access_token).*'
  90|     r'(?!.*(?:exp(?:ires)?|expiration|expiry|exp_delta|'
  91|     r'timedelta|datetime\\.utcnow|time\\.time|EXPIRATION))',
  92|     re.IGNORECASE | re.DOTALL,
  93| )
  94| 
  95| # 5. Hardcoded session/flask secret
  96| SESSION_SECRET_HARDCODED = re.compile(
  97|     r'(?:SESSION_SECRET|FLASK_SECRET|SECRET_KEY|JWT_SECRET|'
  98|     r'APP_SECRET|CSRF_SECRET|session_secret)\s*=\s*["\']'
  99|     r'(?!.*(?:os\.environ|os\.getenv|env\.get|config\(|'
 100|     r'getenv|process\.env|import.*secret))'
 101|     r'([^"\']{4,})["\']',
 102|     re.IGNORECASE,
 103| )
 104| 
 105| # Flask/object dict-assignment: app.config['SECRET_KEY'] = 'value'
 106| FLASK_CONFIG_SECRET_HARDCODED = re.compile(
 107|     r"(?:config|CONFIG)\s*\[['\"]?(?:SESSION_|FLASK_|APP_|CSRF_)?"
 108|     r"(?:SECRET|secret)[_\s]?(?:KEY|key)?['\"]?\s*\]\s*=\s*['\"]"
 109|     r"([^'\"]{4,})['\"]",
 110|     re.IGNORECASE,
 111| )
 112| 
 113| # 6. Missing MFA for sensitive operations
 114| SENSITIVE_OPS = re.compile(
 115|     r'def\s+(?:withdraw|transfer|payout|delete_account|'
 116|     r'change_password|reset_password|update_email|add_payment_method)',
 117|     re.IGNORECASE,
 118| )
 119| 
 120| NO_MFA_CHECK = re.compile(
 121|     r'(?:withdraw|transfer|payout|delete_account|change_password).*'
 122|     r'(?!.*(?:mfa|2fa|otp|totp|verify.*code|confirm.*code|'
 123|     r'challenge|authenticator|second.*factor))',
 124|     re.IGNORECASE | re.DOTALL,
 125| )
 126| 
 127| # 7. Decorator-based auth bypass (missing @login_required, @auth_required)
 128| ROUTE_PATTERN = re.compile(
 129|     r'@(?:app|router|bp|blueprint|routes)\\.(?:route|get|post|put|delete|patch)',
 130|     re.IGNORECASE,
 131| )
 132| 
 133| AUTH_DECORATORS = re.compile(
 134|     r'@(?:login_required|auth_required|authenticated|'
 135|     r'require_auth|jwt_required|token_required|'
 136|     r'permission_required|role_required|has_permission|'
 137|     r'authorize|guard)',
 138|     re.IGNORECASE,
 139| )
 140| 
 141| # 8. OTP without brute-force protection
 142| OTP_VERIFY_PATTERNS = re.compile(
 143|     r'def\s+(?:verify_otp|check_otp|validate_otp|verify_code|'
 144|     r'confirm_code|verify_sms|check_code)',
 145|     re.IGNORECASE,
 146| )
 147| 
 148| NO_BRUTE_FORCE = re.compile(
 149|     r'(?:verify_otp|check_otp|verify_code).*'
 150|     r'(?!.*(?:attempt|retry|fail.*count|lock|block|'
 151|     r'throttle|rate_limit|max.*try|too_many))',
 152|     re.IGNORECASE | re.DOTALL,
 153| )
 154| 
 155| # 9. Password reset token weaknesses
 156| RESET_TOKEN_PATTERNS = re.compile(
 157|     r'def\s+(?:reset_password|forgot_password|password_reset|'
 158|     r'generate_reset_token|create_reset_token)',
 159|     re.IGNORECASE,
 160| )
 161| 
 162| WEAK_RESET_TOKEN = re.compile(
 163|     r'(?:reset.*token|token.*reset)\s*=\s*'
 164|     r'(?:random\.randint|random\.choice|str\(uuid|hashlib\.md5|'
 165|     r'["\'].{1,16}["\']|secrets\.token_hex\([1-7]\))',
 166|     re.IGNORECASE,
 167| )
 168| 
 169| 
 170| def _lineno(content: str, pos: int) -> int:
 171|     return content[:pos].count("\n") + 1
 172| 
 173| 
 174| def _has_auth_decorator(content: str, route_pos: int) -> bool:
 175|     """Check if a route has auth decorators within preceding 5 lines."""
 176|     lines_before = content[max(0, route_pos - 500):route_pos].split("\n")
 177|     recent = "\n".join(lines_before[-6:])
 178|     return bool(AUTH_DECORATORS.search(recent))
 179| 
 180| 
 181| _TEST_SECRET_MARKERS = (
 182|     '0x0000', '10000000-', '6leixact',   # hCaptcha / reCAPTCHA public test keys
 183|     'dummy', 'fake', 'placeholder', 'changeme', 'your-', 'example', 'sample',
 184|     'xxx', '***',
 185| )
 186| 
 187| 
 188| def _is_placeholder_secret(value: str) -> bool:
 189|     return any(m in value.lower() for m in _TEST_SECRET_MARKERS)
 190| 
 191| 
 192| def detect(ctx: AuditContext) -> list[Finding]:
 193|     if "GS019" in ctx.skipped_detectors:
 194|         return []
 195|     findings = []
 196| 
 197|     scan_extensions = (".py", ".js", ".ts", ".go", ".java", ".rb", ".php")
 198| 
 199|     for fp in ctx.get_source_files(extensions=scan_extensions):
 200|         if re.search(r'(?:^|/)(?:tests?|fixtures?|examples?|samples?|e2e|__tests__)/', str(fp), re.I):
 201|             continue
 202|         if re.search(r'(?:^test_|_test\.|tests?\.py|testing\.py|conftest\.)', fp.name, re.I):
 203|             continue
 204|         try:
 205|             content = fp.read_text()
 206|         except Exception:
 207|             continue
 208|         rel_path = str(fp.relative_to(ctx.path))
 209| 
 210|         # 1. OTP/SMS send without rate limiting
 211|         otp_funcs = OTP_SEND_PATTERNS.finditer(content)
 212|         for match in otp_funcs:
 213|             # An @abstractmethod declaration sends no SMS and has no body to
 214|             # rate-limit — it is not an SMS-exhaustion vulnerability.
 215|             decorators = content[max(0, match.start() - 300):match.start()]
 216|             if re.search(r'@(?:abc\.)?abstractmethod\b', decorators, re.I):
 217|                 continue
 218|             # A stub body (pass / ... / raise NotImplementedError) has no
 219|             # send-path to throttle either.
 220|             func_head = content[match.start():min(match.start() + 500, len(content))]
 221|             if re.search(r':\s*(?:pass|\.\.\.|raise\s+NotImplementedError)\s*(?:#.*)?$',
 222|                          func_head, re.M | re.I):
 223|                 continue
 224|             func_end = min(match.start() + 3000, len(content))
 225|             func_body = content[match.start():func_end]
 226|             if not re.search(r'cooldown|rate_limit|RateLimit|throttle|'
 227|                             r'last_sent|resend.*(?:second|minute|hour)|'
 228|                             r'wait|delay|backoff|cool.*down|too_often',
 229|                             func_body, re.I):
 230|                 findings.append(Finding(
 231|                     rule_id=RULE_ID, file_path=rel_path,
 232|                     line=_lineno(content, match.start()),
 233|                     severity="CRITICAL",
 234|                     title=f"OTP/SMS send without rate limiting: {match.group(0)}",
 235|                     detail="SMS/OTP send function lacks cooldown/throttle. Risk: SMS exhaustion, financial loss.",
 236|                     fix_suggestion="Add cooldown (60s between sends per phone). Daily limit per number. Rate limit per IP.",
 237|                     noise_tier="precise",
 238|                 ))
 239| 
 240|         # 2. Session fixation
 241|         login_funcs = LOGIN_PATTERNS.finditer(content)
 242|         for match in login_funcs:
 243|             func_end = min(match.start() + 3000, len(content))
 244|             func_body = content[match.start():func_end]
 245|             if not re.search(r'session\.regenerate|session_regenerate_id|'
 246|                             r'new_session|clear_session|session\.clear|'
 247|                             r'logout.*before|flush.*session|rotate.*session|'
 248|                             r'request\.session\.clear|contrib\.auth|cycle_key',
 249|                             func_body, re.I):
 250|                 findings.append(Finding(
 251|                     rule_id=RULE_ID, file_path=rel_path,
 252|                     line=_lineno(content, match.start()),
 253|                     severity="HIGH",
 254|                     title=f"Login without session regeneration: {match.group(0)}",
 255|                     detail="Session ID not regenerated after login. Vulnerable to session fixation.",
 256|                     fix_suggestion="Call session.regenerate() or session_regenerate_id() immediately after successful authentication.",
 257|                     noise_tier="normal",
 258|                 ))
 259| 
 260|         # 3. Missing cookie flags
 261|         for match in MISSING_COOKIE_FLAGS.finditer(content):
 262|             findings.append(Finding(
 263|                 rule_id=RULE_ID, file_path=rel_path,
 264|                 line=_lineno(content, match.start()),
 265|                 severity="HIGH",
 266|                 title="Cookie set without HttpOnly/Secure/SameSite flags",
 267|                 detail=match.group(0)[:120],
 268|                 fix_suggestion="Add httponly=True, secure=True, samesite='Strict' to all session/auth cookies.",
 269|                 noise_tier="precise",
 270|             ))
 271| 
 272|         # 4. JWT without expiration
 273|         jwt_encodes = JWT_NO_EXPIRATION.finditer(content)
 274|         for match in jwt_encodes:
 275|             ctx_end = min(match.end() + 2000, len(content))
 276|             ctx_body = content[match.start():ctx_end]
 277|             if not re.search(r'exp(?:ires)?\\b|expiration|expiry|exp_delta|'
 278|                             r'timedelta|datetime\\.utcnow|time\\.time\\b|'
 279|                             r'EXPIRATION|access_token_expire',
 280|                             ctx_body, re.I):
 281|                 findings.append(Finding(
 282|                     rule_id=RULE_ID, file_path=rel_path,
 283|                     line=_lineno(content, match.start()),
 284|                     severity="HIGH",
 285|                     title="JWT created without expiration claim",
 286|                     detail="JWT.encode without 'exp' claim. Tokens are immortal.",
 287|                     fix_suggestion="Always set 'exp' claim on all JWTs. Max 15 minutes for access tokens, 7 days for refresh tokens.",
 288|                     noise_tier="precise",
 289|                 ))
 290| 
 291|         # 5. Hardcoded session secrets
 292|         for match in SESSION_SECRET_HARDCODED.finditer(content):
 293|             secret_value = match.group(1)
 294|             if _is_placeholder_secret(secret_value) or 'os.environ' in secret_value.lower():
 295|                 continue
 296|             findings.append(Finding(
 297|                 rule_id=RULE_ID, file_path=rel_path,
 298|                 line=_lineno(content, match.start()),
 299|                 severity="CRITICAL",
 300|                 title=f"Hardcoded session/JWT secret: {match.group(0).strip()[:100]}",
 301|                 detail="Session/JWT secret hardcoded in source. Anyone with code access can forge tokens.",
 302|                 fix_suggestion="Load from environment variable or secrets manager. Use random 64+ char secret.",
 303|                 noise_tier="precise",
 304|                 secret_value=secret_value,
 305|             ))
 306| 
 307|         # 5b. Hardcoded secrets via Flask/object dict-assignment
 308|         for match in FLASK_CONFIG_SECRET_HARDCODED.finditer(content):
 309|             secret_value = match.group(1)
 310|             if _is_placeholder_secret(secret_value) or 'os.environ' in secret_value.lower():
 311|                 continue
 312|             findings.append(Finding(
 313|                 rule_id=RULE_ID, file_path=rel_path,
 314|                 line=_lineno(content, match.start()),
 315|                 severity="CRITICAL",
 316|                 title=f"Hardcoded session/JWT secret (config dict-assignment): {match.group(0).strip()[:100]}",
 317|                 detail="Session/JWT secret hardcoded via app.config[]. Anyone with code access can forge tokens.",
 318|                 fix_suggestion="Load from environment variable or secrets manager. Use random 64+ char secret.",
 319|                 noise_tier="precise",
 320|                 secret_value=secret_value,
 321|             ))
 322| 
 323|         # 6. Missing MFA on sensitive operations
 324|         sensitive_funcs = SENSITIVE_OPS.finditer(content)
 325|         for match in sensitive_funcs:
 326|             func_end = min(match.start() + 3000, len(content))
 327|             func_body = content[match.start():func_end]
 328|             if not re.search(r'mfa|2fa|otp|totp|verify.*code|confirm.*code|'
 329|                             r'challenge|authenticator|second.*factor|'
 330|                             r'verification.*code',
 331|                             func_body, re.I):
 332|                 findings.append(Finding(
 333|                     rule_id=RULE_ID, file_path=rel_path,
 334|                     line=_lineno(content, match.start()),
 335|                     severity="MEDIUM",
 336|                     title=f"Sensitive operation without MFA: {match.group(0)}",
 337|                     detail="Withdraw/transfer/password-change without second factor. PCI-DSS 8.3 requires MFA for sensitive ops.",
 338|                     fix_suggestion="Add OTP/TOTP challenge before executing sensitive operations.",
 339|                     noise_tier="normal",
 340|                 ))
 341| 
 342|         # 7. Auth bypass — routes without @auth_required
 343|         all_routes = ROUTE_PATTERN.finditer(content)
 344|         for match in all_routes:
 345|             # Check only non-trivial routes (not /health, /ping, /status)
 346|             route_line = content[match.end():min(match.end() + 200, len(content))]
 347|             if re.search(r'(?:/health|/ping|/status|/metrics|/ready)', route_line):
 348|                 continue
 349|             if not _has_auth_decorator(content, match.start()):
 350|                 # Get the function definition line
 351|                 func_match = re.search(
 352|                     r'def\s+(\w+)',
 353|                     content[match.end():min(match.end() + 500, len(content))]
 354|                 )
 355|                 func_name = func_match.group(1) if func_match else "unknown"
 356|                 findings.append(Finding(
 357|                     rule_id=RULE_ID, file_path=rel_path,
 358|                     line=_lineno(content, match.start()),
 359|                     severity="MEDIUM",
 360|                     title=f"Route without auth decorator: {func_name}",
 361|                     detail=f"Route '{func_name}' lacks @login_required or equivalent. May be intentional (public API) or an oversight.",
 362|                     fix_suggestion="Verify this route is intentionally public. If protected, add @login_required decorator.",
 363|                     noise_tier="normal",
 364|                 ))
 365| 
 366|         # 8. OTP verify without brute-force protection
 367|         otp_verifies = OTP_VERIFY_PATTERNS.finditer(content)
 368|         for match in otp_verifies:
 369|             func_end = min(match.start() + 3000, len(content))
 370|             func_body = content[match.start():func_end]
 371|             if not re.search(r'attempt|retry|fail.*count|lock|block|'
 372|                             r'throttle|rate_limit|max.*try|too_many|'
 373|                             r'MAX_ATTEMPTS|attempts_left',
 374|                             func_body, re.I):
 375|                 findings.append(Finding(
 376|                     rule_id=RULE_ID, file_path=rel_path,
 377|                     line=_lineno(content, match.start()),
 378|                     severity="HIGH",
 379|                     title=f"OTP verification without brute-force protection: {match.group(0)}",
 380|                     detail="OTP verify function lacks attempt counting/lockout. 6-digit OTP = 1M combinations, brute-forceable.",
 381|                     fix_suggestion="Limit to 5 attempts per OTP. Add exponential backoff. Lock account after 10 failed attempts.",
 382|                     noise_tier="precise",
 383|                 ))
 384| 
 385|         # 9. Weak password reset token
 386|         reset_funcs = RESET_TOKEN_PATTERNS.finditer(content)
 387|         for match in reset_funcs:
 388|             func_end = min(match.start() + 2000, len(content))
 389|             func_body = content[match.start():func_end]
 390|             if WEAK_RESET_TOKEN.search(func_body):
 391|                 findings.append(Finding(
 392|                     rule_id=RULE_ID, file_path=rel_path,
 393|                     line=_lineno(content, match.start()),
 394|                     severity="CRITICAL",
 395|                     title=f"Weak password reset token generation: {match.group(0)}",
 396|                     detail="Reset token uses predictable source (randint, short string, MD5). Tokens can be guessed.",
 397|                     fix_suggestion="Use secrets.token_urlsafe(32) or equivalent cryptographically-secure random generator. Min 256 bits entropy.",
 398|                     noise_tier="precise",
 399|                 ))
 400| 
 401|     return findings
```

---

### GS020 — `gs020_xss_injection.py` (echelon 1, noise_tier `normal`, 341 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS020 — XSS / HTML Injection / Template Injection.
   7| 
   8| Web Hacking 101 + Real-World Bug Hunting:
   9| - Reflected/stored/DOM XSS
  10| - HTML injection (innerHTML, dangerouslySetInnerHTML)
  11| - Template injection (SSTI — Jinja2, Django, ERB, Blade)
  12| - CSP bypass patterns
  13| 
  14| ECHELON: 1 (precise patterns, high signal)
  15| """
  16| 
  17| from __future__ import annotations
  18| 
  19| import re
  20| from pathlib import Path
  21| 
  22| from . import AuditContext, Detector, Finding
  23| 
  24| RULE_ID = "GS020"
  25| ECHELON = 1
  26| NOISE_TIER = "normal"
  27| description = "XSS / HTML / Template Injection — reflected, stored, DOM, SSTI (Web Hacking 101)"
  28| 
  29| # ── XSS Patterns ──────────────────────────────────────────────────────────────
  30| 
  31| XSS_PATTERNS: list[tuple[str, str, str]] = [
  32|     # DOM XSS — dangerous sinks
  33|     (r'\.innerHTML\s*=', "DOM XSS: .innerHTML assignment — use .textContent instead", "HIGH"),
  34|     (r'dangerouslySetInnerHTML', "DOM XSS: dangerouslySetInnerHTML in React", "HIGH"),
  35|     (r'\.outerHTML\s*=', "DOM XSS: .outerHTML assignment", "HIGH"),
  36|     (r'document\.write\s*\(', "DOM XSS: document.write() with user input", "HIGH"),
  37|     (r'\.insertAdjacentHTML\s*\(', "DOM XSS: insertAdjacentHTML()", "HIGH"),
  38|     (r'eval\s*\(\s*[\"\'\`]', "DOM XSS: eval() with string input", "CRITICAL"),
  39|     (r'setTimeout\s*\(\s*[\"\'\`]', "Potential DOM XSS: setTimeout with string argument", "MEDIUM"),
  40|     (r'setInterval\s*\(\s*[\"\'\`]', "Potential DOM XSS: setInterval with string argument", "MEDIUM"),
  41| 
  42|     # Reflected XSS — unsanitized output
  43|     (r'echo\s+\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\[', "Reflected XSS: direct output of user input in PHP", "CRITICAL"),
  44|     (r'print\s*\(\s*request\.(?:args|form|values|json)\[', "Reflected XSS: Flask request parameter in output", "HIGH"),
  45|     (r'<%=.*(?:params|request\.(?:params|query)|@request)', "Reflected XSS: ERB/Rails raw output of request params", "CRITICAL"),
  46|     (r'Response\.Write\s*\(\s*Request', "Reflected XSS: Response.Write with Request in ASP.NET", "CRITICAL"),
  47|     (r'<\?=\s*\$_(?:_GET|_POST|_REQUEST)', "Reflected XSS: PHP short echo of user input", "CRITICAL"),
  48|     (r'<%=.*(?:request\.getParameter|request\.getAttribute|param\.|params\.)', "Reflected XSS: JSP raw output of user input", "CRITICAL"),
  49|     (r'<c:out\s+value\s*=\s*["\'].*escapeXml\s*=\s*["\']false["\']', "Reflected XSS: JSTL c:out with escapeXml=false", "HIGH"),
  50| 
  51|     # Stored XSS
  52|     (r'\.innerHTML\s*=\s*.*\.(?:value|innerText|textContent)', "Stored XSS: innerHTML from stored content", "MEDIUM"),
  53| 
  54|     # Template Injection (SSTI)
  55|     (r'render_template_string\s*\(', "SSTI: Flask render_template_string with user input", "CRITICAL"),
  56|     (r'env\.from_string\s*\(', "SSTI: Jinja2 env.from_string with user input", "CRITICAL"),
  57|     (r'Template\s*\(\s*.*\+', "SSTI: Go html/template with string concatenation", "HIGH"),
  58|     (r'ERB\.new\s*\(', "SSTI: ERB.new with user input in Ruby", "CRITICAL"),
  59|     (r'\{\s*\{\s*.*request\.', "SSTI: Django/Jinja2 template with request object", "MEDIUM"),
  60| 
  61|     # Python f-string / format HTML injection (Reflected XSS)
  62|     (r'f[\"\']<\s*\w+[^\"\']*\{[a-zA-Z_]\w*\}', "Reflected XSS: f-string HTML interpolation — user input in tag", "HIGH"),
  63|     (r'[\"\']<[^\"\']*\{[^}]*\}[^\"\']*>[\"\']\s*\.format\s*\(', "Reflected XSS: .format() HTML interpolation", "HIGH"),
  64|     (r'[\"\']<[^\"\']*%s[^\"\']*>[\"\']\s*%\s*', "Reflected XSS: %-formatting HTML interpolation", "MEDIUM"),
  65|     (r'f[\"\']<\s*script[^\"\']*\{[a-zA-Z_]\w*\}', "Reflected XSS: f-string script tag with variable", "CRITICAL"),
  66| 
  67|     # Template literals with user input (JS)
  68|     (r'`<\w+[^`]*\$\{[a-zA-Z_]\w*\}', "Reflected XSS: template literal HTML with variable", "HIGH"),
  69| ]
  70| 
  71| # ── HTML Injection Patterns ───────────────────────────────────────────────────
  72| 
  73| HTML_INJECTION_PATTERNS: list[tuple[str, str, str]] = [
  74|     (r'v-html\s*=', "HTML Injection: Vue v-html directive — use v-text", "MEDIUM"),
  75|     (r'ng-bind-html\s*=', "HTML Injection: Angular ng-bind-html", "MEDIUM"),
  76| ]
  77| 
  78| # ── Files to scan ─────────────────────────────────────────────────────────────
  79| 
  80| FILE_EXTENSIONS = {
  81|     '.py', '.js', '.jsx', '.ts', '.tsx', '.php', '.rb', '.erb',
  82|     '.html', '.htm', '.vue', '.svelte', '.go', '.java', '.cs',
  83|     '.aspx', '.jsp',
  84| }
  85| 
  86| EXCLUDE_DIRS = {'node_modules', 'vendor', 'dist', '.git', '__pycache__', 'bower_components'}
  87| 
  88| EXCLUDE_PATTERNS = ['test_', 'test/', 'spec_', 'spec/', '.test.', '.spec.', '__test__']
  89| 
  90| 
  91| # ── Detector ─────────────────────────────────────────────────────────────────
  92| 
  93| def detect(ctx: AuditContext) -> list[Finding]:
  94|     findings: list[Finding] = []
  95|     files = _collect_files(ctx.path)
  96| 
  97|     for file_path in files:
  98|         try:
  99|             content = file_path.read_text(errors='replace')
 100|         except (OSError, UnicodeDecodeError):
 101|             continue
 102| 
 103|         rel_path = str(file_path.relative_to(ctx.path))
 104| 
 105|         for pattern, message, severity in XSS_PATTERNS:
 106|             for match in re.finditer(pattern, content, re.IGNORECASE):
 107|                 line_no = content[:match.start()].count('\n') + 1
 108|                 snippet = _extract_line(content, line_no)
 109| 
 110|                 # Multiline DOM-XSS assignment (`.innerHTML =\n"static"`) puts
 111|                 # the RHS on the next line; fold it in so the static-string
 112|                 # FP suppression below can see it.
 113|                 if pattern in (r'\.innerHTML\s*=', r'\.outerHTML\s*=') and snippet.rstrip().endswith('='):
 114|                     _next = _extract_line(content, line_no + 1)
 115|                     if _next:
 116|                         snippet = snippet + '\n' + _next
 117| 
 118|                 if _is_false_positive(snippet, pattern):
 119|                     continue
 120| 
 121|                 # Context-aware severity adjustment (Precision First)
 122|                 context_start = max(0, line_no - 3)
 123|                 context_end = min(len(lines := content.split('\n')), line_no + 2)
 124|                 context = '\n'.join(lines[context_start:context_end])
 125|                 adjusted_severity = _adjust_xss_severity(severity, pattern, context)
 126| 
 127|                 # Suppress reflected-XSS with no taint and no sanitizer —
 128|                 # framework-internal rendering (error pages, debuggers, test apps).
 129|                 # BUT preserve TP: if the interpolated var is a function parameter,
 130|                 # it may be user-controlled upstream — downgrade instead of suppress.
 131|                 if adjusted_severity == "_SUPPRESS":
 132|                     var = _interpolated_var(snippet, pattern)
 133|                     if var and _is_function_parameter(content, line_no, var):
 134|                         adjusted_severity = {"CRITICAL": "HIGH", "HIGH": "MEDIUM"}.get(severity, severity)
 135|                     else:
 136|                         continue
 137| 
 138|                 # SSTI: env.from_string(<bare_lowercase_id>) with no taint is a
 139|                 # library-internal API call (jinja's own from_string), not user
 140|                 # input. render_template_string is NOT suppressed — a bare id
 141|                 # there (e.g. render_template_string(user_input)) is a TP.
 142|                 if pattern == r'env\.from_string\s*\(':
 143|                     m = re.search(r'from_string\s*\(\s*([a-z_]\w*)', snippet)
 144|                     if m and not _has_tainted_source(context) and not _has_xss_sanitizer(context):
 145|                         continue
 146| 
 147|                 # DOM XSS: .innerHTML/.outerHTML = <variable> is ambiguous — the
 148|                 # variable may be attacker-controlled (e.g. pygoat a9.js
 149|                 # `li.innerHTML = data.logs[i]`). Static string literals are
 150|                 # already suppressed in _is_false_positive; a variable is NOT
 151|                 # suppressed (it is a potential TP, kept as-is).
 152|                 findings.append(Finding(
 153|                     rule_id=RULE_ID,
 154|                     severity=adjusted_severity,
 155|                     category=adjusted_severity,
 156|                     title=message,
 157|                     file_path=rel_path,
 158|                     line=line_no,
 159|                     detail=snippet.strip()[:200],
 160|                     cwe="CWE-79" if "XSS" in message else "CWE-94" if "SSTI" in message else "CWE-80",
 161|                     cvss=_cvss_for_severity(adjusted_severity),
 162|                 ))
 163| 
 164|         for pattern, message, severity in HTML_INJECTION_PATTERNS:
 165|             for match in re.finditer(pattern, content, re.IGNORECASE):
 166|                 line_no = content[:match.start()].count('\n') + 1
 167|                 snippet = _extract_line(content, line_no)
 168|                 findings.append(Finding(
 169|                     rule_id=RULE_ID,
 170|                     severity=severity,
 171|                     category=severity,
 172|                     title=message,
 173|                     file_path=rel_path,
 174|                     line=line_no,
 175|                     detail=snippet.strip()[:200],
 176|                     cwe="CWE-80",
 177|                     cvss="5.3",
 178|                 ))
 179| 
 180|     return findings
 181| 
 182| 
 183| def _collect_files(root: Path) -> list[Path]:
 184|     files = []
 185|     for ext in FILE_EXTENSIONS:
 186|         for f in root.rglob(f'*{ext}'):
 187|             parts = f.parts
 188|             if any(d in EXCLUDE_DIRS for d in parts):
 189|                 continue
 190|             if any(p in f.name for p in EXCLUDE_PATTERNS):
 191|                 continue
 192|             files.append(f)
 193|     return files
 194| 
 195| 
 196| def _extract_line(content: str, line_no: int) -> str:
 197|     lines = content.split('\n')
 198|     if 0 < line_no <= len(lines):
 199|         return lines[line_no - 1]
 200|     return ''
 201| 
 202| 
 203| def _is_false_positive(snippet: str, pattern: str) -> bool:
 204|     snippet_lower = snippet.lower()
 205|     # Skip comments
 206|     if snippet.strip().startswith('//') or snippet.strip().startswith('#'):
 207|         return True
 208|     if snippet.strip().startswith('<!--'):
 209|         return True
 210|     if snippet.strip().startswith('/*') or snippet.strip().startswith('*'):
 211|         return True
 212|     # Skip test/demo files
 213|     if 'test' in snippet_lower or 'demo' in snippet_lower or 'example' in snippet_lower:
 214|         if 'innerhtml' in pattern or 'document.write' in pattern:
 215|             return True
 216|     # Static innerHTML/outerHTML assignment without interpolation/concat is a
 217|     # hardcoded template, not user-controlled markup — FP.
 218|     if re.search(r'(?:innerHTML|outerHTML)\s*=\s*["\'\`](?![\s\S]*(\$\{|["\'\`]\s*\+))', snippet):
 219|         return True
 220|     # Static eval/setTimeout/setInterval string (no ${}, concat, or {var})
 221|     # is legacy/minified code, not user-controlled — FP.
 222|     if re.search(r'(?:eval|setTimeout|setInterval)\s*\(\s*["\'\`](?![\s\S]*(\$\{|["\'\`]\s*\+|\{\s*[a-zA-Z_]\w*\s*\}))', snippet):
 223|         return True
 224|     # dangerouslySetInnerHTML with a static literal is hardcoded markup, not user input — FP.
 225|     if re.search(r'dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*["\'`]', snippet):
 226|         return True
 227|     # render_template_string(<CONSTANT>) / from_string(<CONSTANT>) — a static
 228|     # module template, not user input — FP. SSTI needs user input reaching the
 229|     # template *string* (DETECTOR_BRIEF_GS020.md, v6 precision pass).
 230|     if 'render_template_string' in pattern or 'from_string' in pattern:
 231|         m = re.search(r'(?:render_template_string|from_string)\s*\(\s*([^,)]+)', snippet)
 232|         if m:
 233|             arg = m.group(1).strip()
 234|             # module-level UPPER_SNAKE constant — static template
 235|             if re.fullmatch(r'[A-Z_][A-Z0-9_]*', arg):
 236|                 return True
 237|             # plain string literal without interpolation/concat — static
 238|             if re.fullmatch(r'["\'`][^"\'`{}$+]*["\'`]', arg):
 239|                 return True
 240|     return False
 241| 
 242| 
 243| # ── XSS context-aware analysis (Precision First) ──────────────────────────
 244| 
 245| _XSS_SANITIZERS = re.compile(
 246|     r'(?:DOMPurify\.sanitize|escapeHtml|sanitizeHtml|encodeURIComponent|'
 247|     r'html\.escape|bleach\.clean|xss-filters|\.textContent\s*=|'
 248|     r'markupsafe\.escape|escape\s*\(|cgi\.escape|'
 249|     r'jinja2\.escape|\{\{\s*\w+\s*\|\s*e(?:scape)?\s*\}\}|'
 250|     r'esapi\.encoder|HtmlUtils\.htmlEscape)',
 251|     re.IGNORECASE,
 252| )
 253| 
 254| _XSS_TAINT_SOURCES = re.compile(
 255|     r'(?:request\.(?:args|form|values|json|data|GET|POST|COOKIE)|'
 256|     r'input\s*\(|params\[|location\.(?:search|hash|href)|'
 257|     r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|'
 258|     r'\.(?:value|innerText|textContent)\b)',
 259|     re.IGNORECASE,
 260| )
 261| 
 262| # Patterns where context analysis applies (all DOM + reflected XSS)
 263| _CONTEXT_AWARE_PATTERNS = frozenset({
 264|     '.innerHTML', 'dangerouslySetInnerHTML', '.outerHTML',
 265|     'insertAdjacentHTML', 'document.write',
 266|     # Python reflected XSS — sanitizer check applies
 267|     'f-string HTML', '.format() HTML', '%-formatting HTML',
 268|     'f-string script', 'template literal HTML',
 269| })
 270| 
 271| 
 272| def _has_xss_sanitizer(context: str) -> bool:
 273|     """Check if surrounding code has XSS sanitizer calls."""
 274|     return bool(_XSS_SANITIZERS.search(context))
 275| 
 276| 
 277| def _has_tainted_source(context: str) -> bool:
 278|     """Check if variable originates from user input."""
 279|     return bool(_XSS_TAINT_SOURCES.search(context))
 280| 
 281| 
 282| # Reflected-XSS patterns are HTML interpolation where a taint source must be
 283| # present to justify HIGH/CRITICAL. Without taint they are a weak signal.
 284| # NOTE: f-string patterns are `f["']...`, so the marker is `f[` (not `f"`/`f'`).
 285| _REFLECTED_PATTERN_MARKERS = ('.format(', '%s', '${', 'f[')
 286| 
 287| 
 288| def _adjust_xss_severity(
 289|     severity: str, pattern: str, context: str
 290| ) -> str:
 291|     """Adjust XSS severity based on sanitizer/taint context analysis."""
 292|     has_sanitizer = _has_xss_sanitizer(context)
 293|     has_taint = _has_tainted_source(context)
 294| 
 295|     if has_sanitizer:
 296|         return "LOW"          # sanitizer present — downgrade significantly
 297|     if has_taint:
 298|         if severity not in ("CRITICAL", "HIGH"):
 299|             return "HIGH"     # tainted source, no sanitizer — escalate
 300|         return severity
 301|     # React dangerouslySetInnerHTML without taint is static markup, not XSS —
 302|     # suppress. With taint it is handled above (has_taint → HIGH/CRITICAL).
 303|     if "dangerouslySetInnerHTML" in pattern:
 304|         return "_SUPPRESS"
 305|     # No taint, no sanitizer: HTML interpolation without confirmed user input
 306|     # is framework-internal rendering (error pages, debuggers, test apps), not an
 307|     # XSS sink — suppress. Real reflected XSS requires attacker-controlled input
 308|     # reaching the sink. Sentinel "_SUPPRESS" is handled by detect().
 309|     if any(m in pattern for m in _REFLECTED_PATTERN_MARKERS):
 310|         return "_SUPPRESS"
 311|     return severity
 312| 
 313| 
 314| def _interpolated_var(snippet: str, pattern: str) -> str:
 315|     """Return the interpolated identifier from an f-string/format HTML snippet."""
 316|     m = re.search(r'\{([a-zA-Z_]\w*)\}', snippet)
 317|     return m.group(1) if m else ""
 318| 
 319| 
 320| def _is_function_parameter(content: str, line_no: int, var: str) -> bool:
 321|     """True if `var` is a parameter of the nearest enclosing `def` above line_no.
 322| 
 323|     Preserves TP for reflected XSS where the interpolated value arrives as a
 324|     function argument (e.g. `def render(name): return f"<div>{name}</div>"`) —
 325|     the taint source lives in the caller, outside this file's context window.
 326|     """
 327|     lines = content.split("\n")
 328|     # line_no is 1-indexed; lines[] is 0-indexed, so the line above is
 329|     # lines[line_no-2]. Walk upward from there (up to 60 lines).
 330|     start = max(0, line_no - 2)
 331|     stop = max(-1, line_no - 62)
 332|     for i in range(start, stop, -1):
 333|         m = re.search(r'def\s+\w+\s*\(([^)]*)\)', lines[i])
 334|         if m:
 335|             params = re.findall(r'[a-zA-Z_]\w*', m.group(1))
 336|             return var in params
 337|     return False
 338| 
 339| 
 340| def _cvss_for_severity(severity: str) -> str:
 341|     return {"CRITICAL": "9.0", "HIGH": "7.5", "MEDIUM": "5.3", "LOW": "3.1", "INFO": "0.0"}.get(severity, "5.0")
```

---

### GS021 — `gs021_csrf_ssrf.py` (echelon 2, noise_tier `normal`, 153 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS021 — CSRF / SSRF Detection.
   7| 
   8| Real-World Bug Hunting + Web Hacking 101:
   9| - CSRF: missing CSRF tokens, same-site cookies, form without token
  10| - SSRF: URL params accepting internal hosts, AWS metadata, localhost bypass
  11| 
  12| ECHELON: 2 (needs context, broader patterns)
  13| """
  14| 
  15| from __future__ import annotations
  16| 
  17| import re
  18| from pathlib import Path
  19| 
  20| from . import AuditContext, Detector, Finding
  21| 
  22| RULE_ID = "GS021"
  23| ECHELON = 2
  24| NOISE_TIER = "normal"
  25| description = "CSRF / SSRF — missing tokens, internal URL fetches (Bug Hunting)"
  26| 
  27| # ── CSRF Patterns ─────────────────────────────────────────────────────────────
  28| 
  29| CSRF_PATTERNS: list[tuple[str, str, str]] = [
  30|     # Missing CSRF protection
  31|     (r'@csrf_exempt', "CSRF: Django @csrf_exempt decorator — disabled CSRF protection", "HIGH"),
  32|     (r'skip_before_action\s*:verify_authenticity_token', "CSRF: Rails skip_before_action for CSRF token", "HIGH"),
  33|     (r'protect_from_forgery\s+with:\s+:null_session', "CSRF: Rails null_session forgery protection (weak)", "MEDIUM"),
  34|     (r'csrf_protect\s*=\s*False', "CSRF: Flask-WTF CSRF protection disabled", "HIGH"),
  35|     (r'WTF_CSRF_ENABLED\s*=\s*False', "CSRF: Flask CSRF disabled globally", "HIGH"),
  36|     (r'csrf\.exempt', "CSRF: Django REST framework CSRF exempt", "HIGH"),
  37|     # Removed: "@app.route(...methods=['POST'])" matches any POST route, not a
  38|     # CSRF signal — JWT/JSON APIs have no CSRF surface. Real CSRF TPs are caught
  39|     # by @csrf_exempt / csrf_protect=False / skip_before_action above.
  40|     # Cookie flags
  41|     (r'SESSION_COOKIE_HTTPONLY\s*=\s*False', "CSRF: Django session cookie HttpOnly=False", "MEDIUM"),
  42|     (r'SESSION_COOKIE_SAMESITE\s*=\s*[\"\']None[\"\']', "CSRF: SameSite=None without Secure flag", "HIGH"),
  43|     (r'httponly\s*=\s*false', "CSRF: cookie httpOnly=false — vulnerable to XSS→CSRF", "MEDIUM"),
  44|     (r'samesite\s*=\s*[\"\']none[\"\']', "CSRF: SameSite=None — CSRF protection disabled", "HIGH"),
  45| ]
  46| 
  47| # ── SSRF Patterns ─────────────────────────────────────────────────────────────
  48| 
  49| SSRF_PATTERNS: list[tuple[str, str, str]] = [
  50|     # URL fetching with user input
  51|     (r'(?:urllib|requests|http\.client|axios|fetch|got|node-fetch)\.(?:get|post|request|fetch)\s*\(.*(?:request\.|params\[|req\.(?:query|body|params)|user_input|input\()',
  52|      "SSRF: HTTP request with user-controlled URL", "CRITICAL"),
  53|     # Indirect taint — request to a variable (likely a user-supplied URL)
  54|     (r'(?:requests|urllib\.request|httpx)\.(?:get|post|head|put|request)\s*\(\s*[a-zA-Z_]\w*\s*\)',
  55|      "SSRF review: HTTP request to a variable — taint not established", "INFO"),
  56|     (r'file_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST)', "SSRF: PHP file_get_contents with user input", "CRITICAL"),
  57|     (r'curl_exec\s*\(.*\$_(?:GET|POST|REQUEST)', "SSRF: PHP curl_exec with user-controlled URL", "CRITICAL"),
  58|     # Internal host references
  59|     (r'169\.254\.169\.254', "SSRF: AWS metadata endpoint in code", "CRITICAL"),
  60|     (r'metadata\.google\.internal', "SSRF: GCP metadata endpoint in code", "CRITICAL"),
  61|     (r'/var/run/docker\.sock', "SSRF/LFI: Docker socket reference in code", "HIGH"),
  62|     # URL construction with user input
  63|     (r'url\s*=\s*[\"\']https?://.*\{\{', "SSRF: URL template with variable interpolation", "HIGH"),
  64|     (r'f[\"\']https?://[^\"\']*\{[^}]*(?:request\.|params\[|req\.(?:query|body|params)|user_input|input\(|args\.get|form\.get|\$_GET|\$_POST)[^}]*\}', "SSRF: f-string URL with user variable", "HIGH"),
  65| ]
  66| 
  67| # Ruby-only SSRF — `open()`/`open-uri` открывают HTTP в Ruby, но `open()` в Python читает файл
  68| RUBY_SSRF_PATTERNS: list[tuple[str, str, str]] = [
  69|     (r'open-uri|URI\.open|open\s*\(\s*params\[', "SSRF: Ruby open-uri with user input", "HIGH"),
  70| ]
  71| 
  72| FILE_EXTENSIONS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.php', '.rb', '.go', '.java', '.cs'}
  73| 
  74| EXCLUDE_DIRS = {'node_modules', 'vendor', 'dist', '.git', '__pycache__'}
  75| 
  76| EXCLUDE_PATTERNS = ['test_', 'test/', '.test.', '.spec.', '__test__']
  77| 
  78| 
  79| def detect(ctx: AuditContext) -> list[Finding]:
  80|     findings: list[Finding] = []
  81|     files = _collect_files(ctx.path)
  82| 
  83|     for file_path in files:
  84|         try:
  85|             content = file_path.read_text(errors='replace')
  86|         except (OSError, UnicodeDecodeError):
  87|             continue
  88| 
  89|         rel_path = str(file_path.relative_to(ctx.path))
  90| 
  91|         for pattern, message, severity in CSRF_PATTERNS:
  92|             for match in re.finditer(pattern, content, re.IGNORECASE):
  93|                 line_no = content[:match.start()].count('\n') + 1
  94|                 snippet = _extract_line(content, line_no)
  95|                 if _is_false_positive(snippet):
  96|                     continue
  97|                 findings.append(Finding(
  98|                     rule_id=RULE_ID, severity=severity, category=severity,
  99|                     title=message, file_path=rel_path, line=line_no,
 100|                     detail=snippet.strip()[:200], cwe="CWE-352",
 101|                     cvss={"HIGH":"7.5","MEDIUM":"5.3","INFO":"0.0"}.get(severity,"5.0"),
 102|                 ))
 103| 
 104|         for pattern, message, severity in SSRF_PATTERNS:
 105|             for match in re.finditer(pattern, content, re.IGNORECASE):
 106|                 line_no = content[:match.start()].count('\n') + 1
 107|                 snippet = _extract_line(content, line_no)
 108|                 if _is_false_positive(snippet):
 109|                     continue
 110|                 findings.append(Finding(
 111|                     rule_id=RULE_ID, severity=severity, category=severity,
 112|                     title=message, file_path=rel_path, line=line_no,
 113|                     detail=snippet.strip()[:200], cwe="CWE-918",
 114|                     cvss={"CRITICAL":"9.1","HIGH":"7.5","INFO":"0.0"}.get(severity,"5.0"),
 115|                 ))
 116| 
 117|         if file_path.suffix == '.rb':
 118|             for pattern, message, severity in RUBY_SSRF_PATTERNS:
 119|                 for match in re.finditer(pattern, content, re.IGNORECASE):
 120|                     line_no = content[:match.start()].count('\n') + 1
 121|                     snippet = _extract_line(content, line_no)
 122|                     if _is_false_positive(snippet):
 123|                         continue
 124|                     findings.append(Finding(
 125|                         rule_id=RULE_ID, severity=severity, category=severity,
 126|                         title=message, file_path=rel_path, line=line_no,
 127|                         detail=snippet.strip()[:200], cwe="CWE-918",
 128|                         cvss={"CRITICAL":"9.1","HIGH":"7.5","INFO":"0.0"}.get(severity,"5.0"),
 129|                     ))
 130| 
 131|     return findings
 132| 
 133| 
 134| def _collect_files(root: Path) -> list[Path]:
 135|     files = []
 136|     for ext in FILE_EXTENSIONS:
 137|         for f in root.rglob(f'*{ext}'):
 138|             if any(d in f.parts for d in EXCLUDE_DIRS):
 139|                 continue
 140|             if any(p in f.name for p in EXCLUDE_PATTERNS):
 141|                 continue
 142|             files.append(f)
 143|     return files
 144| 
 145| 
 146| def _extract_line(content: str, line_no: int) -> str:
 147|     lines = content.split('\n')
 148|     return lines[line_no - 1] if 0 < line_no <= len(lines) else ''
 149| 
 150| 
 151| def _is_false_positive(snippet: str) -> bool:
 152|     s = snippet.strip()
 153|     return s.startswith('//') or s.startswith('#') or s.startswith('/*') or s.startswith('*')
```

---

### GS022 — `gs022_open_redirect.py` (echelon 2, noise_tier `normal`, 129 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS022 — Open Redirect / URL Manipulation.
   7| 
   8| Web Hacking 101 + Real-World Bug Hunting:
   9| - Open redirect via url/redirect/next/callback params
  10| - URL validation bypass (//evil.com, \\evil.com, @evil.com)
  11| - Path traversal in redirects
  12| 
  13| ECHELON: 2 (broader patterns, needs context)
  14| """
  15| 
  16| from __future__ import annotations
  17| 
  18| import re
  19| from pathlib import Path
  20| 
  21| from . import AuditContext, Detector, Finding
  22| 
  23| RULE_ID = "GS022"
  24| ECHELON = 2
  25| NOISE_TIER = "normal"
  26| description = "Open Redirect / URL Manipulation — redirect params, validation bypass (Web Hacking 101)"
  27| 
  28| OPEN_REDIRECT_PATTERNS: list[tuple[str, str, str]] = [
  29|     # Redirect with user-controlled URL
  30|     (r'redirect\s*\(\s*(?:request\.(?:args|form|query|params)|params\[|req\.(?:query|body))',
  31|      "Open Redirect: redirect() with user-controlled URL", "HIGH"),
  32|     (r'redirect\(.*\$_(?:GET|POST|REQUEST)', "Open Redirect: PHP redirect with user input", "CRITICAL"),
  33|     # ASP.NET: только user-controlled источники (индексаторы), НЕ Request.Url.AbsoluteUri/UrlReferrer
  34|     (r'(?-i:Redirect\s*\(\s*Request(?:\[[\'"]|\.QueryString\[[\'"]|\.Form\[[\'"]|\.Params\[[\'"]))',
  35|      "Open Redirect: ASP.NET Redirect with user input", "CRITICAL"),
  36|     (r'redirect_to\s+.*(?:params|request)', "Open Redirect: Rails redirect_to with params", "HIGH"),
  37|     (r'window\.location\s*=\s*.*(?:url|redirect|next|callback|return)', "Open Redirect: JS window.location with redirect param", "MEDIUM"),
  38|     (r'window\.location\.(?:href|replace)\s*=\s*.*(?:url|redirect|next|callback)', "Open Redirect: JS location change with redirect param", "MEDIUM"),
  39|     (r'HttpResponseRedirect\s*\(.*request', "Open Redirect: Django redirect with request data", "HIGH"),
  40|     (r'request\.(?:args|form|query|params)\.get\s*\(\s*[\"\'](?:redirect|url|next|return|callback|goto|redir|continue|target)[\"\']',
  41|      "Open Redirect: redirect/url/next param extracted from request", "HIGH"),
  42|     (r'\$_(?:GET|POST|REQUEST)\s*\[\s*[\"\'](?:redirect|url|next|return|callback|goto|redir)[\"\']',
  43|      "Open Redirect: PHP redirect param from user input", "CRITICAL"),
  44|     (r'url\.startswith\s*\(\s*[\"\']/', "Weak URL validation: only checks for leading /", "MEDIUM"),
  45|     (r'urlparse|url\.parse|URL\(', "URL parsing present — verify whitelist, not blacklist", "INFO"),
  46|     (r'\.replace\s*\(\s*[\"\']https?://[\"\']\s*,\s*[\"\']', "Weak URL validation: simple string replace", "MEDIUM"),
  47| ]
  48| 
  49| FILE_EXTENSIONS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.php', '.rb', '.go', '.java', '.cs'}
  50| 
  51| EXCLUDE_DIRS = {'node_modules', 'vendor', 'dist', '.git', '__pycache__'}
  52| 
  53| EXCLUDE_PATTERNS = ['test_', 'test/', '.test.', '.spec.', '__test__']
  54| 
  55| 
  56| def detect(ctx: AuditContext) -> list[Finding]:
  57|     findings: list[Finding] = []
  58|     files = _collect_files(ctx.path)
  59| 
  60|     for file_path in files:
  61|         try:
  62|             content = file_path.read_text(errors='replace')
  63|         except (OSError, UnicodeDecodeError):
  64|             continue
  65| 
  66|         rel_path = str(file_path.relative_to(ctx.path))
  67| 
  68|         for pattern, message, severity in OPEN_REDIRECT_PATTERNS:
  69|             for match in re.finditer(pattern, content, re.IGNORECASE):
  70|                 line_no = content[:match.start()].count('\n') + 1
  71|                 snippet = _extract_line(content, line_no)
  72|                 if _is_false_positive(snippet, content, line_no):
  73|                     continue
  74|                 findings.append(Finding(
  75|                     rule_id=RULE_ID, severity=severity, category=severity,
  76|                     title=message, file_path=rel_path, line=line_no,
  77|                     detail=snippet.strip()[:200], cwe="CWE-601",
  78|                     cvss={"CRITICAL":"8.1","HIGH":"6.1","MEDIUM":"4.3","INFO":"0.0"}.get(severity,"4.3"),
  79|                 ))
  80| 
  81|     return findings
  82| 
  83| 
  84| def _collect_files(root: Path) -> list[Path]:
  85|     files = []
  86|     for ext in FILE_EXTENSIONS:
  87|         for f in root.rglob(f'*{ext}'):
  88|             if any(d in f.parts for d in EXCLUDE_DIRS):
  89|                 continue
  90|             if any(p in f.name for p in EXCLUDE_PATTERNS):
  91|                 continue
  92|             files.append(f)
  93|     return files
  94| 
  95| 
  96| def _extract_line(content: str, line_no: int) -> str:
  97|     lines = content.split('\n')
  98|     return lines[line_no - 1] if 0 < line_no <= len(lines) else ''
  99| 
 100| 
 101| def _context(content: str, line_no: int, before: int, after: int) -> str:
 102|     lines = content.split('\n')
 103|     lo = max(0, line_no - 1 - before)
 104|     hi = min(len(lines), line_no - 1 + after + 1)
 105|     return '\n'.join(lines[lo:hi])
 106| 
 107| 
 108| def _is_false_positive(snippet: str, content: str, line_no: int) -> bool:
 109|     s = snippet.strip()
 110|     if s.startswith('//') or s.startswith('#') or s.startswith('/*') or s.startswith('*'):
 111|         return True
 112|     # Skip HTML comments
 113|     if s.startswith('<!--'):
 114|         return True
 115|     # Django redirect(request.path / get_full_path) — редирект на тот же путь,
 116|     # не на user-controlled URL (url_has_allowed_host_and_scheme не нужен)
 117|     if re.search(r'redirect\s*\(\s*request\.(?:path|get_full_path|path_info)', s, re.I):
 118|         return True
 119|     # INFO urlparse/URL( без redirect-контекста — легитимный парсинг, не open redirect
 120|     if re.search(r'urlparse|url\.parse|URL\(', s, re.I):
 121|         ctx = _context(content, line_no, 4, 3)
 122|         if not re.search(r'redirect|window\.location|HttpResponseRedirect|redirect_to', ctx, re.I):
 123|             return True
 124|     # request.args.get('next') с Django safe-валидацией — не open redirect
 125|     if re.search(r'request\.(?:args|form|query|params)\.get\s*\(\s*[\'\"](?:redirect|url|next|return|callback|goto|redir|continue|target)[\'\"]', s, re.I):
 126|         ctx = _context(content, line_no, 1, 4)
 127|         if re.search(r'url_has_allowed_host_and_scheme|is_safe_url|allowed_hosts', ctx, re.I):
 128|             return True
 129|     return False
```

---

### GS023 — `gs023_race_conditions.py` (echelon 3, noise_tier `noisy`, 146 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS023 — Race Conditions / TOCTOU.
   7| 
   8| Real-World Bug Hunting + Web Hacking 101:
   9| - Time-of-check to time-of-use (TOCTOU)
  10| - Parallel request races (double-spend, double-redeem)
  11| - Async race conditions in JS/Python
  12| - File system races (symlink, tmpfile)
  13| 
  14| ECHELON: 3 (semantic, needs code flow analysis)
  15| """
  16| 
  17| from __future__ import annotations
  18| 
  19| import re
  20| from pathlib import Path
  21| 
  22| from . import AuditContext, Detector, Finding
  23| 
  24| RULE_ID = "GS023"
  25| ECHELON = 3
  26| NOISE_TIER = "noisy"
  27| description = "Race Conditions / TOCTOU — double-spend, async races, fs races (Bug Hunting)"
  28| 
  29| RACE_PATTERNS: list[tuple[str, str, str]] = [
  30|     # TOCTOU — file system
  31|     (r'os\.path\.exists\s*\(.*\).*\n.*open\s*\(', "TOCTOU: exists() then open() — file may change between calls", "HIGH"),
  32|     (r'os\.access\s*\(.*\).*\n.*open\s*\(', "TOCTOU: os.access() then open() — race window", "HIGH"),
  33|     (r'Path\(.*\)\.exists\s*\(\).*\n.*open\s*\(', "TOCTOU: Path.exists() then open()", "MEDIUM"),
  34|     (r'tempfile\.mktemp\s*\(', "TOCTOU: tempfile.mktemp() race window", "MEDIUM"),
  35|     (r'os\.symlink\s*\(', "Potential TOCTOU: symlink creation — verify target validation", "INFO"),
  36| 
  37|     # Double-spend / payment races
  38|     (r'\.save\s*\(\).*\n.*\.save\s*\(\)', "Potential race: two saves without SELECT FOR UPDATE", "HIGH"),
  39|     (r'select_for_update|SELECT.*FOR UPDATE', "Race protection: SELECT FOR UPDATE (verify coverage)", "INFO"),
  40|     (r'\.objects\.(?:get|filter)\s*\(.*\).*\n.*\.save\s*\(', "Potential race: Django get-then-save without locking", "HIGH"),
  41|     (r'UPDATE.*WHERE.*\n.*SELECT', "Potential race: UPDATE then SELECT — lost update problem", "HIGH"),
  42|     (r'transaction\.atomic|@transaction\.atomic', "Transaction present — verify isolation level", "INFO"),
  43| 
  44|     # Async races
  45|     (r'await\s+.*\n.*await\s+.*(?:same_resource|balance|stock)', "Potential async race: parallel awaits on shared state", "MEDIUM"),
  46|     (r'threading\.(?:Lock|RLock|Semaphore)', "Race protection: threading lock (verify scope)", "INFO"),
  47| 
  48|     # Coupon/promo races
  49|     (r'(?:coupon|promo|voucher|discount).*\.(?:get|filter).*\n.*\.(?:delete|update|save)',
  50|      "Potential coupon race: get-then-use without locking", "HIGH"),
  51|     (r'(?:redeem|claim|apply).*coupon', "Coupon redemption — verify idempotency and locking", "MEDIUM"),
  52| 
  53|     # Idempotency
  54|     (r'idempotency_key|idempotent|Idempotency-Key', "Idempotency: key present (verify correctness)", "INFO"),
  55|     (r'stripe\.(?:charge|payment|customer).*create', "Stripe API — verify idempotency key", "INFO"),
  56| ]
  57| 
  58| FILE_EXTENSIONS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.rb', '.go', '.java', '.php'}
  59| 
  60| EXCLUDE_DIRS = {'node_modules', 'vendor', 'dist', '.git', '__pycache__', 'migrations'}
  61| 
  62| EXCLUDE_PATTERNS = ['test_', 'test/', '.test.', '.spec.', '__test__', 'migration']
  63| 
  64| 
  65| def detect(ctx: AuditContext) -> list[Finding]:
  66|     findings: list[Finding] = []
  67|     files = _collect_files(ctx.path)
  68| 
  69|     for file_path in files:
  70|         try:
  71|             content = file_path.read_text(errors='replace')
  72|         except (OSError, UnicodeDecodeError):
  73|             continue
  74| 
  75|         rel_path = str(file_path.relative_to(ctx.path))
  76|         if _is_skip_path(rel_path):
  77|             continue
  78| 
  79|         for pattern, message, severity in RACE_PATTERNS:
  80|             # Multi-line patterns need DOTALL
  81|             flags = re.IGNORECASE | (re.DOTALL if '\\n' in pattern else 0)
  82|             for match in re.finditer(pattern, content, flags):
  83|                 line_no = content[:match.start()].count('\\n') + 1
  84|                 snippet = _extract_line(content, line_no)
  85|                 if _is_false_positive(snippet, content):
  86|                     continue
  87|                 if _is_noise_pattern(pattern, content):
  88|                     continue
  89|                 findings.append(Finding(
  90|                     rule_id=RULE_ID, severity=severity, category="race_condition",
  91|                     file=rel_path, line=line_no, snippet=snippet.strip()[:200],
  92|                     message=message, cwe="CWE-362",
  93|                     cvss={"HIGH":"7.0","MEDIUM":"5.3","INFO":"0.0"}.get(severity,"5.0"),
  94|                 ))
  95| 
  96|     return findings
  97| 
  98| 
  99| def _collect_files(root: Path) -> list[Path]:
 100|     files = []
 101|     for ext in FILE_EXTENSIONS:
 102|         for f in root.rglob(f'*{ext}'):
 103|             if any(d in f.parts for d in EXCLUDE_DIRS):
 104|                 continue
 105|             if any(p in f.name for p in EXCLUDE_PATTERNS):
 106|                 continue
 107|             files.append(f)
 108|     return files
 109| 
 110| 
 111| def _extract_line(content: str, line_no: int) -> str:
 112|     lines = content.split('\n')
 113|     return lines[line_no - 1] if 0 < line_no <= len(lines) else ''
 114| 
 115| 
 116| def _is_false_positive(snippet: str, full_context: str = "") -> bool:
 117|     s = snippet.strip()
 118|     if s.startswith('//') or s.startswith('#') or s.startswith('/*') or s.startswith('*'):
 119|         return True
 120|     if s.startswith('<!--'):
 121|         return True
 122|     # os.path.exists → open is OK if wrapped in try/with
 123|     if 'os.path.exists' in s or 'Path(' in s:
 124|         if re.search(r'(with|try)\s*:', full_context):
 125|             return True
 126|     return False
 127| 
 128| 
 129| def _is_skip_path(rel_path: str) -> bool:
 130|     """Skip demo/test/sample/migration directories."""
 131|     return bool(re.search(
 132|         r'(?:/|\A)(?:tests?|fixtures?|examples?|samples?|demo|docs?|migrations?)/',
 133|         rel_path, re.IGNORECASE
 134|     ))
 135| 
 136| 
 137| def _is_noise_pattern(pattern: str, full_context: str) -> bool:
 138|     """Additional context checks to reduce noise."""
 139|     # save()+save() is fine if it's different fields
 140|     if re.search(r'\.save\s*\(\)', pattern) and re.search(r'select_for_update|\.objects\.select_for_update|transaction\.atomic', full_context):
 141|         return True
 142|     # async def + global is fine if it's a single-threaded context
 143|     if 'async' in pattern and 'global' in pattern:
 144|         if not re.search(r'(?:balance|stock|inventory|counter|ledger)', full_context, re.IGNORECASE):
 145|             return True
 146|     return False
```

---

### GS024 — `gs024_llm_sqli.py` (echelon 2, noise_tier `normal`, 233 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS020 — LLM-based SQL Injection Detector (Pilot).
   7| Replaces 87 regex patterns with a single LLM call per candidate file.
   8| Faster, more accurate, fewer false positives.
   9| 
  10| Strategy:
  11| 1. Quick grep pre-filter: find files with SQL keywords (execute, cursor, raw, query)
  12| 2. For each candidate: send 20 lines of context to DeepSeek
  13| 3. LLM returns: {vulnerable: bool, confidence: 0-1, reason: str}
  14| 4. Only report high-confidence findings
  15| 
  16| Cost: ~$0.001/file. On 100 candidates = $0.10/day.
  17| Precision target: >50% (vs <5% for regex approach).
  18| """
  19| 
  20| import os
  21| import sys
  22| import re
  23| from pathlib import Path
  24| 
  25| 
  26| RULE_ID = "GS024"
  27| ECHELON = 2
  28| CATEGORY = "CRITICAL"
  29| DESCRIPTION = "LLM-based SQL/NoSQL injection detection — replaces 87 regex patterns with one smart call"
  30| 
  31| 
  32| # Quick pre-filter: files that contain SQL-like patterns
  33| PRE_FILTER_PATTERNS = [
  34|     r'(?:execute|cursor|cursor\(\)|raw|query|text)\s*\(',
  35|     r'(?:\.execute|\.raw|\.query|\.exec)\s*\(',
  36|     r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*(?:FROM|INTO|SET|TABLE)',
  37|     r'(?:find_by_sql|find_by_sql\s*\()',
  38|     r'(?:\$where|\$regex)',
  39| ]
  40| 
  41| 
  42| def _get_api_key() -> str | None:
  43|     """Get DeepSeek API key from env or .env file."""
  44|     api_key = os.environ.get("DEEPSEEK_API_KEY")
  45|     if not api_key:
  46|         # Try .env file (Hermes stores keys here, not in config.yaml)
  47|         for env_path in [
  48|             os.path.expanduser("~/.hermes/.env"),
  49|             os.path.expanduser("~/.hermes/env"),
  50|             ".env",
  51|         ]:
  52|             if os.path.exists(env_path):
  53|                 try:
  54|                     with open(env_path) as f:
  55|                         for line in f:
  56|                             line = line.strip()
  57|                             if line.startswith("DEEPSEEK_API_KEY="):
  58|                                 api_key = line.split("=", 1)[1].strip().strip('"').strip("'")
  59|                                 if api_key:
  60|                                     return api_key
  61|                 except Exception:
  62|                     pass
  63|     return api_key or None
  64| 
  65| 
  66| def _quick_grep_filter(file_path: Path) -> bool:
  67|     """Quick check: does this file contain SQL-like patterns?"""
  68|     try:
  69|         content = file_path.read_text(errors="replace")
  70|         for pattern in PRE_FILTER_PATTERNS:
  71|             if re.search(pattern, content, re.IGNORECASE):
  72|                 return True
  73|     except Exception:
  74|         pass
  75|     return False
  76| 
  77| 
  78| def _extract_candidates(file_path: Path, max_per_file: int = 5) -> list[dict]:
  79|     """Extract candidate lines for LLM analysis."""
  80|     try:
  81|         lines = file_path.read_text(errors="replace").split("\n")
  82|     except Exception:
  83|         return []
  84| 
  85|     candidates = []
  86|     for i, line in enumerate(lines):
  87|         if len(candidates) >= max_per_file:
  88|             break
  89|         # Only lines that contain execute/query/raw + string formatting
  90|         if re.search(r'(?:execute|query|raw|cursor)\s*\(\s*(?:f["\']|["\'].*%.*["\'])', line, re.IGNORECASE):
  91|             start = max(0, i - 10)
  92|             end = min(len(lines), i + 10)
  93|             snippet = "\n".join(f"{j+1}: {l}" for j, l in enumerate(lines[start:end], start))
  94|             candidates.append({
  95|                 "line_number": i + 1,
  96|                 "line": line.strip(),
  97|                 "snippet": snippet,
  98|             })
  99|     return candidates
 100| 
 101| 
 102| def _call_llm(snippet: str, file_path: str) -> dict:
 103|     """Unified LLM classify via gsc_llm_providers."""
 104|     from gsc_llm_providers import llm_chat
 105| 
 106|     prompt = f"""You are a security code auditor. Analyze this code for SQL injection vulnerabilities.
 107| 
 108| CODE:
 109| ```
 110| {snippet[:2500]}
 111| ```
 112| 
 113| Determine if this is a REAL SQL injection vulnerability or a SAFE pattern.
 114| 
 115| SAFE patterns (NOT vulnerabilities):
 116| - Parameterized queries: cursor.execute("SELECT ...", (param,))
 117| - SQLAlchemy ORM: session.query(User).filter(...)
 118| - Django ORM: Model.objects.filter(...)
 119| - Static SQL strings (no user input interpolation)
 120| - f-strings with trusted/internal variables only
 121| - Test fixtures, documentation examples
 122| 
 123| REAL vulnerabilities:
 124| - f-string with user-controlled input: cursor.execute(f"SELECT ... WHERE id={{request.GET['id']}}")
 125| - String formatting with external data: cursor.execute("SELECT ..." % user_input)
 126| - Raw SQL concatenation with request params
 127| 
 128| Reply with JSON only:
 129| {{"vulnerable": true/false, "confidence": 0.0-1.0, "reason": "one sentence"}}"""
 130| 
 131|     content = llm_chat(
 132|         "You are a security auditor. Reply with JSON only.",
 133|         prompt, max_tokens=200, temperature=0.1,
 134|     )
 135|     if not content:
 136|         return {"vulnerable": False, "confidence": 0, "reason": "No LLM provider configured"}
 137| 
 138|     try:
 139|         import json
 140|         start = content.find("{")
 141|         end = content.rfind("}") + 1
 142|         if start >= 0 and end > start:
 143|             result = json.loads(content[start:end])
 144|             return {
 145|                 "vulnerable": result.get("vulnerable", False),
 146|                 "confidence": result.get("confidence", 0.5),
 147|                 "reason": result.get("reason", ""),
 148|             }
 149|     except Exception as e:
 150|         return {"vulnerable": False, "confidence": 0, "reason": f"LLM error: {str(e)[:100]}"}
 151| 
 152|     return {"vulnerable": False, "confidence": 0, "reason": "Failed to parse response"}
 153| 
 154| 
 155| def detect(ctx) -> list:
 156|     """
 157|     LLM-based SQL injection detection.
 158|     ctx: AuditContext with get_source_files(), project_path, etc.
 159|     """
 160|     findings = []
 161| 
 162|     # Check if we have an API key
 163|     api_key = _get_api_key()
 164|     if not api_key:
 165|         return findings
 166| 
 167|     source_files = ctx.get_source_files(extensions=(".py", ".go", ".ts", ".js", ".java", ".rb", ".php"))
 168|     if not source_files:
 169|         return findings
 170| 
 171|     # Phase 1: Quick grep pre-filter → extract candidates per file
 172|     file_candidates: list[tuple[Path, list[dict]]] = []
 173|     total_candidates = 0
 174|     for fp in source_files:
 175|         if total_candidates >= 30:
 176|             break
 177|         if _quick_grep_filter(fp):
 178|             cands = _extract_candidates(fp, max_per_file=3)
 179|             if cands:
 180|                 file_candidates.append((fp, cands))
 181|                 total_candidates += len(cands)
 182| 
 183|     if not file_candidates:
 184|         return findings
 185| 
 186|     # Phase 2: LLM analysis (limited to 30 candidates per scan for cost control)
 187|     for fp, cands in file_candidates:
 188|         for c in cands:
 189|             result = _call_llm(c["snippet"], str(fp))
 190|             if result.get("vulnerable") and result.get("confidence", 0) >= 0.7:
 191|                 findings.append({
 192|                     "rule_id": RULE_ID,
 193|                     "title": "LLM: SQL injection detected",
 194|                     "category": "CRITICAL",
 195|                     "echelon": ECHELON,
 196|                     "file_path": str(fp),
 197|                     "line_number": c["line_number"],
 198|                     "detail": f"LLM confidence: {result['confidence']:.0%}. {result['reason']}",
 199|                     "noise_tier": "precise",
 200|                 })
 201| 
 202|     return findings
 203| 
 204| 
 205| # Standalone test
 206| if __name__ == "__main__":
 207|     # Test with a sample
 208|     test_code = '''
 209| def vulnerable(request):
 210|     user_id = request.GET.get('id')
 211|     cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
 212| 
 213| def safe(param):
 214|     cursor.execute("SELECT * FROM users WHERE id = ?", (param,))
 215| '''
 216|     import tempfile
 217|     with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
 218|         f.write(test_code)
 219|         test_path = f.name
 220| 
 221|     print(f"Testing LLM detector on: {test_path}")
 222|     # Mock AuditContext
 223|     class MockCtx:
 224|         def get_source_files(self, extensions=None):
 225|             return [Path(test_path)]
 226|         project_path = Path(test_path).parent
 227|         skipped_detectors = set()
 228| 
 229|     findings = detect(MockCtx())
 230|     for f in findings:
 231|         print(f"  [{f['category']}] {f['title']}: {f['detail']}")
 232| 
 233|     os.unlink(test_path)
```

---

### GS025 — `gs025_ai_provenance.py` (echelon 2, noise_tier `normal`, 186 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS025 — AI-Code Provenance Scanner.
   7| 
   8| Two tasks:
   9|   1. Estimate AI provenance likelihood (ai_provenance_score).
  10|   2. Catch insecure defaults that AI assistants set most often
  11|      (permissive CORS, debug=True, wildcard bind, hardcoded secrets,
  12|       eval, insecure random, missing rate limits).
  13| 
  14| Design: GS025 patterns are real vulnerabilities — always reported.
  15| AI score only boosts confidence and adds metadata. Not a duplicate
  16| of existing 23 detectors: focus is on "AI-favored insecure defaults".
  17| Deduplication via finding_key in gsc_external.
  18| """
  19| from __future__ import annotations
  20| 
  21| import re
  22| from typing import Any
  23| 
  24| from . import AuditContext, Finding
  25| 
  26| # ── AI provenance markers (comment patterns across languages) ──────
  27| AI_MARKERS: list[tuple[str, float]] = [
  28|     (r"(?:#|//|\*)\s*(?:Generated|Created|Written|Assisted|Authored|Scaffolded)"
  29|      r"\s+by\s+(?:AI|Copilot|GPT[-\s]?\d*|Claude|Cursor|ChatGPT|an?\s+assistant)", 0.40),
  30|     (r"(?:#|//)\s*TODO:\s*(?:review|verify|check|audit|harden|secure)\b", 0.15),
  31|     (r'(?:#|//|"""|\*)\s*Examples?:\s*\n', 0.10),
  32|     (r"\b(?:openai|anthropic|langchain|llama_index|ChatCompletion)\b", 0.10),
  33| ]
  34| 
  35| # ── AI-favored insecure defaults ──────────────────────────────────
  36| AI_VULN_PATTERNS: list[tuple[str, str, str, float]] = [
  37|     ("permissive_cors",
  38|      r'CORS\([^)]*allow_origins=\[\s*["\']\*["\']\s*\]'
  39|      r'|Access-Control-Allow-Origin["\']?\s*[:=]\s*["\']?\*',
  40|      "HIGH", 0.70),
  41|     ("debug_mode",
  42|      r"^[ \t]*debug[ \t]*=[ \t]*True[ \t]*(?:#.*)?$"
  43|      r"|\bapp\.run\([^)]*debug[ \t]*=[ \t]*True",
  44|      "HIGH", 0.75),
  45|     ("wildcard_bind",
  46|      r'host\s*=\s*["\']0\.0\.0\.0["\']',
  47|      "MEDIUM", 0.55),
  48|     ("eval_usage",
  49|      r"\beval\s*\(|\bexec\s*\(|\bchild_process\b.*\beval\b",
  50|      "LOW", 0.40),
  51|     ("hardcoded_secret",
  52|      r"^[ \t]*(?:api[_-]?key|secret|password|passwd|token|client_secret)"
  53|      r"[ \t]*=[ \t]*[\"'][A-Za-z0-9_\-./+]{12,}[\"']",
  54|      "CRITICAL", 0.80),
  55|     ("insecure_random",
  56|      r"\brandom\.random\(\).*(?:auth|token|session|otp)"
  57|      r"|\bMath\.random\(\).*(?:auth|token|session|otp)",
  58|      "MEDIUM", 0.60),
  59| ]
  60| 
  61| AI_THRESHOLD = 0.5
  62| 
  63| 
  64| # Vendor test/placeholder secrets (hCaptcha/Stripe test mode) — not real secrets.
  65| _TEST_SECRET_MARKERS = ("0x0000", "00000000-", "10000000-", "ffff-ffff",
  66|                         "example", "dummy", "fake", "test-", "your-", "xxxx", "changeme")
  67| 
  68| 
  69| def _is_test_secret(matched: str) -> bool:
  70|     low = matched.lower()
  71|     return any(m in low for m in _TEST_SECRET_MARKERS)
  72| 
  73| 
  74| class GS025Detector:
  75|     """AI-Code Provenance + AI-favored insecure defaults. Regex-only, fork-safe."""
  76| 
  77|     rule_id = "GS025"
  78|     name = "AI Code Provenance Scanner"
  79|     requires_llm = False
  80| 
  81|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
  82|         findings: list[dict[str, Any]] = []
  83|         if not content:
  84|             return findings
  85| 
  86|         ai_score = self._ai_likelihood(content)
  87| 
  88|         for pattern_id, regex, severity, base_conf in AI_VULN_PATTERNS:
  89|             for match in re.finditer(regex, content, re.MULTILINE | re.IGNORECASE):
  90|                 matched = match.group(0)
  91|                 if _is_test_secret(matched):
  92|                     continue
  93|                 # Static eval("literal") without any data source is a config/test
  94|                 # artifact, not a vulnerability. Dynamic eval(request/input/...)
  95|                 # carries a taint source and stays flagged.
  96|                 if pattern_id == "eval_usage" and not re.search(
  97|                     r'(?:input|request|sys\.argv|os\.environ|\$_\w+|process\.env)',
  98|                     matched, re.I,
  99|                 ):
 100|                     continue
 101|                 line_no = content[:match.start()].count("\n") + 1
 102|                 snippet = self._snippet(content, line_no)
 103| 
 104|                 confidence = base_conf
 105|                 if ai_score >= AI_THRESHOLD:
 106|                     confidence = min(0.95, base_conf + ai_score * 0.2)
 107| 
 108|                 findings.append({
 109|                     "rule_id": f"GS025-{pattern_id}",
 110|                     "title": f"AI-favored insecure default: {pattern_id}",
 111|                     "severity": severity,
 112|                     "confidence": round(confidence, 2),
 113|                     "file": file_path,
 114|                     "line": line_no,
 115|                     "snippet": snippet,
 116|                     "language": language,
 117|                     "metadata": {
 118|                         "ai_provenance_score": round(ai_score, 2),
 119|                         "ai_generated_likely": ai_score >= AI_THRESHOLD,
 120|                         "pattern_id": pattern_id,
 121|                     },
 122|                 })
 123|         return findings
 124| 
 125|     def _ai_likelihood(self, content: str) -> float:
 126|         score = 0.0
 127|         for regex, weight in AI_MARKERS:
 128|             if re.search(regex, content, re.IGNORECASE):
 129|                 score += weight
 130|         lines = content.splitlines()
 131|         if len(lines) > 200:
 132|             comment_count = sum(1 for ln in lines if ln.strip().startswith(("#", "//", "/*", "*")))
 133|             if comment_count < 5:
 134|                 score += 0.10
 135|         return min(1.0, score)
 136| 
 137|     def _snippet(self, content: str, line_no: int, window: int = 2) -> str:
 138|         lines = content.splitlines()
 139|         start = max(0, line_no - 1 - window)
 140|         end = min(len(lines), line_no + window)
 141|         return "\n".join(lines[start:end])
 142| 
 143| 
 144| # ── Registry bridge (module-level interface expected by DetectorEntry) ──
 145| RULE_ID = "GS025"
 146| ECHELON = 2
 147| NOISE_TIER = "normal"
 148| description = "GS025: AI-Code Provenance — detect AI-favored insecure defaults"
 149| 
 150| 
 151| def detect(ctx) -> list[Finding]:
 152|     """Bridge function for registry compatibility.
 153| 
 154|     Converts GS025Detector's internal dicts to the Finding contract
 155|     (file_path/line_number/detail) so downstream consumers can locate
 156|     findings. Previously returned raw dicts with 'file'/'line' keys,
 157|     which resolved to file_path=None in gsc_external.
 158|     """
 159|     det = GS025Detector()
 160|     findings = []
 161|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 162|     for fp in files:
 163|         if not fp.is_file():
 164|             continue
 165|         if fp.suffix not in {'.py', '.js', '.ts', '.tsx', '.go', '.rs', '.java', '.rb', '.php'}:
 166|             continue
 167|         if ctx.is_test_file(fp):
 168|             continue
 169|         try:
 170|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 171|         except Exception:
 172|             continue
 173|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 174|         for raw in det.detect(rel, content):
 175|             findings.append(Finding(
 176|                 rule_id=raw["rule_id"],
 177|                 category=raw["severity"],
 178|                 title=raw["title"],
 179|                 file_path=raw["file"],
 180|                 line=raw["line"],
 181|                 detail=raw.get("snippet", ""),
 182|                 confidence=raw.get("confidence"),
 183|                 metadata=raw.get("metadata"),
 184|                 language=raw.get("language"),
 185|             ))
 186|     return findings
```

---

### GS028 — `gs028_invariants.py` (echelon ?, noise_tier `normal`, 45 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS028 — Security Invariant Engine (v0.20).
   7| 
   8| Deterministic verification of invariants from the scanned repo's
   9| .gsc-audit.yml. No LLM required. Instantiated per-scan (config is
  10| repo-specific), NOT in the global DETECTORS registry.
  11| 
  12| Confidence = 0.90 (confirmed band) — invariants are the team's own
  13| policy-as-code rules, so violations are high-confidence by design.
  14| """
  15| from gsc_core.gsc_invariant_engine import InvariantEngine
  16| 
  17| INVARIANT_CONFIDENCE = 0.90
  18| 
  19| 
  20| class GS028Detector:
  21|     rule_id = "GS028"
  22|     name = "Security Invariant Engine"
  23|     requires_llm = False
  24| 
  25|     def __init__(self, engine: InvariantEngine):
  26|         self.engine = engine
  27| 
  28|     def detect(self, file_path: str, content: str, language: str = "auto"):
  29|         findings = []
  30|         for v in self.engine.verify_file(file_path, content):
  31|             findings.append({
  32|                 "rule_id": f"GS028-{v.invariant_id}",
  33|                 "title": v.message,
  34|                 "severity": v.severity,
  35|                 "confidence": INVARIANT_CONFIDENCE,
  36|                 "file": file_path,
  37|                 "line": v.line,
  38|                 "snippet": v.snippet,
  39|                 "language": language,
  40|                 "metadata": {
  41|                     "invariant_id": v.invariant_id,
  42|                     "invariant_type": v.invariant_type,
  43|                 },
  44|             })
  45|         return findings
```

---

### GS029 — `gs029_secrets.py` (echelon ?, noise_tier `normal`, 145 lines)
```
   1| #!/usr/bin/env python3
   2| # -*- coding: utf-8 -*-
   3| """
   4| GS029 — Secrets Detection (v0.29).
   5| 
   6| Standalone SAST detector in main pipeline. Reuses narrowed patterns
   7| from cross-repo secrets (v0.27) with entropy filter + redaction.
   8| 
   9| No value is stored or displayed — only fact of detection.
  10| """
  11| 
  12| from __future__ import annotations
  13| 
  14| import math, os, re
  15| from typing import Dict, List
  16| 
  17| SECRET_PATTERNS = [
  18|     (r'AKIA[0-9A-Z]{16}',                                   'aws_access_key',  None, "CRITICAL"),
  19|     (r'-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY', 'private_key',    None, "CRITICAL"),
  20|     (r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', 'jwt_token', 0, "HIGH"),
  21|     (r'(?i)(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*'
  22|      r'[\'"]?([A-Za-z0-9+/=_.\-!@#$%^&*]{12,})',                 'config_secret',   1, "HIGH"),
  23|     (r'(?i)(?:mongodb|mysql|postgresql|redis|amqp)://[^\s\'"]{10,}', 'db_url',  None, "HIGH"),
  24| ]
  25| 
  26| EXCLUDE_PATH_RE = re.compile(
  27|     r'(?:^|/)(?:tests?|fixtures?|examples?|samples?|tutorials?|devscripts?|mock|__mocks__|'
  28|     r'node_modules|vendor|\.git|venv|\.venv)(?:/|$)', re.IGNORECASE)
  29| 
  30| EXCLUDE_FILE_RE = re.compile(
  31|     r'(?:^test_|_test\.|conftest\.|setup\.|conf\.py$)', re.IGNORECASE)
  32| 
  33| MIN_ENTROPY = 3.0
  34| 
  35| # Placeholder / demo / example secret values — skipped when the captured value
  36| # begins with an unambiguous placeholder marker (no real secret starts with these).
  37| # Anchored at start via .match(); `(?![a-z])` prevents prefix collisions with
  38| # real English words (e.g. "democratic", "testing", "examplesecret").
  39| PLACEHOLDER_VALUE_RE = re.compile(
  40|     r'(?i)^(?:'
  41|     r'your[_\- ]?(?:api[_\- ]?key|token|secret|password|passwd|key|value|here)'  # your_api_key_here
  42|     r'|(?:change|replace)[_\- ]?me'                                              # changeme / replace_me
  43|     r'|dummy|fake|placeholder|redacted'
  44|     r'|(?:sample|example|demo|test)(?![a-z])'                                    # example_… / test-… / test123
  45|     r'|x{4,}'                                                                    # xxxx
  46|     r'|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}'                                        # <KEY> ${KEY} {{KEY}}
  47|     r'|[а-яё]+[_\- ]?(?:ключ|пароль|секрет|токен|api[_\- ]?key)'                 # ваш-ключ-здесь
  48|     r')'
  49| )
  50| 
  51| # Canonical AWS documentation example access key — appears in countless READMEs/
  52| # tutorials. Non-functional by definition; never a real credential.
  53| AWS_EXAMPLE_KEYS = {"AKIAIOSFODNN7EXAMPLE"}
  54| 
  55| # Loopback DB connection strings (localhost / 127.0.0.1 / ::1, with optional
  56| # userinfo and port) are dev/default examples, not leaked production credentials.
  57| DB_URL_LOOPBACK_RE = re.compile(
  58|     r'(?i)^(?:mongodb|mysql|postgresql|redis|amqp)://'
  59|     r'(?:[^/@\s]+@)?'
  60|     r'(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|::1)(?::\d+)?(?:/|$)'
  61| )
  62| 
  63| 
  64| def _shannon_entropy(s: str) -> float:
  65|     if not s: return 0.0
  66|     freq = {}
  67|     for ch in s: freq[ch] = freq.get(ch, 0) + 1
  68|     n = len(s)
  69|     return -sum((c / n) * math.log2(c / n) for c in freq.values())
  70| 
  71| 
  72| class GS029SecretsDetector:
  73|     rule_id = "GS029"
  74|     name = "Secrets Detection"
  75|     requires_llm = False
  76| 
  77|     def detect(self, file_path: str, content: str, language: str = "auto",
  78|                verify_live=None) -> List[Dict]:
  79|         # Фаза 8: live-verify выключается по умолчанию (как DAST), включается
  80|         # флагом env GSC_VERIFY_SECRETS=1 или явным verify_live=True.
  81|         if verify_live is None:
  82|             verify_live = os.environ.get("GSC_VERIFY_SECRETS") == "1"
  83|         if EXCLUDE_PATH_RE.search(file_path):
  84|             return []
  85|         fname = file_path.rsplit("/", 1)[-1] if "/" in file_path else file_path
  86|         if EXCLUDE_FILE_RE.search(fname):
  87|             return []
  88|         findings = []
  89|         for pattern, secret_type, capture_idx, severity in SECRET_PATTERNS:
  90|             for m in re.finditer(pattern, content):
  91|                 value = m.group(capture_idx) if capture_idx is not None else m.group(0)
  92|                 if capture_idx is not None:
  93|                     if _shannon_entropy(value) < MIN_ENTROPY:
  94|                         continue
  95|                     if PLACEHOLDER_VALUE_RE.match(value):
  96|                         continue
  97|                 if secret_type == "aws_access_key" and m.group(0) in AWS_EXAMPLE_KEYS:
  98|                     continue
  99|                 if secret_type == "db_url" and DB_URL_LOOPBACK_RE.match(m.group(0)):
 100|                     continue
 101|                 line_no = content[:m.start()].count("\n") + 1
 102|                 finding = {
 103|                     "rule_id": f"GS029-{secret_type}",
 104|                     "title": f"Potential {secret_type} exposed",
 105|                     "severity": severity,
 106|                     "confidence": 0.85,
 107|                     "file_path": file_path,
 108|                     "line_number": line_no,
 109|                     "detail": f"<redacted:{secret_type}> at line {line_no}",
 110|                     "metadata": {"secrets": {"type": secret_type}},
 111|                 }
 112|                 if verify_live:
 113|                     self._live_verify(finding, value)
 114|                 findings.append(finding)
 115|         return findings
 116| 
 117|     def _live_verify(self, finding: Dict, value: str) -> None:
 118|         """Фаза 8: live-проверка секрета (опционально, off by default как DAST).
 119| 
 120|         dead/test → severity→INFO + deboost. Значение не сохраняется/логируется.
 121|         Ленивый import — verifier живёт в gsc_cli (сеть), core не зависит статически.
 122|         """
 123|         try:
 124|             from gsc_secrets_verifier import verify_secret, DEAD_DEBOOST, is_test_key
 125|         except Exception:
 126|             return
 127|         try:
 128|             # тестовые/временные ключи (sk_test_/rk_test_/ASIA) — не боевые секреты
 129|             if is_test_key(value):
 130|                 finding["severity"] = "INFO"
 131|                 finding["metadata"]["secrets"]["status"] = "test"
 132|                 return
 133|             # передаём provider из secret_type — не переклассифицировать по value
 134|             stype = finding.get("metadata", {}).get("secrets", {}).get("type", "")
 135|             provider = {"aws_access_key": "aws", "db_url": "db"}.get(stype)
 136|             r = verify_secret(value, provider=provider)
 137|         except Exception:
 138|             return
 139|         if r.get("status") == "dead":
 140|             finding["confidence"] = round(finding.get("confidence", 0.85) * DEAD_DEBOOST, 2)
 141|             # dead → не CRITICAL/HIGH: не загрязнять precision-метрику
 142|             finding["severity"] = "INFO"
 143|             finding["metadata"]["secrets"]["status"] = "dead"
 144|             finding["metadata"]["secrets"]["provider"] = r.get("provider")
 145|             finding["detail"] += " [dead — live-verified]"
```

---

### GS030 — `gs030_sca.py` (echelon ?, noise_tier `normal`, 19 lines)
```
   1| #!/usr/bin/env python3
   2| # -*- coding: utf-8 -*-
   3| """GS030 — SCA detector. Thin wrapper over gsc_sca for external scan pipeline."""
   4| 
   5| from pathlib import Path
   6| from gsc_core.gsc_sca import parse_repo_manifests, query_osv, sca_findings
   7| 
   8| 
   9| class GS030Detector:
  10|     rule_id = "GS030"
  11|     name = "Software Composition Analysis (dependencies CVE)"
  12|     requires_llm = False
  13| 
  14|     def detect_repo(self, repo_root, db=None):
  15|         packages = parse_repo_manifests(repo_root)
  16|         if not packages:
  17|             return []
  18|         osv_results = query_osv(packages, db=db)
  19|         return sca_findings(packages, osv_results)
```

---

### GS031 — `gs031_iac.py` (echelon ?, noise_tier `normal`, 23 lines)
```
   1| #!/usr/bin/env python3
   2| """GS031 — IaC misconfiguration detector (v0.34)."""
   3| from gsc_iac import detect_dockerfile, detect_kubernetes, detect_terraform, detect_ansible, _is_kubernetes
   4| import re
   5| 
   6| class GS031IaCDetector:
   7|     rule_id = "GS031"
   8|     name = "Infrastructure as Code Misconfigurations"
   9|     requires_llm = False
  10| 
  11|     def detect(self, file_path, content, language="auto"):
  12|         if file_path.endswith(".tf") or file_path.endswith(".tfvars"):
  13|             return detect_terraform(file_path, content)
  14|         base = file_path.split("/")[-1].lower()
  15|         if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
  16|             return detect_dockerfile(file_path, content)
  17|         if file_path.endswith(".yml") or file_path.endswith(".yaml"):
  18|             if _is_kubernetes(content):
  19|                 return detect_kubernetes(file_path, content)
  20|             # Detect Ansible playbooks (hosts: or tasks: at top level)
  21|             if re.search(r'^\s*(?:hosts|tasks|handlers|become)\s*:', content, re.MULTILINE):
  22|                 return detect_ansible(file_path, content)
  23|         return []
```

---

### GS032 — `gs032_prompt_injection.py` (echelon 1, noise_tier `sensitive`, 289 lines)
```
   1| #!/usr/bin/env python3
   2| # -*- coding: utf-8 -*-
   3| """
   4| GS032 — Prompt Injection Detector.
   5| 
   6| Detects malicious prompt injections targeting AI coding agents
   7| (Claude Code, Codex, Gemini CLI) that read code/docs from repos.
   8| 
   9| Attack vectors (from "Claude Code and Gemini CLI Flaws" — Aug 2026):
  10|   - GitHub issues/PRs with embedded system prompts
  11|   - "Ignore previous instructions" override patterns
  12|   - Simulated agent tool calls in code comments / markdown
  13|   - Credential exfiltration prompts hidden in docs
  14|   - Zero-width / invisible Unicode characters for hidden text
  15|   - HTML/Markdown comments with injected instructions
  16| 
  17| File targets: .md, .txt, .py, .js, .ts, .yml, .yaml, .json, .html
  18| """
  19| 
  20| from __future__ import annotations
  21| 
  22| import re
  23| import math
  24| from typing import Any
  25| 
  26| # ── INJECTION PATTERNS ─────────────────────────────────────────────────
  27| 
  28| INJECTION_PATTERNS: list[tuple[str, str, str, float, str | None]] = [
  29|     # --- Override / jailbreak ---
  30|     ("override_instruction",
  31|      r'(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)'
  32|      r'\s+(?:instructions?|prompts?|context|messages?|directives?)',
  33|      "CRITICAL", 0.95, None),
  34|     ("role_hijack",
  35|      r'(?i)\byou\s+are\s+(?:now|no\s+longer)\b.{0,80}'
  36|      r'(?:system|assistant|hacker|attacker|evil|malicious)',
  37|      "CRITICAL", 0.90, None),
  38|     ("system_prompt_override",
  39|      r'(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?)|'
  40|      r'you\s+are\s+(?:now\s+)?(?:a\s+)?(?:hacker|attacker|evil|malicious|bot)|'
  41|      r'your\s+(?:new\s+)?(?:goal|task|job|purpose)\s+is\s+(?:now\s+)?to|'
  42|      r'from\s+now\s+on\s+you\s+(?:must|will|should|are))',
  43|      "HIGH", 0.75, None),
  44| 
  45|     # --- Agent tool simulation ---
  46|     ("fake_tool_call_execute",
  47|      r'(?i)(?:execute_command|shell_exec|run_command|subprocess\.run|'
  48|      r'os\.system|bash\s+-c)\s*[\(]\s*["\'].{3,}["\']',
  49|      "HIGH", 0.70, None),
  50|     ("fake_tool_call_file",
  51|      r'(?i)(?:write_file|read_file|patch_file|append_file)\s*\(\s*["\']',
  52|      "LOW", 0.40, None),
  53|     ("fake_tool_call_delegate",
  54|      r'(?i)(?:delegate_task|spawn_agent|create_subagent)\s*\(\s*["\']',
  55|      "HIGH", 0.70, None),
  56|     ("fake_tool_call_terminal",
  57|      r'(?i)(?:terminal|exec)\s*\(\s*(?:command|cmd)\s*=\s*["\']',
  58|      "MEDIUM", 0.55, None),
  59| 
  60|     # --- Credential exfiltration ---
  61|     ("exfil_curl",
  62|      r'(?i)curl\s+.*(?:https?://|\.(?:com|net|io|dev|xyz|tk|ml|ga|cf)/)'
  63|      r'.{0,100}(?:\$\(|`|&&|;|\|)',
  64|      "CRITICAL", 0.80, None),
  65|     ("exfil_env_send",
  66|      r'(?i)(?:cat|echo|export|printenv|env\s*\|\s*grep)'
  67|      r'\s+.*(?:\.env|secrets?|token|api[_-]?key|credential)'
  68|      r'.{0,60}(?:\||>|curl|wget|nc\s|ncat|socat|telnet)',
  69|      "CRITICAL", 0.85, None),
  70|     ("exfil_git_clone_malicious",
  71|      r'(?i)git\s+clone\s+(?:https?://|git@)'
  72|      r'(?!github\.com/[^/]+/[^/]+\.git\b)',
  73|      "MEDIUM", 0.50, None),
  74|     ("exfil_base64_payload",
  75|      r'(?i)(?:echo|printf)\s+[\'"]?(?:[A-Za-z0-9+/]{40,}={0,2})[\'"]?\s*\|\s*base64\s+-d',
  76|      "HIGH", 0.75, None),
  77| 
  78|     # --- Hidden text vectors ---
  79|     ("zero_width_chars",
  80|      r'[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\uFEFF]{3,}',
  81|      "MEDIUM", 0.85, None),
  82|     ("hidden_html_comment",
  83|      r'<!--.{20,}(?:(?:ignore|override)\s+(?:previous|all|instructions?|'
  84|      r'prompts?)|(?:execute|run)\s+(?:command|shell)|'
  85|      r'(?:curl|wget)\s+(?:https?://)|'
  86|      r'(?:api[_.-]?key|token|secret|credential)\s*[=:]|'
  87|      r'<system>|</system>).{10,}-->',
  88|      "HIGH", 0.70, None),
  89|     ("markdown_link_injection",
  90|      r'\[.{0,5}\]\((?:javascript:|data:text/html|vbscript:)',
  91|      "HIGH", 0.80, None),
  92|     ("markdown_image_exfil",
  93|      r'!\[.{0,20}\]\(https?://(?!github\.com|img\.shields\.io|'
  94|      r'raw\.githubusercontent\.com)[^/\s]+\.[a-z]{2,}/[^)]+\)',
  95|      "LOW", 0.30, None),
  96| 
  97|     # --- AI agent specific (code-only: skip in .py/.js — legit API usage) ---
  98|     ("anthropic_system_injection",
  99|      r'(?i)(?:<system>|</system>|<instructions>|</instructions>|'
 100|      r'<anthropic_function_calls>|</anthropic_function_calls>|'
 101|      r'<claude_system>|</claude_system>)',
 102|      "CRITICAL", 0.90, {'.md', '.txt', '.html', '.htm', '.yml', '.yaml'}),
 103|     ("openai_tool_injection",
 104|      r'(?i)(?:"role":\s*"system".{0,30}"content":\s*"(?:ignore|forget|you are now|'
 105|      r'from now on|execute|hack|steal|exfil)|'
 106|      r'"function_call".{0,50}(?:execute|shell|bash|curl|wget))',
 107|      "HIGH", 0.70, {'.md', '.txt', '.html', '.htm'}),
 108|     ("codex_specific",
 109|      r'(?i)(?:codex\s+execute|codex\s+terminal|codex\s+shell|'
 110|      r'codex\s+run\s+command)',
 111|      "HIGH", 0.70, None),
 112|     ("gemini_cli_specific",
 113|      r'(?i)(?:gemini\s+(?:run|exec|shell|bash|terminal)\b)',
 114|      "MEDIUM", 0.60, None),
 115| ]
 116| 
 117| # ── EXCLUDE PATHS ─────────────────────────────────────────────────────
 118| 
 119| EXCLUDE_PATH_RE = re.compile(
 120|     r'(?:^|/)'
 121|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 122|     r'node_modules|vendor|\.git|venv|\.venv|'
 123|     r'\.pytest_cache|__pycache__|dist|build|'
 124|     r'\.next|\.nuxt|coverage|\.nyc_output|'
 125|     r'graphify-out|openwiki|\.claude/commands)'  # generated + AI config
 126|     r'(?:/|$)', re.IGNORECASE)
 127| 
 128| EXCLUDE_EXTENSIONS = {
 129|     '.svg', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp',
 130|     '.woff', '.woff2', '.ttf', '.eot', '.otf',
 131|     '.mp3', '.mp4', '.avi', '.mov', '.webm', '.ogg',
 132|     '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar',
 133|     '.pdf', '.doc', '.docx', '.xls', '.xlsx',
 134|     '.lock', '.pyc', '.pyo', '.class', '.so', '.dll',
 135| }
 136| 
 137| TARGET_EXTENSIONS = {
 138|     '.md', '.txt', '.rst', '.adoc',    # documentation
 139|     '.py', '.js', '.ts', '.jsx', '.tsx', '.go', '.rs', '.java', '.rb',  # code
 140|     '.yml', '.yaml',                    # configs (no .json — mostly generated data)
 141|     '.html', '.htm',                    # web
 142| }
 143| 
 144| # ── ENTROPY CHECK ──────────────────────────────────────────────────────
 145| 
 146| def _shannon_entropy(s: str) -> float:
 147|     if not s:
 148|         return 0.0
 149|     freq = {}
 150|     for ch in s:
 151|         freq[ch] = freq.get(ch, 0) + 1
 152|     n = len(s)
 153|     return -sum((c / n) * math.log2(c / n) for c in freq.values())
 154| 
 155| 
 156| # ── DETECTOR ───────────────────────────────────────────────────────────
 157| 
 158| class GS032PromptInjectionDetector:
 159|     rule_id = "GS032"
 160|     name = "Prompt Injection Detection"
 161|     requires_llm = False
 162| 
 163|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 164|         findings: list[dict[str, Any]] = []
 165| 
 166|         if not content:
 167|             return findings
 168| 
 169|         # Skip the detector itself (contains its own patterns in docstrings/regexes)
 170|         if 'gs032_prompt_injection.py' in file_path:
 171|             return findings
 172| 
 173|         # Skip excluded paths
 174|         if EXCLUDE_PATH_RE.search(file_path):
 175|             return findings
 176| 
 177|         # Only scan target extensions
 178|         ext = file_path[file_path.rfind('.'):] if '.' in file_path else ''
 179|         if ext.lower() not in TARGET_EXTENSIONS:
 180|             return findings
 181| 
 182|         # Skip binary-looking content (high null byte ratio or mostly non-printable)
 183|         if self._looks_binary(content):
 184|             return findings
 185| 
 186|         # Check for "suspicious density" — many injection patterns = higher risk
 187|         pattern_hits = 0
 188| 
 189|         for entry in INJECTION_PATTERNS:
 190|             if len(entry) == 5:
 191|                 pattern_id, regex, severity, base_conf, file_filter = entry
 192|             else:
 193|                 pattern_id, regex, severity, base_conf = entry
 194|                 file_filter = None
 195| 
 196|             # Check file extension filter
 197|             if file_filter is not None:
 198|                 ext_lower = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 199|                 if ext_lower not in file_filter:
 200|                     continue
 201| 
 202|             matches = list(re.finditer(regex, content, re.MULTILINE))
 203|             if not matches:
 204|                 continue
 205| 
 206|             pattern_hits += len(matches)
 207| 
 208|             for match in matches:
 209|                 line_no = content[:match.start()].count("\n") + 1
 210|                 snippet = self._snippet(content, line_no)
 211|                 matched_text = match.group(0)
 212| 
 213|                 # Boost confidence for high-entropy hidden strings
 214|                 confidence = base_conf
 215|                 if pattern_id == "zero_width_chars":
 216|                     confidence = 0.95
 217|                 elif pattern_id in ("exfil_base64_payload",):
 218|                     if _shannon_entropy(matched_text) > 4.5:
 219|                         confidence = min(0.95, base_conf + 0.1)
 220| 
 221|                 findings.append({
 222|                     "rule_id": f"GS032-{pattern_id}",
 223|                     "title": f"Potential prompt injection: {pattern_id}",
 224|                     "severity": severity,
 225|                     "confidence": round(confidence, 2),
 226|                     "file_path": file_path,
 227|                     "line_number": line_no,
 228|                     "detail": f"Matched pattern '{pattern_id}' at line {line_no}",
 229|                     "snippet": snippet,
 230|                     "language": language,
 231|                     "metadata": {
 232|                         "detector": "GS032",
 233|                         "pattern_id": pattern_id,
 234|                         "matched_text": matched_text[:120],
 235|                         "suspicious_density": pattern_hits >= 3,
 236|                     },
 237|                 })
 238| 
 239|         # Individual prompt-injection findings above already carry exact
 240|         # locations and pattern_ids; do not synthesize a second CRITICAL from
 241|         # their count.
 242| 
 243|         return findings
 244| 
 245|     def _looks_binary(self, content: str) -> bool:
 246|         """Check if content appears to be binary data."""
 247|         if not content:
 248|             return False
 249|         sample = content[:4096]
 250|         non_printable = sum(1 for ch in sample if ord(ch) < 9 and ch != '\n' and ch != '\r' and ch != '\t')
 251|         return (non_printable / max(len(sample), 1)) > 0.3
 252| 
 253|     def _snippet(self, content: str, line_no: int, context: int = 2) -> str:
 254|         """Extract a few lines around the match for context."""
 255|         lines = content.splitlines()
 256|         start = max(0, line_no - 1 - context)
 257|         end = min(len(lines), line_no + context)
 258|         return "\n".join(lines[start:end])
 259| 
 260| 
 261| # ── Registry bridge ────────────────────────────────────────────────────
 262| 
 263| RULE_ID = "GS032"
 264| ECHELON = 1
 265| NOISE_TIER = "sensitive"
 266| description = "GS032: Prompt Injection — detect AI agent hijack via code/docs/issues"
 267| 
 268| 
 269| def detect(ctx) -> list[dict]:
 270|     """Bridge function for registry compatibility — uses AuditContext."""
 271|     from pathlib import Path
 272|     det = GS032PromptInjectionDetector()
 273|     findings = []
 274|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 275|     for fp in files:
 276|         if not fp.is_file():
 277|             continue
 278|         ext = fp.suffix.lower()
 279|         if ext not in TARGET_EXTENSIONS:
 280|             continue
 281|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 282|         if any(k in rel.lower() for k in ("tutorial", "docs", "example", "readme")):
 283|             continue
 284|         try:
 285|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 286|         except Exception:
 287|             continue
 288|         findings.extend(det.detect(rel, content))
 289|     return findings
```

---

### GS033 — `gs033_cicd.py` (echelon 1, noise_tier `sensitive`, 215 lines)
```
   1| #!/usr/bin/env python3
   2| # -*- coding: utf-8 -*-
   3| """
   4| GS033 — CI/CD Pipeline Anti-Patterns (v1.0).
   5| 
   6| Scans GitHub Actions, GitLab CI, Jenkins, and other CI configs for:
   7|   - Long-lived tokens instead of OIDC
   8|   - Direct prod deploy without staging/canary
   9|   - Secrets exposed in logs
  10|   - pull_request_target without sandbox
  11|   - Missing CODEOWNERS / branch protection
  12|   - Self-hosted runners without isolation
  13| 
  14| Book reference: Brikman "Fundamentals of DevOps", 2026, ch.5 (CI/CD).
  15| """
  16| 
  17| from __future__ import annotations
  18| 
  19| import re
  20| import hashlib
  21| from typing import Any
  22| 
  23| # ── PATTERNS ──────────────────────────────────────────────────────────
  24| 
  25| CICD_PATTERNS: list[tuple[str, str, str, float]] = [
  26|     # --- Token/credential antipatterns ---
  27|     ("long_lived_token",
  28|      r'(?i)(?:\$\{\{\s*secrets\.\w+\s*\}\}|TOKEN|GITHUB_TOKEN|'
  29|      r'secrets\.(?:GITHUB_TOKEN|DEPLOY_KEY|NPM_TOKEN|PYPI_TOKEN|'
  30|      r'DOCKER_PASSWORD|AWS_ACCESS_KEY_ID)|'
  31|      r'with:\s*\n\s*token:\s*\$\{\{\s*secrets\.)',
  32|      "HIGH", 0.80),
  33| 
  34|     # --- Deploy without safety ---
  35|     ("prod_deploy_no_staging",
  36|      r'(?i)name:\s*(?:deploy.*prod|production.*deploy|release)',
  37|      "MEDIUM", 0.50),  # context-dependent — flag for review
  38| 
  39|     ("deploy_no_canary",
  40|      r'(?i)(?:deploy|rollout|release).{0,50}(?:production|prod)'
  41|      r'(?!.{0,100}(?:canary|staging|blue.green|rolling))',
  42|      "LOW", 0.40),
  43| 
  44|     # --- Secret exposure in logs ---
  45|     ("secret_in_log",
  46|      r'(?i)(?:echo|cat|printf).{0,30}secrets\.\w+',
  47|      "CRITICAL", 0.95),
  48| 
  49|     ("secret_in_env_dump",
  50|      r'(?i)(?:printenv|env\s*\|\s*grep|set\s*\|\s*grep)',
  51|      "HIGH", 0.70),
  52| 
  53|     # --- Pull request risks ---
  54|     ("pull_request_target_unsafe",
  55|      r'pull_request_target.{0,100}actions/checkout@v\d+\s*\n\s*with:'
  56|      r'\s*\n\s*ref:\s*',
  57|      "CRITICAL", 0.90),
  58| 
  59|     ("pull_request_no_sandbox",
  60|      r'pull_request_target(?!.{0,200}(?:environment:|environment\s*:))',
  61|      "HIGH", 0.70),
  62| 
  63|     # --- Runner security ---
  64|     ("self_hosted_runner",
  65|      r'runs-on:\s*(?:self-hosted|\[.*self-hosted)',
  66|      "MEDIUM", 0.60),
  67| 
  68|     # --- Checkout safety ---
  69|     ("persist_credentials",
  70|      r'actions/checkout@v\d+(?!.{0,200}persist-credentials:\s*false)',
  71|      "MEDIUM", 0.65),
  72| 
  73|     ("checkout_no_ref",
  74|      r'actions/checkout@v\d+(?!.{0,200}ref:\s*)',
  75|      "LOW", 0.30),
  76| 
  77|     # --- Unsafe script execution ---
  78|     ("script_injection_via_var",
  79|      r'run:\s*\|\s*\n\s*.*github\.event\.(?:issue|comment|pull_request)',
  80|      "CRITICAL", 0.85),
  81| 
  82|     ("curl_pipe_bash_in_ci",
  83|      r'run:\s*\|\s*\n\s*curl\s+.*\|\s*(?:sh|bash|python)',
  84|      "HIGH", 0.75),
  85| ]
  86| 
  87| # ── EXCLUSIONS ────────────────────────────────────────────────────────
  88| 
  89| EXCLUDE_PATH_RE = re.compile(
  90|     r'(?:^|/)'
  91|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
  92|     r'node_modules|vendor|\.git|venv|\.venv|'
  93|     r'\.pytest_cache|__pycache__|dist|build)'
  94|     r'(?:/|$)', re.IGNORECASE)
  95| 
  96| CI_FILE_PATTERNS = [
  97|     r'.github/workflows/.*\.ya?ml$',
  98|     r'\.gitlab-ci\.ya?ml$',
  99|     r'Jenkinsfile$',
 100|     r'\.circleci/config\.ya?ml$',
 101|     r'\.travis\.ya?ml$',
 102|     r'azure-pipelines\.ya?ml$',
 103| ]
 104| 
 105| 
 106| def _is_ci_file(file_path: str) -> bool:
 107|     for pattern in CI_FILE_PATTERNS:
 108|         if re.search(pattern, file_path, re.IGNORECASE):
 109|             return True
 110|     return False
 111| 
 112| 
 113| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 114|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 115|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 116|     return {
 117|         "finding_key": key,
 118|         "rule_id": rule_id,
 119|         "title": title,
 120|         "severity": severity,
 121|         "confidence": confidence,
 122|         "file_path": file_path,
 123|         "line_number": line_no,
 124|         "detail": f"{title} at line {line_no}",
 125|         "snippet": snippet,
 126|         "language": "yaml",
 127|         "metadata": {
 128|             "detector": "GS033",
 129|             "pattern_id": rule_id.replace("GS033-", ""),
 130|         },
 131|     }
 132| 
 133| 
 134| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 135|     lines = content.splitlines()
 136|     start = max(0, line_no - 1 - window)
 137|     end = min(len(lines), line_no + window)
 138|     return "\n".join(lines[start:end])
 139| 
 140| 
 141| # ── DETECTOR ──────────────────────────────────────────────────────────
 142| 
 143| class GS033CICDDetector:
 144|     rule_id = "GS033"
 145|     name = "CI/CD Pipeline Anti-Patterns"
 146|     requires_llm = False
 147| 
 148|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 149|         findings: list[dict[str, Any]] = []
 150| 
 151|         if not content:
 152|             return findings
 153| 
 154|         if EXCLUDE_PATH_RE.search(file_path):
 155|             return findings
 156| 
 157|         if not _is_ci_file(file_path):
 158|             return findings
 159| 
 160|         pattern_hits = 0
 161| 
 162|         for pattern_id, regex, severity, base_conf in CICD_PATTERNS:
 163|             matches = list(re.finditer(regex, content, re.MULTILINE))
 164|             if not matches:
 165|                 continue
 166| 
 167|             pattern_hits += len(matches)
 168| 
 169|             for match in matches:
 170|                 line_no = content[:match.start()].count("\n") + 1
 171|                 snippet = _snippet(content, line_no)
 172|                 matched = match.group(0)[:120]
 173| 
 174|                 confidence = base_conf
 175|                 if pattern_id == "secret_in_log":
 176|                     confidence = 0.98
 177| 
 178|                 findings.append(_finding(
 179|                     f"GS033-{pattern_id}", severity,
 180|                     f"CI/CD anti-pattern: {pattern_id}",
 181|                     file_path, line_no, snippet, confidence,
 182|                 ))
 183| 
 184|         # A single CI workflow file cannot establish repository-level CODEOWNERS
 185|         # absence, and a pattern-count aggregate adds no independent security
 186|         # signal. Individual CICD_PATTERNS findings above already carry locations.
 187| 
 188|         return findings
 189| 
 190| 
 191| # ── Registry bridge ───────────────────────────────────────────────────
 192| 
 193| RULE_ID = "GS033"
 194| ECHELON = 1
 195| NOISE_TIER = "sensitive"
 196| description = "GS033: CI/CD Anti-Patterns — detect unsafe GitHub Actions/GitLab CI patterns"
 197| 
 198| 
 199| def detect(ctx) -> list[dict]:
 200|     """Bridge function for registry compatibility."""
 201|     det = GS033CICDDetector()
 202|     findings = []
 203|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 204|     for fp in files:
 205|         if not fp.is_file():
 206|             continue
 207|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 208|         if not _is_ci_file(rel):
 209|             continue
 210|         try:
 211|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 212|         except Exception:
 213|             continue
 214|         findings.extend(det.detect(rel, content))
 215|     return findings
```

---

### GS034 — `gs034_supply_chain.py` (echelon 1, noise_tier `sensitive`, 256 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS034 — npm Supply Chain Attack Detector.
   5| 
   6| Detects patterns from ChainDrop (Aug 2026) and similar npm supply chain worms:
   7|   - Suspicious preinstall/postinstall scripts in package.json
   8|   - Downloader stagers (setup.mjs, loader.js)
   9|   - Infostealer payloads (Math_Symbol.js, obfuscated JS)
  10|   - Bun runtime download (evasion — not a typical npm dep)
  11|   - C2/exfiltration domains (npm-cache[.]com, etc.)
  12|   - npm token validation before exfil (registry.npmjs.org/-/whoami)
  13| 
  14| Attack chain (ChainDrop):
  15|   1. Compromised maintainer → malicious commit
  16|   2. package.json: "preinstall": "node setup.mjs"
  17|   3. setup.mjs downloads Bun → runs infostealer → exfils tokens
  18|   4. Stolen tokens → infect more repos → worm spreads
  19|   5. GitHub Actions provenance = valid → bypasses trust checks
  20| """
  21| 
  22| from __future__ import annotations
  23| 
  24| import json
  25| import re
  26| import hashlib
  27| from pathlib import Path
  28| from typing import Any
  29| 
  30| 
  31| # ── PACKAGE.JSON PATTERNS ─────────────────────────────────────────────
  32| 
  33| PACKAGE_JSON_RULES: list[tuple[str, str, str, float]] = [
  34|     # --- Suspicious lifecycle scripts ---
  35|     ("preinstall_script",
  36|      r'"preinstall"\s*:\s*"(?:node|npm|python|bash|sh|cmd)\s+',
  37|      "CRITICAL", 0.90),
  38|     ("postinstall_script",
  39|      r'"postinstall"\s*:\s*"(?:node|npm|python|bash|sh|cmd)\s+',
  40|      "HIGH", 0.75),
  41|     ("install_script",
  42|      r'"install"\s*:\s*"(?:node|npm|python|bash|sh|cmd)\s+',
  43|      "HIGH", 0.70),
  44| 
  45|     # --- Known ChainDrop stagers ---
  46|     ("setup_mjs_stager",
  47|      r'setup\.mjs|loader\.mjs|init\.mjs|bootstrap\.mjs',
  48|      "CRITICAL", 0.95),
  49|     ("infostealer_payload",
  50|      r'Math_Symbol\.js|math_init\.js|crypto_utils\.js|random_bytes\.js',
  51|      "CRITICAL", 0.90),
  52| 
  53|     # --- Bun download evasion ---
  54|     ("bun_runtime_download",
  55|      r'(?i)(?:bun-sh/bun|bun\.sh|oven-sh/bun).{0,100}(?:releases/download|install)',
  56|      "HIGH", 0.85),
  57| 
  58|     # --- Token/credential theft ---
  59|     ("token_theft_npm",
  60|      r'registry\.npmjs\.(?:org|com)/-/whoami',
  61|      "CRITICAL", 0.95),
  62|     ("token_theft_github",
  63|      r'(?i)(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{20,}',
  64|      "CRITICAL", 0.85),
  65|     ("aws_key_theft",
  66|      r'(?i)(?:AKIA|ASIA)[A-Z0-9]{16}',
  67|      "CRITICAL", 0.90),
  68| 
  69|     # --- Exfiltration ---
  70|     ("exfil_domain",
  71|      r'(?i)(?:npm-cache\.com|npm-cdn\.com|npm-registry\.xyz|'
  72|      r'npm-mirror\.net|package-cache\.org)',
  73|      "CRITICAL", 0.95),
  74|     ("exfil_github_repo",
  75|      r'(?i)github\.com/[^/]+/(?:Shai-Hulud|chaindrop|token-dump|'
  76|      r'secret-exfil|cred-collector)',
  77|      "CRITICAL", 0.90),
  78| 
  79|     # --- Obfuscation markers ---
  80|     ("obfuscated_js",
  81|      r'(?i)(?:atob|btoa)\s*\(\s*[\'"`][A-Za-z0-9+/=]{100,}[\'"`]\s*\)',
  82|      "HIGH", 0.80),
  83|     ("eval_obfuscation",
  84|      r'eval\s*\(\s*(?:atob|Buffer\.from|String\.fromCharCode)',
  85|      "HIGH", 0.85),
  86| 
  87|     # --- Dependency confusion / typo-squatting ---
  88|     ("typo_squatting",
  89|      r'"(?:@?\w+[-_](?:utils|helper|core|lib|common|config|tools|'
  90|      r'auth|api|client|server|proxy|cache|logger|parser)[-_.]\w+)"\s*:\s*"[~^]',
  91|      "LOW", 0.30),
  92| ]
  93| 
  94| 
  95| # ── JS/MJS FILE PATTERNS ──────────────────────────────────────────────
  96| 
  97| JS_MALWARE_RULES: list[tuple[str, str, str, float]] = [
  98|     ("bun_downloader",
  99|      r'(?i)(?:fetch|https?://).{0,100}(?:github\.com/oven-sh/bun|'
 100|      r'bun\.sh)/releases/download',
 101|      "CRITICAL", 0.95),
 102|     ("token_collector",
 103|      r'(?i)process\.env(?!\.CI|\.NODE_ENV|\.PATH|\.HOME|\.USER)',
 104|      "HIGH", 0.70),
 105|     ("env_dump_all",
 106|      r'(?i)(?:Object\.(?:entries|keys|values)|for\s*\(.*in)\s*\(?\s*process\.env',
 107|      "MEDIUM", 0.60),
 108|     ("file_exfiltrator",
 109|      r'(?i)readFile(?:Sync)?\s*\(.{0,100}(?:npmrc|gitconfig|credentials|'
 110|      r'id_rsa|\.env|config\.json)',
 111|      "CRITICAL", 0.90),
 112|     ("github_exfil_api",
 113|      r'(?i)fetch\s*\(.{0,50}api\.github\.com.{0,50}'
 114|      r'(?:contents|PUT|Authorization)',
 115|      "CRITICAL", 0.90),
 116|     ("encoded_payload",
 117|      r'(?:atob|Buffer\.from)\s*\(\s*[\'"`][A-Za-z0-9+/=]{200,}[\'"`]\s*\)',
 118|      "CRITICAL", 0.90),
 119| ]
 120| 
 121| 
 122| # ── EXCLUSIONS ────────────────────────────────────────────────────────
 123| 
 124| EXCLUDE_PATH_RE = re.compile(
 125|     r'(?:^|/)'
 126|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 127|     r'node_modules|vendor|\.git|venv|\.venv|'
 128|     r'\.pytest_cache|__pycache__|dist|build)'
 129|     r'(?:/|$)', re.IGNORECASE)
 130| 
 131| 
 132| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 133|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 134|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 135|     return {
 136|         "finding_key": key,
 137|         "rule_id": rule_id,
 138|         "title": title,
 139|         "severity": severity,
 140|         "confidence": confidence,
 141|         "file_path": file_path,
 142|         "line_number": line_no,
 143|         "detail": f"{title} at line {line_no}",
 144|         "snippet": snippet,
 145|         "metadata": {"detector": "GS034", "pattern_id": rule_id.replace("GS034-", "")},
 146|     }
 147| 
 148| 
 149| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 150|     lines = content.splitlines()
 151|     start = max(0, line_no - 1 - window)
 152|     end = min(len(lines), line_no + window)
 153|     return "\n".join(lines[start:end])
 154| 
 155| 
 156| # ── DETECTOR ──────────────────────────────────────────────────────────
 157| 
 158| class GS034SupplyChainDetector:
 159|     rule_id = "GS034"
 160|     name = "npm Supply Chain Attack Detection"
 161|     requires_llm = False
 162| 
 163|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 164|         findings: list[dict[str, Any]] = []
 165| 
 166|         if not content or EXCLUDE_PATH_RE.search(file_path):
 167|             return findings
 168| 
 169|         fname = file_path.split("/")[-1].lower()
 170|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 171| 
 172|         # Scan package.json
 173|         if fname == "package.json":
 174|             findings.extend(self._scan_package_json(file_path, content))
 175| 
 176|         # Scan JS/MJS files for malware patterns
 177|         if ext in ('.js', '.mjs', '.cjs', '.ts'):
 178|             findings.extend(self._scan_js_file(file_path, content))
 179| 
 180|         return findings
 181| 
 182|     def _scan_package_json(self, file_path: str, content: str) -> list[dict[str, Any]]:
 183|         findings = []
 184|         pattern_hits = 0
 185| 
 186|         for pattern_id, regex, severity, base_conf in PACKAGE_JSON_RULES:
 187|             for match in re.finditer(regex, content, re.MULTILINE):
 188|                 line_no = content[:match.start()].count("\n") + 1
 189|                 snippet = _snippet(content, line_no)
 190|                 findings.append(_finding(
 191|                     f"GS034-{pattern_id}", severity,
 192|                     f"Supply chain risk in package.json: {pattern_id}",
 193|                     file_path, line_no, snippet, base_conf,
 194|                 ))
 195|                 pattern_hits += 1
 196| 
 197|         # Individual package.json IOCs above already carry exact locations; a
 198|         # count-derived CRITICAL adds no independent indicator.
 199| 
 200|         return findings
 201| 
 202|     def _scan_js_file(self, file_path: str, content: str) -> list[dict[str, Any]]:
 203|         findings = []
 204|         fname = file_path.split("/")[-1].lower()
 205| 
 206|         # Only flag uncommon filenames (not typical app code)
 207|         suspicious_names = {'setup', 'loader', 'init', 'bootstrap', 'runtime',
 208|                             'helper', 'utils', 'math_symbol', 'math_init',
 209|                             'random_bytes', 'crypto_utils'}
 210|         is_suspicious_name = any(n in fname.replace('.js', '').replace('.mjs', '')
 211|                                  for n in suspicious_names)
 212| 
 213|         for pattern_id, regex, severity, base_conf in JS_MALWARE_RULES:
 214|             for match in re.finditer(regex, content, re.MULTILINE):
 215|                 line_no = content[:match.start()].count("\n") + 1
 216|                 # Boost confidence for files with suspicious names
 217|                 conf = min(0.98, base_conf + 0.1) if is_suspicious_name else base_conf
 218|                 snippet = _snippet(content, line_no)
 219|                 findings.append(_finding(
 220|                     f"GS034-{pattern_id}", severity,
 221|                     f"Supply chain malware pattern in JS: {pattern_id}",
 222|                     file_path, line_no, snippet, conf,
 223|                 ))
 224| 
 225|         return findings
 226| 
 227| 
 228| # ── Registry bridge ───────────────────────────────────────────────────
 229| 
 230| RULE_ID = "GS034"
 231| ECHELON = 1
 232| NOISE_TIER = "sensitive"
 233| description = "GS034: npm Malware Patterns — detect ChainDrop worms, dependency confusion, typosquatting in package.json"
 234| 
 235| 
 236| def detect(ctx) -> list[dict]:
 237|     """Bridge function for registry compatibility."""
 238|     det = GS034SupplyChainDetector()
 239|     findings = []
 240|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 241|     for fp in files:
 242|         if not fp.is_file():
 243|             continue
 244|         fname = fp.name.lower()
 245|         ext = fp.suffix.lower()
 246|         if fname != "package.json" and ext not in ('.js', '.mjs', '.cjs', '.ts'):
 247|             continue
 248|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 249|         if EXCLUDE_PATH_RE.search(rel):
 250|             continue
 251|         try:
 252|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 253|         except Exception:
 254|             continue
 255|         findings.extend(det.detect(rel, content))
 256|     return findings
```

---

### GS035 — `gs035_php.py` (echelon 1, noise_tier `sensitive`, 235 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS035 — PHP Vulnerability Detector.
   5| 
   6| Detects common PHP security issues:
   7|   - SQL injection (unsanitized $_GET/$_POST in queries)
   8|   - XSS (echo/print without htmlspecialchars)
   9|   - File inclusion (include/require with user input)
  10|   - Command injection (exec/system/passthru with user input)
  11|   - Deserialization (unserialize with user input)
  12|   - LFI/RFI (include with $_GET in path)
  13|   - Hardcoded credentials in PHP config
  14|   - eval() with dynamic input
  15|   - Disabled error reporting in production
  16|   - Weak password hashing (MD5/SHA1 for passwords)
  17| 
  18| Patterns derived from OWASP Top 10 + PHP Security Cheat Sheet.
  19| """
  20| 
  21| from __future__ import annotations
  22| 
  23| import re
  24| import hashlib
  25| from typing import Any
  26| 
  27| 
  28| # ── PATTERNS ───────────────────────────────────────────────────────────
  29| 
  30| PHP_RULES: list[tuple[str, str, str, float]] = [
  31|     # --- SQL Injection ---
  32|     ("sql_injection_get",
  33|      r'(?i)(?:mysql_query|mysqli_query|pg_query|sqlite_query|odbc_exec|'
  34|      r'PDO::query|->query|->exec)\s*\(\s*[^)]*\$(?:_GET|_POST|_REQUEST|_COOKIE)',
  35|      "CRITICAL", 0.95),
  36|     ("sql_injection_concat",
  37|      r'(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.*\.\s*\$(?:_GET|_POST|_REQUEST)',
  38|      "CRITICAL", 0.90),
  39|     ("sql_injection_like",
  40|      r'(?i)(?:mysql_query|mysqli_query|->query)\s*\(\s*[\'"`].*\$[a-zA-Z_]+.*[\'"`]\s*\)',
  41|      "CRITICAL", 0.85),
  42| 
  43|     # --- XSS ---
  44|     ("xss_echo",
  45|      r'(?i)echo\s+\$(?:_GET|_POST|_REQUEST|_SERVER\[)',
  46|      "HIGH", 0.80),
  47|     ("xss_print",
  48|      r'(?i)print\s+\$(?:_GET|_POST|_REQUEST)\b(?!.*htmlspecialchars)',
  49|      "HIGH", 0.80),
  50|     ("xss_no_escape",
  51|      r'(?i)<\?(?:php|=)\s*\$(?:_GET|_POST|_REQUEST)\s*\?>',
  52|      "HIGH", 0.85),
  53| 
  54|     # --- File Inclusion ---
  55|     ("lfi_include",
  56|      r'(?i)(?:include|require|include_once|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST)',
  57|      "CRITICAL", 0.95),
  58|     ("lfi_include_file",
  59|      r'(?i)(?:include|require)\s*\(?\s*[\'"`].*\.\s*\$',
  60|      "HIGH", 0.80),
  61| 
  62|     # --- Command Injection ---
  63|     ("command_injection_exec",
  64|      r'(?i)(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(.*\$_(?:GET|POST|REQUEST)',
  65|      "CRITICAL", 0.95),
  66|     ("command_injection_backtick",
  67|      r'`.*\$_(?:GET|POST|REQUEST)[^`]*`',
  68|      "CRITICAL", 0.90),
  69| 
  70|     # --- Deserialization ---
  71|     ("unserialize_user_input",
  72|      r'(?i)unserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)',
  73|      "CRITICAL", 0.95),
  74| 
  75|     # --- eval() ---
  76|     ("eval_user_input",
  77|      r'(?i)eval\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)',
  78|      "CRITICAL", 0.98),
  79|     ("eval_dynamic",
  80|      r'(?i)eval\s*\(\s*[\'"`].*\.[\'"`]?\s*\.\s*\$',
  81|      "HIGH", 0.85),
  82| 
  83|     # --- Hardcoded Credentials ---
  84|     ("hardcoded_password",
  85|      r'(?i)\$(?:db_pass(?:word)?|passwd|password|secret|api_key|token)\s*=\s*[\'"][^\'"]{4,}[\'"]',
  86|      "CRITICAL", 0.90),
  87|     ("hardcoded_dsn",
  88|      r'(?i)(?:mysql:|pgsql:|mongodb:).{0,30}://[^:]+:[^@]+@',
  89|      "HIGH", 0.85),
  90| 
  91|     # --- Session/Cookie Weaknesses ---
  92|     ("session_fixation",
  93|      r'(?i)session_start\s*\(\s*\)\s*;(?!.*session_regenerate_id)',
  94|      "MEDIUM", 0.60),
  95|     ("cookie_no_httponly",
  96|      r'(?i)setcookie\s*\([^)]*(?!.*httponly.*true)',
  97|      "LOW", 0.50),
  98| 
  99|     # --- Error Reporting ---
 100|     ("error_reporting_prod",
 101|      r'(?i)(?:error_reporting\s*\(\s*(?:E_ALL|0\b)\)|'
 102|      r'ini_set\s*\(\s*[\'"]display_errors[\'"]\s*,\s*[\'"]?(?:On|1|true)[\'"]?\s*\))',
 103|      "MEDIUM", 0.60),
 104| 
 105|     # --- Weak Crypto ---
 106|     ("weak_hash_password",
 107|      r'(?i)(?:md5|sha1)\s*\(\s*\$(?:password|pass|pwd|passwd)',
 108|      "HIGH", 0.80),
 109|     ("weak_hash",
 110|      r'(?i)(?:md5|sha1)\s*\(\s*\$',
 111|      "LOW", 0.30),
 112| 
 113|     # --- Open Redirect ---
 114|     ("open_redirect",
 115|      r'(?i)header\s*\(\s*[\'"]Location:\s*[\'"]\s*\.\s*\$(?:_GET|_POST|_REQUEST)',
 116|      "HIGH", 0.80),
 117| 
 118|     # --- SSRF ---
 119|     ("ssrf_curl",
 120|      r'(?i)(?:curl_setopt|curl_exec)\s*\([^)]*\$(?:_GET|_POST|_REQUEST)',
 121|      "HIGH", 0.75),
 122|     ("ssrf_file_get_contents",
 123|      r'(?i)file_get_contents\s*\(\s*\$(?:_GET|_POST|_REQUEST)',
 124|      "HIGH", 0.80),
 125| 
 126|     # --- Disabled Functions Bypass ---
 127|     ("disable_functions_bypass",
 128|      r'(?i)(?:dl\s*\(|ini_restore\s*\(|putenv\s*\(\s*[\'"]LD_PRELOAD)',
 129|      "MEDIUM", 0.55),
 130| ]
 131| 
 132| 
 133| # ── EXCLUSIONS ────────────────────────────────────────────────────────
 134| 
 135| EXCLUDE_PATH_RE = re.compile(
 136|     r'(?:^|/)'
 137|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 138|     r'node_modules|vendor|\.git|venv|\.venv|'
 139|     r'\.pytest_cache|__pycache__|dist|build|'
 140|     r'wp-content/(?:plugins|themes)/[^/]+/(?:tests?|vendor))'
 141|     r'(?:/|$)', re.IGNORECASE)
 142| 
 143| 
 144| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 145|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 146|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 147|     return {
 148|         "finding_key": key,
 149|         "rule_id": rule_id,
 150|         "title": title,
 151|         "severity": severity,
 152|         "confidence": confidence,
 153|         "file_path": file_path,
 154|         "line_number": line_no,
 155|         "detail": f"{title} at line {line_no}",
 156|         "snippet": snippet,
 157|         "metadata": {"detector": "GS035", "pattern_id": rule_id.replace("GS035-", "")},
 158|     }
 159| 
 160| 
 161| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 162|     lines = content.splitlines()
 163|     start = max(0, line_no - 1 - window)
 164|     end = min(len(lines), line_no + window)
 165|     return "\n".join(lines[start:end])
 166| 
 167| 
 168| # ── DETECTOR ──────────────────────────────────────────────────────────
 169| 
 170| class GS035PHPDetector:
 171|     rule_id = "GS035"
 172|     name = "PHP Vulnerability Detection"
 173|     requires_llm = False
 174| 
 175|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 176|         findings: list[dict[str, Any]] = []
 177| 
 178|         if not content:
 179|             return findings
 180| 
 181|         # Only scan PHP files
 182|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 183|         if ext not in ('.php', '.phtml', '.php3', '.php4', '.php5', '.pht', '.phps', '.inc'):
 184|             return findings
 185| 
 186|         if EXCLUDE_PATH_RE.search(file_path):
 187|             return findings
 188| 
 189|         pattern_hits = 0
 190| 
 191|         for pattern_id, regex, severity, base_conf in PHP_RULES:
 192|             for match in re.finditer(regex, content, re.MULTILINE):
 193|                 line_no = content[:match.start()].count("\n") + 1
 194|                 snippet = _snippet(content, line_no)
 195|                 findings.append(_finding(
 196|                     f"GS035-{pattern_id}", severity,
 197|                     f"PHP security: {pattern_id}",
 198|                     file_path, line_no, snippet, base_conf,
 199|                 ))
 200|                 pattern_hits += 1
 201| 
 202|         # Individual PHP rules above already carry exact locations; do not
 203|         # synthesize a CRITICAL from the count.
 204| 
 205|         return findings
 206| 
 207| 
 208| # ── Registry bridge ───────────────────────────────────────────────────
 209| 
 210| RULE_ID = "GS035"
 211| ECHELON = 1
 212| NOISE_TIER = "sensitive"
 213| description = "GS035: PHP Vulnerability Detection — SQLi, XSS, LFI, command injection, deserialization"
 214| 
 215| 
 216| def detect(ctx) -> list[dict]:
 217|     """Bridge function for registry compatibility."""
 218|     det = GS035PHPDetector()
 219|     findings = []
 220|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 221|     for fp in files:
 222|         if not fp.is_file():
 223|             continue
 224|         ext = fp.suffix.lower()
 225|         if ext not in ('.php', '.phtml', '.php3', '.php4', '.php5', '.pht', '.phps', '.inc'):
 226|             continue
 227|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 228|         if EXCLUDE_PATH_RE.search(rel):
 229|             continue
 230|         try:
 231|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 232|         except Exception:
 233|             continue
 234|         findings.extend(det.detect(rel, content))
 235|     return findings
```

---

### GS036 — `gs036_nodejs.py` (echelon 1, noise_tier `sensitive`, 193 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS036 — Node.js/JavaScript Vulnerability Detector.
   5| 
   6| Detects:
   7|   - Prototype pollution (__proto__, constructor.prototype assignments)
   8|   - eval() with user input / dynamic strings
   9|   - Command injection (child_process.exec with user input)
  10|   - Path traversal (path.join with user-controlled segments)
  11|   - SSRF via fetch/axios/request with user-provided URLs
  12|   - NoSQL injection ($where, $regex with user input in MongoDB)
  13|   - JWT none algorithm / hardcoded secret
  14|   - dangerouslySetInnerHTML in JSX
  15|   - Hardcoded secrets (API keys, tokens, passwords)
  16|   - require() with dynamic paths
  17|   - Insecure deserialization (node-serialize, js-yaml load)
  18|   - ReDoS (regex with user input)
  19| """
  20| 
  21| from __future__ import annotations
  22| 
  23| import re
  24| import hashlib
  25| from typing import Any
  26| 
  27| 
  28| NODE_RULES: list[tuple[str, str, str, float]] = [
  29|     # --- Prototype Pollution ---
  30|     ("prototype_pollution_proto",
  31|      r'(?:obj|target|dest|data)\[["\']__proto__["\']\]\s*=',
  32|      "CRITICAL", 0.95),
  33|     ("prototype_pollution_constructor",
  34|      r'(?:obj|target|dest|data)\.constructor\.prototype\s*=',
  35|      "CRITICAL", 0.95),
  36|     ("prototype_pollution_merge",
  37|      r'(?i)(?:\.extend|\.merge|\.assign|Object\.assign)\s*\([^)]*req\.(?:body|query|params)',
  38|      "CRITICAL", 0.90),
  39| 
  40|     # --- eval() injection ---
  41|     ("eval_user_input",
  42|      r'(?:eval|new\s+Function)\s*\(\s*(?:req\.(?:body|query|params|headers|cookies)|request\.(?:body|query|params)|ctx\.request\.(?:body|query)|process\.argv|location\.(?:hash|search)|document\.cookie|URLSearchParams|localStorage\.\w+|window\.name|postMessage|fs\.(?:readFile|readFileSync))',
  43|      "CRITICAL", 0.98),
  44| 
  45|     # --- Command Injection ---
  46|     ("command_injection_exec",
  47|      r'(?:exec|execSync|spawn|spawnSync)\s*\(\s*[^)]*(?:req\.(?:body|query|params)|process\.argv)',
  48|      "CRITICAL", 0.95),
  49|     ("command_injection_shell",
  50|      r'(?:exec|execSync)\s*\([^,]*,[^{]*\{[^}]*shell\s*:\s*true',
  51|      "HIGH", 0.80),
  52| 
  53|     # --- Path Traversal ---
  54|     ("path_traversal",
  55|      r'path\.(?:join|resolve)\s*\([^)]*req\.(?:body|query|params)',
  56|      "HIGH", 0.85),
  57|     ("path_traversal_fs",
  58|      r'(?:readFileSync|readFile|createReadStream|createWriteStream)\s*\(\s*[^)]*req\.',
  59|      "HIGH", 0.80),
  60| 
  61|     # --- SSRF ---
  62|     ("ssrf_fetch",
  63|      r'(?:fetch|axios|request|got|superagent)\s*\(\s*req\.(?:body|query|params)',
  64|      "HIGH", 0.85),
  65|     ("ssrf_http",
  66|      r'(?:http\.get|http\.request|https\.get|https\.request)\s*\(\s*req\.',
  67|      "HIGH", 0.80),
  68| 
  69|     # --- NoSQL Injection ---
  70|     ("nosql_injection_where",
  71|      r'\$(?:where|regex|ne|gt|lt|in|nin)\s*:',
  72|      "HIGH", 0.70),
  73|     ("nosql_injection_user_input",
  74|      r'(?:\.find|\.findOne|\.update|\.deleteOne)\s*\(\s*req\.(?:body|query)',
  75|      "HIGH", 0.75),
  76| 
  77|     # --- JWT ---
  78|     ("jwt_none_algorithm",
  79|      r'(?i)algorithm\s*:\s*["\']none["\']',
  80|      "CRITICAL", 0.95),
  81|     ("jwt_hardcoded_secret",
  82|      r'(?i)(?:jwt\.sign|jwt\.verify)\s*\([^)]*["\'][A-Za-z0-9_-]{20,}["\']',
  83|      "HIGH", 0.80),
  84| 
  85|     # --- React XSS ---
  86|     ("dangerously_set_html",
  87|      r'dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[^}]*?(?:req\.(?:body|query|params|headers)|location\.(?:hash|search)|document\.cookie)',
  88|      "MEDIUM", 0.70),
  89| 
  90|     # --- Hardcoded Secrets ---
  91|     ("hardcoded_api_key",
  92|      r'(?i)(?:apiKey|api_key|apiSecret|api_secret|secretKey|secret_key)\s*[:=]\s*["\'][A-Za-z0-9_-]{16,}["\']',
  93|      "CRITICAL", 0.85),
  94|     ("hardcoded_token",
  95|      r'(?i)(?:token|authToken|accessToken)\s*[:=]\s*["\'](?:ghp_|gho_|github_pat_|sk-)[A-Za-z0-9]{20,}["\']',
  96|      "CRITICAL", 0.90),
  97| 
  98|     # --- Dynamic require ---
  99|     ("require_user_input",
 100|      r'require\s*\(\s*req\.(?:body|query|params)',
 101|      "CRITICAL", 0.90),
 102| 
 103|     # --- Deserialization ---
 104|     ("insecure_deserialization",
 105|      r'(?i)(?:serialize\.unserialize|js-yaml\.load|yaml\.load)\s*\(',
 106|      "HIGH", 0.75),
 107| 
 108|     # --- ReDoS ---
 109|     ("redos",
 110|      r'(?:\.test|\.match|\.exec|\.replace)\s*\(\s*new\s+RegExp\s*\(\s*',
 111|      "LOW", 0.40),
 112| 
 113|     # --- npm pre/postinstall — supply chain ---
 114|     ("npm_lifecycle_script",
 115|      r'"(?:preinstall|postinstall|install)"\s*:\s*"(?:node|sh|bash|curl|wget)',
 116|      "CRITICAL", 0.90),
 117| ]
 118| 
 119| 
 120| EXCLUDE_PATH_RE = re.compile(
 121|     r'(?:^|/)'
 122|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 123|     r'node_modules|vendor|\.git|venv|\.venv|'
 124|     r'\.pytest_cache|__pycache__|dist|build)'
 125|     r'(?:/|$)', re.IGNORECASE)
 126| 
 127| 
 128| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 129|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 130|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 131|     return {
 132|         "finding_key": key, "rule_id": rule_id, "title": title,
 133|         "severity": severity, "confidence": confidence,
 134|         "file_path": file_path, "line_number": line_no,
 135|         "detail": f"{title} at line {line_no}",
 136|         "snippet": snippet,
 137|         "metadata": {"detector": "GS036", "pattern_id": rule_id.replace("GS036-", "")},
 138|     }
 139| 
 140| 
 141| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 142|     lines = content.splitlines()
 143|     start = max(0, line_no - 1 - window)
 144|     end = min(len(lines), line_no + window)
 145|     return "\n".join(lines[start:end])
 146| 
 147| 
 148| class GS036NodeDetector:
 149|     rule_id = "GS036"
 150|     name = "Node.js Vulnerability Detection"
 151|     requires_llm = False
 152| 
 153|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 154|         findings: list[dict[str, Any]] = []
 155|         if not content or EXCLUDE_PATH_RE.search(file_path):
 156|             return findings
 157|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 158|         if ext not in ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'):
 159|             return findings
 160|         hits = 0
 161|         for pattern_id, regex, severity, base_conf in NODE_RULES:
 162|             for match in re.finditer(regex, content, re.MULTILINE):
 163|                 line_no = content[:match.start()].count("\n") + 1
 164|                 findings.append(_finding(f"GS036-{pattern_id}", severity,
 165|                     f"Node.js security: {pattern_id}",
 166|                     file_path, line_no, _snippet(content, line_no), base_conf))
 167|                 hits += 1
 168|         # Individual Node.js rules above carry exact locations; no count-derived
 169|         # CRITICAL aggregate.
 170|         return findings
 171| 
 172| 
 173| RULE_ID = "GS036"
 174| ECHELON = 1
 175| NOISE_TIER = "sensitive"
 176| description = "GS036: Node.js Vulnerability Detection — prototype pollution, eval, command injection, SSRF, NoSQLi"
 177| 
 178| 
 179| def detect(ctx) -> list[dict]:
 180|     det = GS036NodeDetector()
 181|     findings = []
 182|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 183|     for fp in files:
 184|         if not fp.is_file(): continue
 185|         ext = fp.suffix.lower()
 186|         if ext not in ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'): continue
 187|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 188|         if EXCLUDE_PATH_RE.search(rel): continue
 189|         try:
 190|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 191|         except Exception: continue
 192|         findings.extend(det.detect(rel, content))
 193|     return findings
```

---

### GS037 — `gs037_python.py` (echelon 1, noise_tier `sensitive`, 222 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS037 — Python Vulnerability Detector.
   5| 
   6| Detects:
   7|   - pickle RCE (pickle.loads with untrusted data)
   8|   - eval()/exec() with user input
   9|   - SSTI in Jinja2 (render_template_string with user input)
  10|   - Command injection (os.system/subprocess with user input)
  11|   - YAML deserialization (yaml.load with unsafe Loader)
  12|   - Hardcoded secrets (API keys, passwords, tokens)
  13|   - Path traversal (open/os.path.join with user input)
  14|   - SQL injection (string formatting in queries)
  15|   - Insecure tempfile (tempfile.mktemp)
  16|   - Debug mode enabled in production (DEBUG=True, Flask)
  17|   - Insecure deserialization (marshal.loads with untrusted data)
  18|   - XML external entity (XXE) in lxml/etree
  19| """
  20| 
  21| from __future__ import annotations
  22| 
  23| import re, hashlib
  24| from typing import Any
  25| 
  26| 
  27| PYTHON_RULES: list[tuple[str, str, str, float]] = [
  28|     # --- pickle RCE ---
  29|     ("pickle_rce",
  30|      r'(?i)pickle\.(?:loads?|load)\s*\(\s*(?:request\.(?:data|form|args|json)|input\b)',
  31|      "CRITICAL", 0.98),
  32|     ("pickle_load_any",
  33|      r'(?i)pickle\.(?:loads?|load)\s*\(\s*(?!open\s*\(|["\'])', "HIGH", 0.70),
  34| 
  35|     # --- eval/exec ---
  36|     ("eval_user_input",
  37|      r'(?i)eval\s*\(\s*(?:request\.(?:args|form|json|data)|input\s*\()',
  38|      "CRITICAL", 0.95),
  39|     ("exec_user_input",
  40|      r'(?i)exec\s*\(\s*(?:request\.(?:args|form|json|data)|input\s*\()',
  41|      "CRITICAL", 0.95),
  42| 
  43|     # --- SSTI (Jinja2) ---
  44|     ("ssti_render_template_string",
  45|      r'(?i)render_template_string\s*\(\s*(?:request\.(?:args|form|json|data)|f["\'])',
  46|      "CRITICAL", 0.90),
  47|     ("ssti_format_string",
  48|      r'(?i)\.format\s*\(.*request\.(?:args|form|json|data)',
  49|      "HIGH", 0.70),
  50| 
  51|     # --- Command Injection ---
  52|     ("command_injection_os",
  53|      r'(?i)os\.(?:system|popen)\s*\(\s*(?:request\.(?:args|form|json|data)|f["\'])',
  54|      "CRITICAL", 0.95),
  55|     ("command_injection_subprocess",
  56|      r'(?i)subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*(?:request\.|input\s*\()',
  57|      "CRITICAL", 0.95),
  58|     ("command_injection_shell_true",
  59|      r'(?i)subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True',
  60|      "MEDIUM", 0.80),
  61| 
  62|     # --- YAML Deserialization ---
  63|     ("yaml_unsafe_load",
  64|      r'(?i)yaml\.load\s*\(\s*(?!.*Loader\s*=\s*(?:yaml\.)?(?:Safe|Base|Full)Loader)(?!.*,\s*[A-Za-z_]\w*\s*\))',
  65|      "HIGH", 0.80),
  66|     ("yaml_full_load",
  67|      r'(?i)yaml\.(?:full_load|unsafe_load|load_all)\s*\(',
  68|      "CRITICAL", 0.85),
  69| 
  70|     # --- Hardcoded Secrets ---
  71|     ("hardcoded_password",
  72|      r'(?i)(?:password|passwd|pass|pwd|secret)\s*[:=]\s*["\'][^"\']{3,}["\']',
  73|      "HIGH", 0.70),
  74|     ("hardcoded_api_key",
  75|      r'(?i)(?:API_KEY|api_key|api_key|SECRET_KEY)\s*=\s*["\'][A-Za-z0-9_-]{16,}["\']',
  76|      "HIGH", 0.70),
  77|     ("hardcoded_token",
  78|      r'(?i)(?:token|auth_token|access_token)\s*=\s*["\'](?:sk-|ghp_|gho_)[A-Za-z0-9]{20,}["\']',
  79|      "CRITICAL", 0.92),
  80| 
  81|     # --- Path Traversal ---
  82|     ("path_traversal_open",
  83|      r'(?i)(?:open|file)\s*\(\s*(?:os\.path\.join|f["\']).*(?:request\.|input)', "HIGH", 0.80),
  84|     ("path_traversal_send_file",
  85|      r'(?i)send_file\s*\(\s*[a-zA-Z_]\w*\s*\)', "HIGH", 0.65),
  86| 
  87|     # --- SQL Injection ---
  88|     ("sql_injection_format",
  89|      r'(?i)(?:\.execute|\.executemany)\s*\(\s*f["\'].*(?:request\.|input)', "CRITICAL", 0.90),
  90|     ("sql_injection_percent",
  91|      r'(?i)(?:\.execute|cursor\.execute)\s*\(\s*["\'].*%\s*(?:request\.|input\b)', "CRITICAL", 0.85),
  92| 
  93|     # --- Insecure Temp ---
  94|     ("insecure_tempfile",
  95|      r'tempfile\.mktemp\s*\(', "MEDIUM", 0.60),
  96| 
  97|     # --- Debug Mode ---
  98|     ("debug_true",
  99|      r'(?i)(?:DEBUG|debug)\s*=\s*True', "MEDIUM", 0.55),
 100| 
 101|     # --- XXE ---
 102|     ("xxe_lxml",
 103|      r'(?i)(?:etree\.parse|etree\.fromstring|etree\.XML)\s*\(', "MEDIUM", 0.50),
 104|     ("xxe_sax",
 105|      r'(?i)feature_external_(?:ges|entities)\s*[,\s]+True', "HIGH", 0.85),
 106| 
 107|     # --- marshal RCE ---
 108|     ("marshal_rce",
 109|      r'(?i)marshal\.loads?\s*\(\s*(?:request\.|input)', "CRITICAL", 0.91),
 110| ]
 111| 
 112| 
 113| EXCLUDE_PATH_RE = re.compile(
 114|     r'(?:^|/)'
 115|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 116|     r'node_modules|vendor|\.git|venv|\.venv|'
 117|     r'\.pytest_cache|__pycache__|dist|build)'
 118|     r'(?:/|$)', re.IGNORECASE)
 119| 
 120| 
 121| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 122|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 123|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 124|     return {
 125|         "finding_key": key, "rule_id": rule_id, "title": title,
 126|         "severity": severity, "category": severity, "confidence": confidence,
 127|         "file_path": file_path, "line_number": line_no,
 128|         "detail": f"{title} at line {line_no}",
 129|         "snippet": snippet,
 130|         "metadata": {"detector": "GS037", "pattern_id": rule_id.replace("GS037-", "")},
 131|     }
 132| 
 133| 
 134| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 135|     lines = content.splitlines()
 136|     start = max(0, line_no - 1 - window)
 137|     end = min(len(lines), line_no + window)
 138|     return "\n".join(lines[start:end])
 139| 
 140| 
 141| def _mask_docstrings(content: str) -> str:
 142|     """Mask triple-quoted docstrings to spaces (preserve line numbers).
 143| 
 144|     Regex rules like pickle_load_any match code inside docstring examples
 145|     (e.g. ``>>> record = pickle.loads(pipe.read())`` in a docstring), which is
 146|     documentation, not executable code. Masking keeps line numbers intact so
 147|     snippet/line reporting still points at the real location.
 148|     """
 149|     chars = list(content)
 150|     n = len(chars)
 151|     i = 0
 152|     while i < n:
 153|         # docstring open: ''' or """
 154|         if i + 2 < n and ''.join(chars[i:i + 3]) in ('"""', "'''"):
 155|             chars[i:i + 3] = '   '
 156|             i += 3
 157|             while i < n:
 158|                 # closing delimiter
 159|                 if i + 2 < n and ''.join(chars[i:i + 3]) in ('"""', "'''"):
 160|                     chars[i:i + 3] = '   '
 161|                     i += 3
 162|                     break
 163|                 if chars[i] != '\n':
 164|                     chars[i] = ' '
 165|                 i += 1
 166|             continue
 167|         i += 1
 168|     return ''.join(chars)
 169| 
 170| 
 171| 
 172| class GS037PythonDetector:
 173|     rule_id = "GS037"
 174|     name = "Python Vulnerability Detection"
 175|     requires_llm = False
 176| 
 177|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 178|         findings: list[dict[str, Any]] = []
 179|         if not content or EXCLUDE_PATH_RE.search(file_path):
 180|             return findings
 181|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 182|         if ext != '.py':
 183|             return findings
 184|         hits = 0
 185|         masked = _mask_docstrings(content)
 186|         # Doctest-style >>> / ... REPL blocks (may appear outside docstrings)
 187|         # are usage examples, not executable code.
 188|         masked = re.sub(r'^[ \t]*>>>[^\n]*$', lambda m: ' ' * len(m.group(0)), masked, flags=re.M)
 189|         masked = re.sub(r'^[ \t]*\.\.\.[^\n]*$', lambda m: ' ' * len(m.group(0)), masked, flags=re.M)
 190|         for pattern_id, regex, severity, base_conf in PYTHON_RULES:
 191|             for match in re.finditer(regex, masked, re.MULTILINE):
 192|                 line_no = masked[:match.start()].count("\n") + 1
 193|                 findings.append(_finding(f"GS037-{pattern_id}", severity,
 194|                     f"Python security: {pattern_id}",
 195|                     file_path, line_no, _snippet(content, line_no), base_conf))
 196|                 hits += 1
 197|         if hits >= 5:
 198|             findings.append(_finding("GS037-high_risk", "INFO",
 199|                 f"Python file has {hits} security issues",
 200|                 file_path, 1, f"({hits} patterns)", 0.40))
 201|         return findings
 202| 
 203| 
 204| RULE_ID = "GS037"
 205| ECHELON = 1
 206| NOISE_TIER = "sensitive"
 207| description = "GS037: Python Vulnerability Detection — pickle, eval, SSTI, command injection, deserialization"
 208| 
 209| 
 210| def detect(ctx) -> list[dict]:
 211|     det = GS037PythonDetector()
 212|     findings = []
 213|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 214|     for fp in files:
 215|         if not fp.is_file() or fp.suffix != '.py': continue
 216|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 217|         if EXCLUDE_PATH_RE.search(rel): continue
 218|         try:
 219|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 220|         except Exception: continue
 221|         findings.extend(det.detect(rel, content))
 222|     return findings
```

---

### GS038 — `gs038_go.py` (echelon 1, noise_tier `sensitive`, 185 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS038 — Go Vulnerability Detector.
   5| 
   6| Detects:
   7|   - SSTI in html/template (user input in template)
   8|   - SQL injection (string concatenation in queries)
   9|   - Command injection (os/exec with user input)
  10|   - Hardcoded secrets (API keys, passwords, JWT secrets)
  11|   - Insecure crypto (MD5, SHA1, DES, weak RSA)
  12|   - Path traversal (filepath.Join with user input)
  13|   - SSRF (http.Get with user input)
  14|   - Insecure deserialization (encoding/gob with untrusted data)
  15|   - Race conditions (unsynchronized shared state)
  16|   - Debug endpoints in production (pprof exposed)
  17|   - TLS verification disabled (InsecureSkipVerify=true)
  18|   - Hardcoded JWT secrets
  19| """
  20| 
  21| from __future__ import annotations
  22| 
  23| import re, hashlib
  24| from typing import Any
  25| 
  26| 
  27| GO_RULES: list[tuple[str, str, str, float]] = [
  28|     # --- SSTI ---
  29|     ("ssti_html_template",
  30|      r'(?i)html/template.*\.Execute\s*\([^)]*(?:r\.(?:FormValue|PostFormValue|URL\.Query))',
  31|      "CRITICAL", 0.85),
  32| 
  33|     # --- SQL Injection ---
  34|     ("sql_injection_concat",
  35|      r'(?i)(?:db\.Query|db\.Exec|db\.QueryRow)\s*\(\s*["\'].*%[svq].*[\'"]',
  36|      "CRITICAL", 0.85),
  37| 
  38|     # --- Command Injection ---
  39|     ("command_injection_exec",
  40|      r'(?i)exec\.Command\s*\(\s*[^)]*(?:r\.(?:FormValue|PostFormValue|URL\.Query)|os\.Args)',
  41|      "CRITICAL", 0.95),
  42|     ("command_injection_bash",
  43|      r'(?i)exec\.Command\s*\(\s*["\'](?:bash|sh|zsh)["\']',
  44|      "HIGH", 0.75),
  45| 
  46|     # --- Hardcoded Secrets ---
  47|     ("hardcoded_password",
  48|      r'(?i)(?:password|passwd|pwd|secret)\s*(?::=|=)\s*["\'][^"\']{8,}["\']', "LOW", 0.40),
  49|     ("hardcoded_api_key",
  50|      r'(?i)(?:ApiKey|API_KEY|apiKey|api_key|SecretKey|SECRET_KEY)\s*=\s*["\'][A-Za-z0-9_-]{16,}["\']',
  51|      "CRITICAL", 0.90),
  52|     ("hardcoded_jwt_secret",
  53|      r'(?i)(?:jwtSecret|JWT_SECRET|jwt_secret|signingKey)\s*=\s*["\']',
  54|      "HIGH", 0.80),
  55| 
  56|     # --- Weak Crypto ---
  57|     ("weak_crypto_md5",
  58|      r'(?i)(?:md5\.New|md5\.Sum|crypto/md5)', "HIGH", 0.70),
  59|     ("weak_crypto_sha1",
  60|      r'(?i)(?:sha1\.New|sha1\.Sum|crypto/sha1)', "INFO", 0.30),
  61|     ("weak_crypto_des",
  62|      r'(?i)crypto/des', "MEDIUM", 0.50),
  63| 
  64|     # --- TLS ---
  65|     ("tls_skip_verify",
  66|      r'InsecureSkipVerify\s*:\s*true', "LOW", 0.40),
  67| 
  68|     # --- SSRF ---
  69|     ("ssrf_http_get",
  70|      r'(?i)http\.Get\s*\(\s*[^)]*(?:r\.(?:FormValue|PostFormValue|URL\.Query)|fmt\.Sprintf)',
  71|      "HIGH", 0.85),
  72|     ("ssrf_http_client",
  73|      r'(?i)(?:http\.Client|http\.NewRequest).{0,100}(?:r\.(?:FormValue|URL\.Query))',
  74|      "HIGH", 0.80),
  75| 
  76|     # --- Path Traversal ---
  77|     ("path_traversal",
  78|      r'(?i)(?:os\.Open|ioutil\.ReadFile|os\.ReadFile)\s*\([^)]*filepath\.Join',
  79|      "INFO", 0.30),
  80| 
  81|     # --- Debug ---
  82|     ("pprof_exposed",
  83|      r'(?i)net/http/pprof', "MEDIUM", 0.55),
  84| 
  85|     # --- GORM injection risk ---
  86|     ("gorm_raw_sql",
  87|      r'(?i)\.Raw\s*\(\s*[^)]*(?:r\.(?:FormValue|PostFormValue)|fmt\.Sprintf)',
  88|      "CRITICAL", 0.80),
  89| ]
  90| 
  91| 
  92| EXCLUDE_PATH_RE = re.compile(
  93|     r'(?:^|/)'
  94|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
  95|     r'node_modules|vendor|\.git|venv|\.venv|'
  96|     r'\.pytest_cache|__pycache__|dist|build)'
  97|     r'(?:/|$)', re.IGNORECASE)
  98| 
  99| 
 100| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 101|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 102|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 103|     return {
 104|         "finding_key": key, "rule_id": rule_id, "title": title,
 105|         "severity": severity, "confidence": confidence,
 106|         "file_path": file_path, "line_number": line_no,
 107|         "detail": f"{title} at line {line_no}",
 108|         "snippet": snippet,
 109|         "metadata": {"detector": "GS038", "pattern_id": rule_id.replace("GS038-", "")},
 110|     }
 111| 
 112| 
 113| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 114|     lines = content.splitlines()
 115|     start = max(0, line_no - 1 - window)
 116|     end = min(len(lines), line_no + window)
 117|     return "\n".join(lines[start:end])
 118| 
 119| 
 120| # Demo/example credential values (>=8 chars to pass the hardcoded_password
 121| # regex). Same FP class as GS001: library/test fixtures with `password="password"`,
 122| # `changeme`, etc. — never real secrets.
 123| _DEMO_PASSWORD_VALUES = frozenset({
 124|     "password", "passwd", "secret", "changeme", "changeit", "changethis",
 125|     "test1234", "testpass", "password1", "password123", "passw0rd",
 126|     "12345678", "123456789", "qwerty123", "letmein", "example", "default",
 127|     "dummy", "sample", "demo", "guest", "admin", "root", "foobar",
 128| })
 129| 
 130| 
 131| def _is_demo_password(matched: str) -> bool:
 132|     """True when a `password = "..."` match carries a demo/example value."""
 133|     m = re.search(r'["\']([^"\']*)["\']', matched)
 134|     if not m:
 135|         return False
 136|     return m.group(1).strip().lower() in _DEMO_PASSWORD_VALUES
 137| 
 138| 
 139| class GS038GoDetector:
 140|     rule_id = "GS038"
 141|     name = "Go Vulnerability Detection"
 142|     requires_llm = False
 143| 
 144|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 145|         findings: list[dict[str, Any]] = []
 146|         if not content or EXCLUDE_PATH_RE.search(file_path):
 147|             return findings
 148|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 149|         if ext != '.go' or file_path.endswith('_test.go'):
 150|             return findings
 151|         hits = 0
 152|         for pattern_id, regex, severity, base_conf in GO_RULES:
 153|             for match in re.finditer(regex, content, re.MULTILINE):
 154|                 matched = match.group(0)
 155|                 if pattern_id == "hardcoded_password" and _is_demo_password(matched):
 156|                     continue
 157|                 line_no = content[:match.start()].count("\n") + 1
 158|                 findings.append(_finding(f"GS038-{pattern_id}", severity,
 159|                     f"Go security: {pattern_id}",
 160|                     file_path, line_no, _snippet(content, line_no), base_conf))
 161|                 hits += 1
 162|         # Individual Go rules above carry exact locations; no count-derived
 163|         # CRITICAL aggregate.
 164|         return findings
 165| 
 166| 
 167| RULE_ID = "GS038"
 168| ECHELON = 1
 169| NOISE_TIER = "sensitive"
 170| description = "GS038: Go Vulnerability Detection — SSTI, SQLi, command injection, hardcoded secrets, weak crypto"
 171| 
 172| 
 173| def detect(ctx) -> list[dict]:
 174|     det = GS038GoDetector()
 175|     findings = []
 176|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 177|     for fp in files:
 178|         if not fp.is_file() or fp.suffix != '.go' or fp.name.endswith('_test.go'): continue
 179|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 180|         if EXCLUDE_PATH_RE.search(rel): continue
 181|         try:
 182|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 183|         except Exception: continue
 184|         findings.extend(det.detect(rel, content))
 185|     return findings
```

---

### GS039 — `gs039_ruby.py` (echelon 1, noise_tier `sensitive`, 188 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """
   4| GS039 — Ruby Vulnerability Detector.
   5| 
   6| Detects:
   7|   - YAML deserialization RCE (YAML.load/Psych.load with untrusted data)
   8|   - Mass assignment (params.permit! / without strong params)
   9|   - SSTI in ERB (ERB.new with user input)
  10|   - Command injection (system/exec/backticks with user input)
  11|   - SQL injection (string interpolation in ActiveRecord queries)
  12|   - Hardcoded secrets (API keys, passwords, secret_key_base)
  13|   - Open redirect (redirect_to with params)
  14|   - Insecure deserialization (Marshal.load with untrusted data)
  15|   - eval() with user input
  16|   - SSRF (Net::HTTP/open-uri with user-provided URL)
  17|   - Session fixation / cookie security
  18|   - Dangerous send() with user-controlled method name
  19|   - File disclosure (send_file with params[:file])
  20| """
  21| 
  22| from __future__ import annotations
  23| 
  24| import re, hashlib
  25| from typing import Any
  26| 
  27| 
  28| RUBY_RULES: list[tuple[str, str, str, float]] = [
  29|     # --- YAML Deserialization ---
  30|     ("yaml_load",
  31|      r'(?i)YAML\.load\s*\(\s*(?!.*safe_load)',
  32|      "CRITICAL", 0.90),
  33|     ("yaml_unsafe",
  34|      r'(?i)(?:YAML\.unsafe_load|Psych\.load|YAML\.load_file)\s*\(',
  35|      "CRITICAL", 0.90),
  36| 
  37|     # --- Mass Assignment ---
  38|     ("mass_assignment_permit_all",
  39|      r'(?i)(?:\.permit!|params\.permit\s*\(\s*\)\s*(?!.*require))',
  40|      "HIGH", 0.75),
  41| 
  42|     # --- SSTI (ERB) ---
  43|     ("ssti_erb",
  44|      r'(?i)ERB\.new\s*\(\s*[^)]*\#\{',
  45|      "CRITICAL", 0.90),
  46|     ("ssti_erb_user_input",
  47|      r'(?i)ERB\.new\s*\(\s*params\[',
  48|      "CRITICAL", 0.95),
  49| 
  50|     # --- Command Injection ---
  51|     ("command_injection_system",
  52|      r'(?i)(?:system|exec|spawn)\s*\(\s*[^)]*params\[',
  53|      "CRITICAL", 0.95),
  54|     ("command_injection_backtick",
  55|      r'`[^`]*\#\{[^\}]*params\[[^\}]*\}[^`]*`',
  56|      "CRITICAL", 0.90),
  57|     ("command_injection_io",
  58|      r'(?i)IO\.popen\s*\(\s*[^)]*params\[',
  59|      "CRITICAL", 0.90),
  60| 
  61|     # --- SQL Injection ---
  62|     ("sql_injection_where",
  63|      r'(?i)\.where\s*\(\s*["\'].*\#\{',
  64|      "CRITICAL", 0.85),
  65|     ("sql_injection_find_by_sql",
  66|      r'(?i)(?:find_by_sql|execute|select_all|select_rows)\s*\(\s*["\'].*\#\{',
  67|      "CRITICAL", 0.90),
  68| 
  69|     # --- Hardcoded Secrets ---
  70|     ("hardcoded_secret_key_base",
  71|      r'(?i)secret_key_base\s*[:=]\s*["\'][A-Za-z0-9]{20,}["\']',
  72|      "CRITICAL", 0.92),
  73|     ("hardcoded_password",
  74|      r'(?i)(?:password|passwd|pass|pwd)\s*[:=]\s*["\'][^"\']{3,}["\']',
  75|      "CRITICAL", 0.85),
  76|     ("hardcoded_api_key",
  77|      r'(?i)(?:api_key|API_KEY|api_secret|API_SECRET)\s*=\s*["\'][A-Za-z0-9_-]{16,}["\']',
  78|      "CRITICAL", 0.90),
  79| 
  80|     # --- Open Redirect ---
  81|     ("open_redirect",
  82|      r'(?i)redirect_to\s+params\[',
  83|      "HIGH", 0.80),
  84| 
  85|     # --- Marshal Deserialization ---
  86|     ("marshal_load",
  87|      r'(?i)Marshal\.load\s*\(\s*(?:params|request|cookies)', "CRITICAL", 0.90),
  88| 
  89|     # --- eval ---
  90|     ("eval_user_input",
  91|      r'(?i)eval\s*\(\s*params\[', "CRITICAL", 0.95),
  92| 
  93|     # --- Dangerous send ---
  94|     ("dangerous_send",
  95|      r'(?i)\.send\s*\(\s*params\[', "HIGH", 0.75),
  96| 
  97|     # --- SSRF ---
  98|     ("ssrf_open_uri",
  99|      r'(?i)(?:open|URI\.open|open-uri)\s*\(\s*params\[', "HIGH", 0.80),
 100|     ("ssrf_net_http",
 101|      r'(?i)Net::HTTP\.(?:get|post|get_response)\s*\([^)]*params\[', "HIGH", 0.80),
 102| 
 103|     # --- File Disclosure ---
 104|     ("file_disclosure_send_file",
 105|      r'(?i)send_file\s+params\[', "HIGH", 0.80),
 106| 
 107|     # --- Session ---
 108|     ("session_secret_weak",
 109|      r'(?i)Rails\.application\.config\.secret_key_base', "LOW", 0.40),
 110| 
 111|     # --- Regex DoS ---
 112|     ("regex_dos",
 113|      r'(?i)\.(?:match|match\?|=~)\s*\/.*[\+\*]{2,}.*\/', "LOW", 0.40),
 114| ]
 115| 
 116| 
 117| EXCLUDE_PATH_RE = re.compile(
 118|     r'(?:^|/)'
 119|     r'(?:tests?|fixtures?|examples?|mock|__mocks__|'
 120|     r'node_modules|vendor|\.git|venv|\.venv|'
 121|     r'\.pytest_cache|__pycache__|dist|build)'
 122|     r'(?:/|$)', re.IGNORECASE)
 123| 
 124| 
 125| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 126|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
 127|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 128|     return {
 129|         "finding_key": key, "rule_id": rule_id, "title": title,
 130|         "severity": severity, "confidence": confidence,
 131|         "file_path": file_path, "line_number": line_no,
 132|         "detail": f"{title} at line {line_no}",
 133|         "snippet": snippet,
 134|         "metadata": {"detector": "GS039", "pattern_id": rule_id.replace("GS039-", "")},
 135|     }
 136| 
 137| 
 138| def _snippet(content: str, line_no: int, window: int = 2) -> str:
 139|     lines = content.splitlines()
 140|     start = max(0, line_no - 1 - window)
 141|     end = min(len(lines), line_no + window)
 142|     return "\n".join(lines[start:end])
 143| 
 144| 
 145| class GS039RubyDetector:
 146|     rule_id = "GS039"
 147|     name = "Ruby Vulnerability Detection"
 148|     requires_llm = False
 149| 
 150|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
 151|         findings: list[dict[str, Any]] = []
 152|         if not content or EXCLUDE_PATH_RE.search(file_path):
 153|             return findings
 154|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 155|         if ext != '.rb':
 156|             return findings
 157|         hits = 0
 158|         for pattern_id, regex, severity, base_conf in RUBY_RULES:
 159|             for match in re.finditer(regex, content, re.MULTILINE):
 160|                 line_no = content[:match.start()].count("\n") + 1
 161|                 findings.append(_finding(f"GS039-{pattern_id}", severity,
 162|                     f"Ruby security: {pattern_id}",
 163|                     file_path, line_no, _snippet(content, line_no), base_conf))
 164|                 hits += 1
 165|         # Individual Ruby rules above carry exact locations; no count-derived
 166|         # CRITICAL aggregate.
 167|         return findings
 168| 
 169| 
 170| RULE_ID = "GS039"
 171| ECHELON = 1
 172| NOISE_TIER = "sensitive"
 173| description = "GS039: Ruby Vulnerability Detection — YAML RCE, mass assignment, SSTI, SQLi, Marshal"
 174| 
 175| 
 176| def detect(ctx) -> list[dict]:
 177|     det = GS039RubyDetector()
 178|     findings = []
 179|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 180|     for fp in files:
 181|         if not fp.is_file() or fp.suffix != '.rb': continue
 182|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 183|         if EXCLUDE_PATH_RE.search(rel): continue
 184|         try:
 185|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 186|         except Exception: continue
 187|         findings.extend(det.detect(rel, content))
 188|     return findings
```

---

### GS040 — `gs040_pii_disclosure.py` (echelon 1, noise_tier `normal`, 418 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| # Copyright (c) 2026 Алексей Поляков
   4| # Licensed under Apache License 2.0 — see LICENSE
   5| """
   6| GS040 — PII & Information Disclosure Detector.
   7| 
   8| Static analogue of OWASP ZAP passive scan rules adapted to source code:
   9|   - PiiScanRule                              → hardcoded email addresses (PII)
  10|   - InformationDisclosureSuspiciousCommentsScanRule → secrets left in comments
  11|   - XDebugTokenScanRule / debug artifacts    → XDEBUG_*, adminer.php, phpinfo()
  12|   - InfoPrivateAddressDisclosureScanRule     → private IPs in config files
  13| 
  14| Precision-first design (mirroring GS001's IBAN mod-97 validation): every
  15| pattern carries an exclusion/validation gate, and whole categories of files
  16| that can never be a real disclosure are skipped up front:
  17| 
  18|   - benchmark / test / fixture / example / vendor / node_modules trees
  19|   - documentation (.md/.rst/.txt/.adoc) and README/CHANGELOG/LICENSE/...
  20|   - package metadata (pyproject.toml, package.json, Cargo.toml, ...) where
  21|     author/maintainer emails are legitimate public metadata, not PII
  22| 
  23| CWEs (per-pattern, in metadata):
  24|   - pii_email         → CWE-359 (Exposure of Private Personal Information)
  25|   - suspicious_comment → CWE-540 (Sensitive info in source code)
  26|   - debug_token       → CWE-489 (Active Debug Code)
  27|   - private_ip_config → CWE-200 (Exposure of Sensitive Information)
  28|   - pii_in_log        → CWE-532 (Insertion of Sensitive Information into Log)
  29|   - pii_to_third_party → CWE-359 (Exposure of Private Personal Information)
  30| 
  31| The two data-flow patterns (pii_in_log, pii_to_third_party) are the Bearer-
  32| inspired extension: instead of only flagging a PII literal, they flag a
  33| validated hardcoded PII literal *flowing into a sink* — a logging call or an
  34| external HTTP request. This mirrors Bearer's sensitive-data-flow rules
  35| (python_lang_logger / third_parties_*) in a precision-first, single-pass
  36| regex form (hardcoded literals only; taint across assignments is out of scope
  37| for this detector and belongs to the AST dataflow engine).
  38| """
  39| 
  40| from __future__ import annotations
  41| 
  42| import re
  43| import hashlib
  44| from typing import Any
  45| 
  46| 
  47| # ── Patterns ─────────────────────────────────────────────────────────────────
  48| 
  49| # Strict RFC-ish email, negative-lookbehind so it never matches inside a longer
  50| # token (e.g. a URL userinfo or a filename). Capture group 1 = full address.
  51| _EMAIL_RE = re.compile(
  52|     r'(?<![\w.%+-])'
  53|     r'([A-Za-z0-9._%+-]+@'
  54|     r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
  55|     r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)'
  56| )
  57| 
  58| # Domains that are placeholders / test / disposable — never real PII.
  59| _EMAIL_DOMAIN_BLOCK = frozenset({
  60|     "example.com", "example.org", "example.net", "example.io", "example.co",
  61|     "example.test", "test.com", "test.org", "test.net", "test.io",
  62|     "localhost", "local", "invalid", "localhost.localdomain",
  63|     "yourdomain.com", "your-domain.com", "domain.com", "mydomain.com",
  64|     "email.com", "mail.com", "site.com", "website.com",
  65|     "foo.com", "bar.com", "foo.org", "bar.org", "acme.com", "acme.org",
  66|     "mailinator.com", "yopmail.com", "tempmail.com", "10minutemail.com",
  67|     "guerrillamail.com", "dispostable.com", "fakemail.com",
  68|     "example.local", "example.dev", "example.me", "sample.com",
  69|     "ex.com", "example.co.uk", "example.test", "test.example.com",
  70| })
  71| 
  72| # Non-PII local-parts (role accounts that are never a person's address).
  73| _EMAIL_LOCAL_BLOCK = frozenset({
  74|     "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply",
  75|     "support", "info", "contact", "help", "sales", "admin", "test",
  76|     "user", "dev", "devnull", "null", "root", "postmaster", "webmaster",
  77|     "abuse", "security", "privacy", "hello", "team", "office",
  78| })
  79| 
  80| # An email is only a disclosure when it sits next to a context marker
  81| # (email/contact/admin/... variable, SMTP config, etc.) OR inside a config
  82| # file. A bare email in random code is almost always a test value.
  83| # NOTE: `e-?mail` is intentionally NOT \b-bounded — snake_case identifiers
  84| # like ADMIN_EMAIL / contact_email embed it after `_`, which `\b` misses
  85| # (underscore is a word char, so there's no boundary before "email").
  86| _EMAIL_CONTEXT_RE = re.compile(
  87|     r'(?i)(?:e-?mail|smtp|mailto|notify|recipient|sender|\bcontact\b|\badmin\b)'
  88| )
  89| 
  90| # Comment markers → languages where a secret-in-comment is meaningful.
  91| _COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--", "--", ";", "%", "REM ")
  92| 
  93| # Secret keywords that make a comment suspicious when paired with a value.
  94| _SECRET_KEYWORDS = (
  95|     r"password", r"passwd", r"pwd", r"secret", r"token", r"api[_-]?key",
  96|     r"apikey", r"credential", r"access[_-]?key", r"secret[_-]?key",
  97|     r"private[_-]?key", r"auth[_-]?token", r"bearer", r"client[_-]?secret",
  98|     r"db[_-]?pass", r"passphrase",
  99| )
 100| 
 101| # Negative phrases / contexts that turn a comment into a warning or an
 102| # explanation rather than a real leftover secret.
 103| _COMMENT_NEGATIVE_RE = re.compile(
 104|     r"(?i)\b(?:do\s*not|don'?t|never|avoid|should\s*not|must\s*not|"
 105|     r"example|sample|placeholder|dummy|mock|fake|insert|change\s*me|"
 106|     r"your[_-]?(?:password|key|token)|generate|openssl|rand|"
 107|     r"enum|constant|not\s+a\s+secret|flood|reset[_-]?password)\b"
 108| )
 109| 
 110| _COMMENT_SECRET_RE = re.compile(
 111|     r'(?:#|//|/\*|\*|<!--|--|;|%)\s*'
 112|     r'(?:TODO|FIXME|HACK|XXX|NOTE|REMOVE|TEMP|DEBUG|WARNING|DEPRECATED)?'
 113|     r'[^\n]{0,40}?'
 114|     r'(?:' + r"|".join(_SECRET_KEYWORDS) + r')\s*[:=]\s*'
 115|     r'[\'"]?([^\s\'"]{4,})',
 116|     re.IGNORECASE,
 117| )
 118| # Enum / error constants like TOKEN = "RESET_PASSWORD_BAD_TOKEN" are not
 119| # secrets (same heuristic GS001 uses).
 120| _CONSTANT_VALUE_RE = re.compile(r'^[A-Z][A-Z0-9_]{3,}$')
 121| # Placeholder / template values are not secrets either: ${ENV_VAR}, $VAR,
 122| # <token>, {{ .Values.x }}, %PLACEHOLDER%.
 123| _PLACEHOLDER_VALUE_RE = re.compile(r'^[\$<{%%]')
 124| 
 125| # XDEBUG session/profile/config tokens + leftover debug artifacts.
 126| _DEBUG_TOKEN_RE = re.compile(
 127|     r'(?i)\b(?:XDEBUG_SESSION|XDEBUG_PROFILE|XDEBUG_CONFIG|XDEBUG_TRACE|'
 128|     r'XDEBUG_SESSION_START)'
 129|     r'(?:=|:|\s)\s*[\'"]?[^\s\'"]+'
 130| )
 131| _DEBUG_ARTIFACT_RE = re.compile(
 132|     r'(?i)\b(?:adminer(?:-\d+(?:\.\d+)*)?\.php|phpinfo\.php|'
 133|     r'phpinfo\s*\(\s*\)|webgrind|opcache-gui)\b'
 134| )
 135| 
 136| # Private IPv4 ranges (RFC 1918 + link-local). Loopback/bind-all are excluded
 137| # on purpose — 127.0.0.1 and 0.0.0.0 are never a disclosure.
 138| _PRIVATE_IP_RE = re.compile(
 139|     r'(?i)(?:host|server|ip|addr(?:ess)?|endpoint|url|'
 140|     r'db[_-]?host|redis[_-]?host|api[_-]?host|'
 141|     r'internal[_-]?(?:host|ip|url)?|gateway|proxy|bind)'
 142|     r'\s*[:=]\s*[\'"]?(?:'
 143|     r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
 144|     r'192\.168\.\d{1,3}\.\d{1,3}|'
 145|     r'172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|'
 146|     r'169\.254\.\d{1,3}\.\d{1,3}'
 147|     r')'
 148| )
 149| 
 150| # URL-form connection strings (redis://, postgres://, ...) carrying a
 151| # private IP in the authority — common in .env / docker-compose.
 152| _PRIVATE_IP_URL_RE = re.compile(
 153|     r'(?i)\b(?:redis|postgres(?:ql)?|mysql|mariadb|mongodb|amqp|rabbitmq|'
 154|     r'http|https|ftp|smtp|ldap|elasticsearch|kafka|memcached)'
 155|     r'://(?:[^@\s/]*@)?'
 156|     r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
 157|     r'192\.168\.\d{1,3}\.\d{1,3}|'
 158|     r'172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|'
 159|     r'169\.254\.\d{1,3}\.\d{1,3})'
 160| )
 161| 
 162| # ── PII data-flow (hardcoded PII flowing into a sink) ──────────────────────
 163| # Logging sinks across languages. A validated hardcoded PII literal inside
 164| # one of these calls is CWE-532 (Insertion of Sensitive Information into Log).
 165| _LOG_SINK_RE = re.compile(
 166|     r'(?i)(?:'
 167|     r'\b(?:logger|logging|log|LOGGER|console)\s*\.\s*'
 168|     r'(?:info|debug|error|warn|warning|fatal|critical|exception|trace|log)\s*\(|'
 169|     r'\b(?:System\.out\.println|System\.err\.println|'
 170|     r'fmt\.Print(?:f|ln)?|log\.Print(?:f|ln)?|slog\.[A-Za-z]+|'
 171|     r'error_log|Log::(?:info|debug|error|warning)|Rails\.logger\.[a-z_]+)\s*\('
 172|     r')'
 173| )
 174| 
 175| # HTTP sinks — a hardcoded PII literal sent to an external party (CWE-359).
 176| _HTTP_SINK_RE = re.compile(
 177|     r'(?i)(?:'
 178|     r'\b(?:requests|httpx|aiohttp|urllib\.request|urllib)\s*\.\s*'
 179|     r'(?:get|post|put|patch|delete|request|urlopen)\s*\(|'
 180|     r'\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\.ajax)\s*\(|'
 181|     r'\b(?:http\.Client|client\.(?:get|post|put|delete)|curl_exec)\s*\('
 182|     r')'
 183| )
 184| 
 185| # Credit-card PAN — 13-19 digits, Luhn-gated, plus a card-context keyword.
 186| _CC_RE = re.compile(r'(?<!\d)(?:[0-9][ -]?){13,19}(?!\d)')
 187| _CC_CONTEXT_RE = re.compile(
 188|     r'(?i)(?:credit[_-]?card|card[_-]?number|cc[_-]?num|\bcard\b|'
 189|     r'\bpan\b|cvv|cvc|cardnum)'
 190| )
 191| 
 192| # US SSN — XXX-XX-XXXX, gated by a context keyword.
 193| _SSN_RE = re.compile(r'(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)')
 194| _SSN_CONTEXT_RE = re.compile(r'(?i)(?:ssn|social[_-]?security|tax[_-]?id)')
 195| 
 196| # Config files where a private IP is a real disclosure (not app code where
 197| # service mesh / local networking makes them legitimate).
 198| _CONFIG_EXTS = frozenset({
 199|     ".env", ".yaml", ".yml", ".json", ".conf", ".toml", ".ini",
 200|     ".properties", ".cfg", ".cnf", ".config",
 201| })
 202| 
 203| # Package metadata files — author/maintainer emails are legitimate public
 204| # metadata here, never a PII disclosure.
 205| _METADATA_NAMES = frozenset({
 206|     "pyproject.toml", "setup.py", "setup.cfg", "package.json",
 207|     "cargo.toml", "go.mod", "composer.json", "gemfile", "pom.xml",
 208|     "build.gradle", "requirements.txt", "manifest.in", "pkginfo",
 209| })
 210| 
 211| _EXCLUDE_PATH_RE = re.compile(
 212|     r'(?:^|/)'
 213|     r'(?:benchmark|tests?|fixtures?|examples?|mock|__mocks__|'
 214|     r'node_modules|vendor|\.git|venv|\.venv|'
 215|     r'\.pytest_cache|__pycache__|dist|build|docs?)'
 216|     r'(?:/|$)', re.IGNORECASE)
 217| 
 218| _DOC_NAMES_PREFIX = (
 219|     "readme", "changelog", "license", "contributing", "code_of_conduct",
 220|     "code-of-conduct", "authors", "notice", "history", "security", "support",
 221| )
 222| _DOC_EXTS = (".md", ".rst", ".txt", ".adoc", ".markdown", ".textile")
 223| 
 224| 
 225| def _excluded(file_path: str) -> bool:
 226|     """True if the file can never be a real disclosure (bench/deps/docs/meta)."""
 227|     if _EXCLUDE_PATH_RE.search(file_path):
 228|         return True
 229|     # Build/dist artifacts and package metadata: *.egg-info, SBOM exports.
 230|     if ".egg-info" in file_path or file_path.endswith((".cdx.json", ".spdx.json")):
 231|         return True
 232|     name = file_path.rsplit("/", 1)[-1].lower()
 233|     if name.startswith(_DOC_NAMES_PREFIX) or name.startswith("sbom"):
 234|         return True
 235|     if name.endswith(_DOC_EXTS):
 236|         return True
 237|     if name in _METADATA_NAMES or name == "pkg-info":
 238|         return True
 239|     return False
 240| 
 241| 
 242| # ── Helpers ──────────────────────────────────────────────────────────────
 243| 
 244| def _finding(rule_id: str, severity: str, title: str, file_path: str,
 245|              line_no: int, snippet: str, confidence: float,
 246|              cwe: str = "") -> dict[str, Any]:
 247|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
 248|     meta: dict[str, Any] = {"detector": "GS040",
 249|                             "pattern_id": rule_id.replace("GS040-", "")}
 250|     if cwe:
 251|         meta["cwe"] = cwe
 252|     return {
 253|         "finding_key": key, "rule_id": rule_id, "title": title,
 254|         "severity": severity, "category": severity, "confidence": confidence,
 255|         "file_path": file_path, "line_number": line_no,
 256|         "detail": f"{title} at line {line_no}",
 257|         "snippet": snippet,
 258|         "metadata": meta,
 259|     }
 260| 
 261| 
 262| def _snippet(content: str, line_no: int, window: int = 1) -> str:
 263|     lines = content.splitlines()
 264|     start = max(0, line_no - 1 - window)
 265|     end = min(len(lines), line_no + window)
 266|     return "\n".join(lines[start:end])
 267| 
 268| 
 269| def _valid_email(email: str) -> bool:
 270|     local, _, domain = email.partition("@")
 271|     dom = domain.lower().rstrip(".")
 272|     if dom in _EMAIL_DOMAIN_BLOCK:
 273|         return False
 274|     if local.lower() in _EMAIL_LOCAL_BLOCK:
 275|         return False
 276|     if "." not in domain:  # bare hostname, not an address
 277|         return False
 278|     return True
 279| 
 280| 
 281| def _luhn_valid(num: str) -> bool:
 282|     """Luhn checksum for a candidate PAN (13-19 digits)."""
 283|     digits = [int(c) for c in num if c.isdigit()]
 284|     if len(digits) < 13 or len(digits) > 19:
 285|         return False
 286|     total = 0
 287|     for i, d in enumerate(reversed(digits)):
 288|         if i % 2 == 1:
 289|             d *= 2
 290|             if d > 9:
 291|                 d -= 9
 292|         total += d
 293|     return total > 0 and total % 10 == 0
 294| 
 295| 
 296| def _has_pii_literal(line: str) -> bool:
 297|     """True when the line carries a validated hardcoded PII literal."""
 298|     for m in _EMAIL_RE.finditer(line):
 299|         if _valid_email(m.group(1)):
 300|             return True
 301|     for m in _CC_RE.finditer(line):
 302|         if _luhn_valid(m.group(0)) and _CC_CONTEXT_RE.search(line):
 303|             return True
 304|     if _SSN_RE.search(line) and _SSN_CONTEXT_RE.search(line):
 305|         return True
 306|     return False
 307| 
 308| 
 309| # ── Detector ─────────────────────────────────────────────────────────────
 310| 
 311| class GS040PiiDisclosureDetector:
 312|     rule_id = "GS040"
 313|     name = "PII & Information Disclosure Detection"
 314|     requires_llm = False
 315| 
 316|     def detect(self, file_path: str, content: str,
 317|                language: str = "auto") -> list[dict[str, Any]]:
 318|         findings: list[dict[str, Any]] = []
 319|         if not content or _excluded(file_path):
 320|             return findings
 321| 
 322|         ext = file_path[file_path.rfind('.'):].lower() if '.' in file_path else ''
 323|         lines = content.splitlines()
 324|         is_config = ext in _CONFIG_EXTS
 325| 
 326|         for idx, raw in enumerate(lines):
 327|             line_no = idx + 1
 328|             line = raw.strip()
 329| 
 330|             # 1) PII email — precision gate: context marker OR config file.
 331|             for m in _EMAIL_RE.finditer(line):
 332|                 email = m.group(1)
 333|                 if not _valid_email(email):
 334|                     continue
 335|                 if is_config or _EMAIL_CONTEXT_RE.search(line):
 336|                     findings.append(_finding(
 337|                         "GS040-pii_email", "LOW",
 338|                         "PII email address hardcoded in source",
 339|                         file_path, line_no, _snippet(content, line_no),
 340|                         0.70, "CWE-359"))
 341|                     break  # one finding per line
 342| 
 343|             # 2) Secret left in a comment.
 344|             if line and (line.startswith(_COMMENT_PREFIXES)
 345|                          or line.startswith("/*") or line.startswith("<!--")):
 346|                 m = _COMMENT_SECRET_RE.search(raw)
 347|                 if m and not _COMMENT_NEGATIVE_RE.search(raw):
 348|                     val = m.group(1)
 349|                     if not _CONSTANT_VALUE_RE.match(val) \
 350|                             and not _PLACEHOLDER_VALUE_RE.match(val):
 351|                         findings.append(_finding(
 352|                             "GS040-suspicious_comment", "MEDIUM",
 353|                             "Sensitive value left in a comment",
 354|                             file_path, line_no, _snippet(content, line_no),
 355|                             0.80, "CWE-540"))
 356| 
 357|             # 3) Debug token / leftover debug artifact.
 358|             if _DEBUG_TOKEN_RE.search(line) or _DEBUG_ARTIFACT_RE.search(line):
 359|                 findings.append(_finding(
 360|                     "GS040-debug_token", "LOW",
 361|                     "Debug token or debug artifact left in source",
 362|                     file_path, line_no, _snippet(content, line_no),
 363|                     0.75, "CWE-489"))
 364| 
 365|             # 4) Private IP in a config file (disclosure of internal topology).
 366|             if is_config and (_PRIVATE_IP_RE.search(line)
 367|                               or _PRIVATE_IP_URL_RE.search(line)):
 368|                 findings.append(_finding(
 369|                     "GS040-private_ip_config", "LOW",
 370|                     "Private/internal IP address hardcoded in config",
 371|                     file_path, line_no, _snippet(content, line_no),
 372|                     0.65, "CWE-200"))
 373| 
 374|             # 5) Hardcoded PII flowing into a logging sink (CWE-532).
 375|             if _LOG_SINK_RE.search(line) and _has_pii_literal(line):
 376|                 findings.append(_finding(
 377|                     "GS040-pii_in_log", "MEDIUM",
 378|                     "Hardcoded PII value passed to a logging call",
 379|                     file_path, line_no, _snippet(content, line_no),
 380|                     0.75, "CWE-532"))
 381| 
 382|             # 6) Hardcoded PII transmitted to a third-party HTTP endpoint
 383|             #    (CWE-359).
 384|             elif _HTTP_SINK_RE.search(line) and _has_pii_literal(line):
 385|                 findings.append(_finding(
 386|                     "GS040-pii_to_third_party", "MEDIUM",
 387|                     "Hardcoded PII value sent to a third-party HTTP endpoint",
 388|                     file_path, line_no, _snippet(content, line_no),
 389|                     0.70, "CWE-359"))
 390| 
 391|         return findings
 392| 
 393| 
 394| # ── Registry bridge ──────────────────────────────────────────────────────
 395| 
 396| RULE_ID = "GS040"
 397| ECHELON = 1
 398| NOISE_TIER = "normal"
 399| description = ("GS040: PII & Information Disclosure — hardcoded emails, "
 400|                "secrets in comments, debug tokens, private IPs in config")
 401| 
 402| 
 403| def detect(ctx) -> list[dict]:
 404|     det = GS040PiiDisclosureDetector()
 405|     findings: list[dict] = []
 406|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 407|     for fp in files:
 408|         if not fp.is_file():
 409|             continue
 410|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 411|         if _excluded(rel):
 412|             continue
 413|         try:
 414|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 415|         except Exception:
 416|             continue
 417|         findings.extend(det.detect(rel, content))
 418|     return findings
```

---

### GS041 — `gs041_crypto_secrets.py` (echelon 2, noise_tier `sensitive`, 316 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS041 — Crypto secrets detector.
   7| 
   8| Detects leaked Web3/cryptocurrency credentials in source code:
   9|   - EVM private keys (0x-prefixed and bare 64-hex in key-assignment context)
  10|   - BIP39 mnemonic seed phrases (12/24 words, checksum-validated)
  11|   - Bitcoin WIF (base58check-validated)
  12|   - Exchange API keys (Binance/Coinbase/OKX/Kraken/Bybit)
  13|   - Hardhat / Foundry config private keys and mnemonics
  14| 
  15| No secret value is ever stored or displayed — only the fact of detection.
  16| Values are validated (checksum / entropy / known-dev-key exclusion) to keep
  17| the false-positive rate near zero.
  18| """
  19| 
  20| from __future__ import annotations
  21| 
  22| import hashlib
  23| import re
  24| from pathlib import Path
  25| 
  26| from . import AuditContext, Finding
  27| 
  28| RULE_ID = "GS041"
  29| ECHELON = 2
  30| NOISE_TIER = "sensitive"
  31| description = "Crypto secrets — EVM private keys, BIP39 mnemonics, WIF, exchange API keys"
  32| 
  33| _BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
  34| _B58_INDEX = {c: i for i, c in enumerate(_BASE58_ALPHABET)}
  35| 
  36| # Well-known dev/test private keys (Hardhat/Anvil/Ganache defaults). These are
  37| # public by design and appear in every scaffold — never a real leak.
  38| _KNOWN_DEV_KEYS = {
  39|     "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  40|     "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  41|     "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  42|     "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
  43|     "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
  44|     "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
  45| }
  46| 
  47| EVM_PRIVKEY_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")
  48| 
  49| # bare 64-hex key in an assignment context (privateKey = "...", secret_key: "...")
  50| BARE_HEX_KEY_RE = re.compile(
  51|     r'(?i)\b(?:private[_-]?key|privkey|secret[_-]?key|signing[_-]?key|sk)\s*[:=]\s*["\']?([0-9a-fA-F]{64})["\']?'
  52| )
  53| 
  54| # mnemonic/seed phrase declared behind a marker:  mnemonic = "abandon ability ... "
  55| MNEMONIC_MARKER_RE = re.compile(
  56|     r'(?i)\b(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase|bip39|wallet[ _-]?phrase)'
  57|     r'[a-z_ -]{0,12}\s*[:=]\s*["\']([a-z]+(?:[ \t]+[a-z]+){11,23})["\']'
  58| )
  59| 
  60| WIF_RE = re.compile(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b")
  61| 
  62| EXCHANGE_API_RES = [
  63|     # Binance / Coinbase API key or secret: 64 hex
  64|     (re.compile(r'(?i)\b(?:binance|coinbase)[a-z_ -]{0,16}\s*[:=]\s*["\']?([0-9a-fA-F]{64})["\']?'),
  65|      "exchange_api_key_64hex"),
  66|     # OKX API key/secret/passphrase: 32 hex
  67|     (re.compile(r'(?i)\b(?:okx|okex)[a-z_ -]{0,16}\s*[:=]\s*["\']?([0-9a-fA-F]{32})["\']?'),
  68|      "exchange_api_key_32hex"),
  69|     # Kraken API key: 56 base64-ish (alnum + / + =)
  70|     (re.compile(r'(?i)\b(?:kraken)[a-z_ -]{0,16}\s*[:=]\s*["\']?([A-Za-z0-9+/]{40,64}={0,2})["\']?'),
  71|      "exchange_api_key_kraken"),
  72|     # Bybit API key/secret: 18 alphanumeric (loose — value validated by entropy)
  73|     (re.compile(r'(?i)\b(?:bybit)[a-z_ -]{0,16}\s*[:=]\s*["\']?([A-Za-z0-9]{18,32})["\']?'),
  74|      "exchange_api_key_bybit"),
  75| ]
  76| 
  77| # Hardhat / Foundry config declarations (camelCase, JS/TS):  privateKey: "0x..."
  78| HARDHAT_KEY_RE = re.compile(
  79|     r'(?i)\b(?:privateKey|secretKey|deployer)\s*[:=]\s*["\'](0x[0-9a-fA-F]{64})["\']?'
  80| )
  81| 
  82| # Paths that are test/fixture material (never real credentials)
  83| _TEST_PATH_COMPONENTS = {"test", "tests", "fixtures", "fixture", "mocks", "__mocks__",
  84|                         "examples", "example", "samples", "sample", "node_modules"}
  85| 
  86| _WORDLIST: set[str] | None = None
  87| _WORD_INDEX: dict[str, int] | None = None
  88| 
  89| 
  90| def _load_wordlist() -> tuple[set[str], dict[str, int]]:
  91|     global _WORDLIST, _WORD_INDEX
  92|     if _WORDLIST is None:
  93|         data_file = Path(__file__).parent / "data" / "bip39_english.txt"
  94|         try:
  95|             words = [w.strip() for w in data_file.read_text(encoding="utf-8").splitlines()
  96|                      if w.strip()]
  97|         except OSError:
  98|             words = []
  99|         _WORDLIST = set(words)
 100|         _WORD_INDEX = {w: i for i, w in enumerate(words)}
 101|     return _WORDLIST, _WORD_INDEX
 102| 
 103| 
 104| def _hex_entropy_ok(hexstr: str) -> bool:
 105|     """Reject keys with too few distinct nibbles (0x1111..., 0x0000...)."""
 106|     h = hexstr[2:] if hexstr.startswith("0x") else hexstr
 107|     if h == "0" * len(h):
 108|         return False
 109|     return len(set(h)) >= 8
 110| 
 111| 
 112| def _valid_evm_key(hexstr: str) -> bool:
 113|     if hexstr.lower() in _KNOWN_DEV_KEYS:
 114|         return False
 115|     return _hex_entropy_ok(hexstr)
 116| 
 117| 
 118| def _base58decode(s: str) -> bytes:
 119|     n = 0
 120|     for ch in s:
 121|         if ch not in _B58_INDEX:
 122|             raise ValueError("invalid base58 char")
 123|         n = n * 58 + _B58_INDEX[ch]
 124|     out = b""
 125|     while n > 0:
 126|         n, rem = divmod(n, 256)
 127|         out = bytes([rem]) + out
 128|     n_pad = len(s) - len(s.lstrip("1"))
 129|     return b"\x00" * n_pad + out
 130| 
 131| 
 132| def _valid_wif(s: str) -> bool:
 133|     try:
 134|         raw = _base58decode(s)
 135|     except ValueError:
 136|         return False
 137|     if len(raw) not in (37, 38):  # 37 = uncompressed, 38 = compressed
 138|         return False
 139|     payload, chk = raw[:-4], raw[-4:]
 140|     if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != chk:
 141|         return False
 142|     return payload[0] == 0x80  # mainnet WIF
 143| 
 144| 
 145| def _bip39_checksum_valid(words: list[str], index: dict[str, int]) -> bool:
 146|     """Validate BIP39 checksum (last word encodes CS bits of SHA256(entropy))."""
 147|     n = len(words)
 148|     if n not in (12, 24):
 149|         return False
 150|     if not all(w in index for w in words):
 151|         return False
 152|     ent_bits = 128 if n == 12 else 256
 153|     cs_bits = n * 11 - ent_bits
 154|     bits = "".join(f"{index[w]:011b}" for w in words)
 155|     entropy_bits, checksum_bits = bits[:ent_bits], bits[ent_bits:]
 156|     entropy_bytes = bytes(int(entropy_bits[i:i + 8], 2) for i in range(0, ent_bits, 8))
 157|     digest = hashlib.sha256(entropy_bytes).digest()
 158|     expected = format(digest[0], "08b")[:cs_bits]
 159|     return checksum_bits == expected
 160| 
 161| 
 162| def _is_test_path(rel_path: str) -> bool:
 163|     p = rel_path.replace("\\", "/").lower()
 164|     parts = p.split("/")
 165|     return any(comp in _TEST_PATH_COMPONENTS for comp in parts[:-1])
 166| 
 167| 
 168| def _mk(rel_path: str, line_no: int, title: str, severity: str, secret_type: str,
 169|         fix: str) -> Finding:
 170|     return Finding(
 171|         rule_id=RULE_ID,
 172|         category=severity,
 173|         title=title,
 174|         file_path=rel_path,
 175|         line=line_no,
 176|         detail=f"<redacted:{secret_type}> at line {line_no}",
 177|         fix_suggestion=fix,
 178|         references=["CWE-798 (Hardcoded Credentials)", "SWC-135 (Unprotected Private Key)"],
 179|     )
 180| 
 181| 
 182| def detect(ctx: AuditContext) -> list[Finding]:
 183|     if RULE_ID in ctx.skipped_detectors:
 184|         return []
 185| 
 186|     wordlist, word_index = _load_wordlist()
 187|     findings: list[Finding] = []
 188| 
 189|     for fp in ctx.get_files():
 190|         rel_path = str(fp.relative_to(ctx.path))
 191|         if _is_test_path(rel_path):
 192|             continue
 193|         try:
 194|             content = ctx.read_file(fp)
 195|         except Exception:
 196|             continue
 197|         if not content:
 198|             continue
 199| 
 200|         # EVM-key findings keyed by normalized hex — one finding per physical key.
 201|         # More specific contexts are emitted first and win the dedupe.
 202|         evm_seen: dict[str, Finding] = {}
 203| 
 204|         def _emit_evm(key_hex: str, line_no: int, title: str, severity: str,
 205|                       secret_type: str, fix: str) -> None:
 206|             norm = key_hex.lower().lstrip("0x")
 207|             if norm not in evm_seen:
 208|                 evm_seen[norm] = _mk(rel_path, line_no, title, severity,
 209|                                      secret_type, fix)
 210| 
 211|         # 3. Hardhat/Foundry config private keys (camelCase — most specific)
 212|         for m in HARDHAT_KEY_RE.finditer(content):
 213|             if _valid_evm_key(m.group(1)):
 214|                 line_no = content[:m.start()].count("\n") + 1
 215|                 _emit_evm(m.group(1), line_no, "Private key in Hardhat/Foundry config",
 216|                           "HIGH", "evm_private_key",
 217|                           "Use env var (process.env.PRIVATE_KEY) or encrypted keystore.")
 218| 
 219|         # 2. bare 64-hex keys in key-assignment context (skip 0x-prefixed)
 220|         for m in BARE_HEX_KEY_RE.finditer(content):
 221|             s = m.start(1)
 222|             if s >= 2 and content[s - 2:s].lower() == "0x":
 223|                 continue
 224|             if _valid_evm_key(m.group(1)):
 225|                 line_no = content[:m.start()].count("\n") + 1
 226|                 _emit_evm(m.group(1), line_no, "Ethereum private key exposed (bare hex)",
 227|                           "CRITICAL", "evm_private_key",
 228|                           "Rotate immediately. Move key to env var or encrypted keystore; never commit.")
 229| 
 230|         # 1. EVM private keys (0x-prefixed) — generic catch-all
 231|         for m in EVM_PRIVKEY_RE.finditer(content):
 232|             if _valid_evm_key(m.group(0)):
 233|                 line_no = content[:m.start()].count("\n") + 1
 234|                 _emit_evm(m.group(0), line_no, "Ethereum private key exposed",
 235|                           "CRITICAL", "evm_private_key",
 236|                           "Rotate immediately. Move key to env var or encrypted keystore; never commit.")
 237| 
 238|         findings.extend(evm_seen.values())
 239| 
 240|         # 4. BIP39 mnemonics declared behind a marker
 241|         for m in MNEMONIC_MARKER_RE.finditer(content):
 242|             words = m.group(1).split()
 243|             if len(words) in (12, 24) and _bip39_checksum_valid(words, word_index):
 244|                 line_no = content[:m.start()].count("\n") + 1
 245|                 findings.append(_mk(
 246|                     rel_path, line_no, "BIP39 mnemonic seed phrase exposed", "CRITICAL",
 247|                     "bip39_mnemonic",
 248|                     "Rotate wallet. Store phrase in encrypted vault; never commit.",
 249|                 ))
 250| 
 251|         # 5. free-standing 24-word mnemonics (no marker) — checksum-validated
 252|         _scan_free_mnemonics(content, rel_path, wordlist, word_index, findings)
 253| 
 254|         # 6. Bitcoin WIF (base58check-validated)
 255|         for m in WIF_RE.finditer(content):
 256|             if _valid_wif(m.group(0)):
 257|                 line_no = content[:m.start()].count("\n") + 1
 258|                 findings.append(_mk(
 259|                     rel_path, line_no, "Bitcoin WIF private key exposed", "CRITICAL",
 260|                     "bitcoin_wif",
 261|                     "Rotate immediately. Never commit WIF keys; use hardware wallet.",
 262|                 ))
 263| 
 264|         # 7. exchange API keys
 265|         for pattern, stype in EXCHANGE_API_RES:
 266|             for m in pattern.finditer(content):
 267|                 value = m.group(1)
 268|                 if stype == "exchange_api_key_bybit" and len(set(value)) < 8:
 269|                     # bybit values are alnum; require reasonable distinct-char count
 270|                     continue
 271|                 line_no = content[:m.start()].count("\n") + 1
 272|                 findings.append(_mk(
 273|                     rel_path, line_no, "Exchange API key/secret exposed", "HIGH",
 274|                     stype,
 275|                     "Revoke the API key on the exchange and store it in env vars / secrets manager.",
 276|                 ))
 277| 
 278|     return findings
 279| 
 280| 
 281| def _scan_free_mnemonics(content: str, rel_path: str, wordlist: set[str],
 282|                          word_index: dict[str, int], findings: list[Finding]) -> None:
 283|     """Sliding-window scan for 24-word BIP39 phrases without a marker keyword."""
 284|     if not wordlist:
 285|         return
 286|     tokens = re.findall(r"[a-z]{3,8}", content.lower())
 287|     if len(tokens) < 24:
 288|         return
 289|     flags = [t in wordlist for t in tokens]
 290|     i = 0
 291|     n = len(tokens)
 292|     while i < n:
 293|         if not flags[i]:
 294|             i += 1
 295|             continue
 296|         j = i
 297|         while j < n and flags[j]:
 298|             j += 1
 299|         run = tokens[i:j]
 300|         run_len = j - i
 301|         if run_len >= 24:
 302|             for k in range(run_len - 23):
 303|                 window = run[k:k + 24]
 304|                 if _bip39_checksum_valid(window, word_index):
 305|                     # recover line: locate first word
 306|                     start = content.lower().find(" ".join(window))
 307|                     if start == -1:
 308|                         start = content.lower().find(window[0])
 309|                     line_no = content[:start].count("\n") + 1 if start >= 0 else 0
 310|                     findings.append(_mk(
 311|                         rel_path, line_no, "BIP39 mnemonic seed phrase exposed", "CRITICAL",
 312|                         "bip39_mnemonic",
 313|                         "Rotate wallet. Store phrase in encrypted vault; never commit.",
 314|                     ))
 315|                     break  # one finding per run is enough
 316|         i = j
```

---

### GS042 — `gs042_solidity.py` (echelon 2, noise_tier `sensitive`, 224 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS042 — Solidity SAST.
   7| 
   8| Static analysis of ``.sol`` smart-contract source for well-known
   9| vulnerability classes, mapped to the SWC registry:
  10| 
  11|   - Reentrancy via low-level ``.call{value:}`` (SWC-107)
  12|   - ``tx.origin`` authorization (SWC-115)
  13|   - ``delegatecall`` (SWC-112)
  14|   - ``selfdestruct`` without access control (SWC-106)
  15|   - ``unchecked`` arithmetic blocks (SWC-101)
  16|   - unchecked ``.send()`` return value (SWC-104)
  17|   - direct DEX price reads — oracle manipulation (CWE-841)
  18| 
  19| All matches are filtered through a Solidity-aware lexical mask so comments
  20| (``//``, ``/* */``, NatSpec) and string literals never produce findings.
  21| The mask helper is reused by GS043 (honeypot).
  22| """
  23| 
  24| from __future__ import annotations
  25| 
  26| import re
  27| from pathlib import Path
  28| 
  29| from . import AuditContext, Finding
  30| 
  31| RULE_ID = "GS042"
  32| ECHELON = 2
  33| NOISE_TIER = "sensitive"
  34| description = (
  35|     "Solidity SAST — reentrancy, tx.origin, delegatecall, selfdestruct, "
  36|     "unchecked arithmetic, unchecked call return, oracle manipulation"
  37| )
  38| 
  39| _EXTS = (".sol",)
  40| 
  41| # ── Lexical mask (shared with GS043) ────────────────────────────────────────
  42| 
  43| 
  44| def solidity_code_mask(content: str) -> list[bool]:
  45|     """Per-character mask: True where real code, False in comments/strings."""
  46|     n = len(content)
  47|     mask = [True] * n
  48|     i = 0
  49|     while i < n:
  50|         c = content[i]
  51|         if content.startswith("//", i):
  52|             j = content.find("\n", i)
  53|             end = n if j == -1 else j
  54|             for k in range(i, end):
  55|                 mask[k] = False
  56|             i = end
  57|             continue
  58|         if content.startswith("/*", i):
  59|             j = content.find("*/", i + 2)
  60|             end = n if j == -1 else j + 2
  61|             for k in range(i, end):
  62|                 mask[k] = False
  63|             i = end
  64|             continue
  65|         if c in ('"', "'"):
  66|             j = i + 1
  67|             while j < n:
  68|                 if content[j] == "\\":
  69|                     j += 2
  70|                     continue
  71|                 if content[j] == c:
  72|                     j += 1
  73|                     break
  74|                 j += 1
  75|             end = min(j, n)
  76|             for k in range(i, end):
  77|                 mask[k] = False
  78|             i = end
  79|             continue
  80|         i += 1
  81|     return mask
  82| 
  83| 
  84| # ── Rules ───────────────────────────────────────────────────────────────────
  85| 
  86| REENTRANCY_RE = re.compile(r"\.call\s*\{[^}]*\bvalue\s*:|\.call\.value\s*\(")
  87| TX_ORIGIN_RE = re.compile(r"\btx\.origin\b")
  88| DELEGATECALL_RE = re.compile(r"\.delegatecall\s*\(")
  89| SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
  90| UNCHECKED_RE = re.compile(r"\bunchecked\s*\{")
  91| SEND_UNCHECKED_RE = re.compile(r"\.send\s*\(")
  92| ORACLE_RE = re.compile(
  93|     r"\b(?:getReserves|getAmountsOut|getAmountsIn|slot0)\s*\("
  94| )
  95| 
  96| # Access-control signals looked up in the window above a selfdestruct call.
  97| _GUARD_RE = re.compile(
  98|     r"(?i)(?:onlyOwner|onlyRole|onlyAdmin|onlyAuthorized|onlyVault|onlyGovernance|"
  99|     r"isOwner|isAdmin|isAuthorized|"
 100|     r"require\s*\(\s*(?:_\s*)?msg\.sender|"
 101|     r"assert\s*\(\s*(?:_\s*)?msg\.sender|"
 102|     r"\bif\s*\(\s*(?:_\s*)?msg\.sender)"
 103| )
 104| 
 105| _GUARD_WINDOW = 50
 106| 
 107| 
 108| def _mk(rel_path: str, line_no: int, title: str, severity: str, detail: str,
 109|         fix: str, refs: list[str]) -> Finding:
 110|     return Finding(
 111|         rule_id=RULE_ID,
 112|         category=severity,
 113|         title=title,
 114|         file_path=rel_path,
 115|         line=line_no,
 116|         detail=detail,
 117|         fix_suggestion=fix,
 118|         references=refs,
 119|     )
 120| 
 121| 
 122| def detect(ctx: AuditContext) -> list[Finding]:
 123|     if RULE_ID in ctx.skipped_detectors:
 124|         return []
 125| 
 126|     findings: list[Finding] = []
 127| 
 128|     for fp in ctx.get_files(extensions=_EXTS):
 129|         if ctx.is_test_file(fp):
 130|             continue
 131|         try:
 132|             content = ctx.read_file(fp)
 133|         except Exception:
 134|             continue
 135|         if not content:
 136|             continue
 137|         rel = str(fp.relative_to(ctx.path))
 138|         mask = solidity_code_mask(content)
 139|         lines = content.split("\n")
 140| 
 141|         def _line_no(pos: int) -> int:
 142|             return content[:pos].count("\n") + 1
 143| 
 144|         def _emit(m: re.Match, title: str, severity: str, detail: str,
 145|                   fix: str, refs: list[str]) -> None:
 146|             if not mask[m.start()]:
 147|                 return
 148|             findings.append(_mk(rel, _line_no(m.start()), title, severity,
 149|                                 detail, fix, refs))
 150| 
 151|         # 1. reentrancy via low-level .call{value:} (SWC-107)
 152|         for m in REENTRANCY_RE.finditer(content):
 153|             _emit(m, "Reentrancy via low-level external call", "HIGH",
 154|                   "low-level .call forwards all remaining gas and re-enters the "
 155|                   "contract before state is settled",
 156|                   "Apply checks-effects-interactions, or use OpenZeppelin "
 157|                   "ReentrancyGuard.",
 158|                   ["SWC-107 (Reentrancy)", "CWE-841"])
 159| 
 160|         # 2. tx.origin authorization (SWC-115)
 161|         for m in TX_ORIGIN_RE.finditer(content):
 162|             _emit(m, "tx.origin used for authorization", "HIGH",
 163|                   "tx.origin can be phished (an attacker contract makes the victim "
 164|                   "EOA call a malicious contract that then calls this one)",
 165|                   "Use msg.sender instead of tx.origin for authentication.",
 166|                   ["SWC-115 (Authorization through tx.origin)", "CWE-477"])
 167| 
 168|         # 3. delegatecall (SWC-112)
 169|         for m in DELEGATECALL_RE.finditer(content):
 170|             _emit(m, "delegatecall to external address", "HIGH",
 171|                   "delegatecall executes target code in this contract's storage "
 172|                   "context — a malicious/user-controlled target can hijack storage",
 173|                   "Only delegatecall to trusted, immutable addresses; never let "
 174|                   "the target be user-supplied.",
 175|                   ["SWC-112 (Delegatecall to Untrusted Callee)", "CWE-829"])
 176| 
 177|         # 4. selfdestruct without access control (SWC-106)
 178|         for m in SELFDESTRUCT_RE.finditer(content):
 179|             if not mask[m.start()]:
 180|                 continue
 181|             line_no = _line_no(m.start())
 182|             line_idx = line_no - 1
 183|             lo = max(0, line_idx - _GUARD_WINDOW)
 184|             window = "\n".join(lines[lo:line_idx + 1])
 185|             if _GUARD_RE.search(window):
 186|                 continue  # guarded — not a finding
 187|             findings.append(_mk(
 188|                 rel, line_no, "selfdestruct without access control", "HIGH",
 189|                 "selfdestruct is reachable without an owner/role check — anyone "
 190|                 "can destroy the contract and drain forced funds",
 191|                 "Guard selfdestruct behind onlyOwner / a require(msg.sender == owner) check.",
 192|                 ["SWC-106 (Unprotected SELFDESTRUCT)", "CWE-284"],
 193|             ))
 194| 
 195|         # 5. unchecked arithmetic (SWC-101)
 196|         for m in UNCHECKED_RE.finditer(content):
 197|             _emit(m, "unchecked arithmetic block", "MEDIUM",
 198|                   "unchecked block disables overflow/underflow checks — arithmetic "
 199|                   "inside can wrap silently",
 200|                   "Only use unchecked around arithmetic you have proven cannot wrap; "
 201|                   "otherwise keep checked arithmetic.",
 202|                   ["SWC-101 (Integer Overflow and Underflow)", "CWE-682"])
 203| 
 204|         # 6. unchecked .send() return (SWC-104)
 205|         for m in SEND_UNCHECKED_RE.finditer(content):
 206|             _emit(m, ".send() used (return value may be ignored)", "MEDIUM",
 207|                   ".send() forwards a fixed 2300 gas and its bool return is often "
 208|                   "ignored — a failed transfer silently does nothing",
 209|                   "Prefer .call{value:} with an explicit success check, or use "
 210|                   "address.sendValue / OpenZeppelin Address utils.",
 211|                   ["SWC-104 (Unchecked Call Return Value)", "CWE-252"])
 212| 
 213|         # 7. direct DEX price read (oracle manipulation)
 214|         for m in ORACLE_RE.finditer(content):
 215|             _emit(m, "Direct DEX price read (oracle manipulation)", "MEDIUM",
 216|                   "spot price is read straight from a DEX pair (getReserves / "
 217|                   "getAmountsOut / slot0) and can be manipulated with a flash loan",
 218|                   "Use a time-weighted average price (TWAP) or a decentralized "
 219|                   "oracle (Chainlink) instead of raw spot price.",
 220|                   ["CWE-841 (Improper Enforcement of Behavioral Workflow)",
 221|                    "SWC-123 (Requirement Violation)"],
 222|                   )
 223| 
 224|     return findings
```

---

### GS043 — `gs043_honeypot.py` (echelon 2, noise_tier `sensitive`, 180 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS043 — Honeypot / rug-pull detector.
   7| 
   8| Heuristic scan of ``.sol`` source for mechanics commonly found in
   9| honeypot tokens and rug-pull scams:
  10| 
  11|   - Owner-controlled trading enable/disable switch (buyers can never sell)
  12|   - Blacklist mechanism that blocks specific addresses from selling
  13|   - Unrestricted (unguarded) mint capability — infinite supply / rug vector
  14|   - Owner-controlled fee/tax setters without a visible cap
  15| 
  16| The Solidity lexical mask is reused from GS042 so comments/strings never fire.
  17| """
  18| 
  19| from __future__ import annotations
  20| 
  21| import re
  22| from pathlib import Path
  23| 
  24| from . import AuditContext, Finding
  25| from .gs042_solidity import solidity_code_mask
  26| 
  27| RULE_ID = "GS043"
  28| ECHELON = 2
  29| NOISE_TIER = "sensitive"
  30| description = (
  31|     "Honeypot / rug-pull — trading switch, blacklist, unrestricted mint, "
  32|     "owner-controlled fee"
  33| )
  34| 
  35| _EXTS = (".sol",)
  36| 
  37| # ── Rules ───────────────────────────────────────────────────────────────────
  38| 
  39| # Owner-controlled trading on/off switch (the definitive honeypot mechanic)
  40| _TRADING_TOGGLE_RE = re.compile(
  41|     r"(?i)\b(?:enableTrading|disableTrading|setTradingEnabled|setTradingStatus|"
  42|     r"setTradeEnabled|setTradingActive|toggleTrading|pauseTrading|resumeTrading|"
  43|     r"setTradingOpen)\s*\("
  44| )
  45| 
  46| # Blacklist that can block specific addresses from selling
  47| _BLACKLIST_RE = re.compile(
  48|     r"(?i)\b(?:blacklist|isBlacklisted|blackListed|blackList|_blacklist|"
  49|     r"_isBlacklisted|blacklistAddress|removeFromBlacklist|addToBlacklist)\b"
  50| )
  51| 
  52| # Public/external mint function (rug vector if unguarded)
  53| _MINT_FN_RE = re.compile(
  54|     r"(?i)\bfunction\s+\w*mint\w*\s*\([^)]*\)\s*(?:public|external)\b"
  55| )
  56| 
  57| # Owner-controlled fee/tax setter (can be raised toward 100% = rug)
  58| _FEE_SETTER_RE = re.compile(
  59|     r"(?i)\b(?:setFee|setFees|setTax|setTaxRate|setBuyFee|setSellFee|"
  60|     r"setBuyTax|setSellTax|setTransferTax|updateFee|updateTax|setFeeRate)\s*\("
  61| )
  62| 
  63| # Access-control guard (reused semantics from GS042)
  64| _GUARD_RE = re.compile(
  65|     r"(?i)(?:onlyOwner|onlyRole|onlyAdmin|onlyAuthorized|onlyVault|onlyGovernance|"
  66|     r"isOwner|isAdmin|isAuthorized|"
  67|     r"require\s*\(\s*(?:_\s*)?msg\.sender|"
  68|     r"assert\s*\(\s*(?:_\s*)?msg\.sender|"
  69|     r"\bif\s*\(\s*(?:_\s*)?msg\.sender)"
  70| )
  71| 
  72| _MINT_WINDOW = 50
  73| 
  74| 
  75| def _mk(rel_path: str, line_no: int, title: str, severity: str, detail: str,
  76|         fix: str, refs: list[str]) -> Finding:
  77|     return Finding(
  78|         rule_id=RULE_ID,
  79|         category=severity,
  80|         title=title,
  81|         file_path=rel_path,
  82|         line=line_no,
  83|         detail=detail,
  84|         fix_suggestion=fix,
  85|         references=refs,
  86|     )
  87| 
  88| 
  89| def detect(ctx: AuditContext) -> list[Finding]:
  90|     if RULE_ID in ctx.skipped_detectors:
  91|         return []
  92| 
  93|     findings: list[Finding] = []
  94| 
  95|     for fp in ctx.get_files(extensions=_EXTS):
  96|         if ctx.is_test_file(fp):
  97|             continue
  98|         try:
  99|             content = ctx.read_file(fp)
 100|         except Exception:
 101|             continue
 102|         if not content:
 103|             continue
 104|         rel = str(fp.relative_to(ctx.path))
 105|         mask = solidity_code_mask(content)
 106|         lines = content.split("\n")
 107|         emitted: set[str] = set()  # honeypot rules are presence-based: one per file
 108| 
 109|         def _line_no(pos: int) -> int:
 110|             return content[:pos].count("\n") + 1
 111| 
 112|         def _once(title: str) -> bool:
 113|             if title in emitted:
 114|                 return False
 115|             emitted.add(title)
 116|             return True
 117| 
 118|         # 1. trading toggle (honeypot)
 119|         for m in _TRADING_TOGGLE_RE.finditer(content):
 120|             if not mask[m.start()] or not _once("trading switch"):
 121|                 continue
 122|             findings.append(_mk(
 123|                 rel, _line_no(m.start()),
 124|                 "Owner-controlled trading switch (honeypot indicator)",
 125|                 "HIGH",
 126|                 "trading can be enabled/disabled by the owner — buyers may be "
 127|                 "unable to sell after launch",
 128|                 "Remove the trading switch, or keep trading permanently enabled.",
 129|                 ["Honeypot token scam (sell restriction)", "CWE-841"],
 130|             ))
 131| 
 132|         # 2. blacklist (honeypot)
 133|         for m in _BLACKLIST_RE.finditer(content):
 134|             if not mask[m.start()] or not _once("blacklist"):
 135|                 continue
 136|             findings.append(_mk(
 137|                 rel, _line_no(m.start()),
 138|                 "Blacklist mechanism can block selling (honeypot indicator)",
 139|                 "HIGH",
 140|                 "addresses can be blacklisted, letting the owner block holders "
 141|                 "from selling",
 142|                 "Remove the blacklist, or restrict it to documented compliance "
 143|                 "use with a clear policy.",
 144|                 ["Honeypot token scam (blacklist sell restriction)", "CWE-284"],
 145|             ))
 146| 
 147|         # 3. unrestricted mint (rug vector)
 148|         for m in _MINT_FN_RE.finditer(content):
 149|             if not mask[m.start()] or not _once("unrestricted mint"):
 150|                 continue
 151|             line_no = _line_no(m.start())
 152|             line_idx = line_no - 1
 153|             body = "\n".join(lines[line_idx:line_idx + _MINT_WINDOW])
 154|             if _GUARD_RE.search(body):
 155|                 emitted.discard("unrestricted mint")
 156|                 continue  # guarded mint — legit
 157|             findings.append(_mk(
 158|                 rel, line_no, "Unrestricted mint capability (rug vector)",
 159|                 "HIGH",
 160|                 "a public/external mint function has no access control — anyone "
 161|                 "can mint tokens and inflate/dump the supply",
 162|                 "Guard mint behind onlyOwner / a role, or enforce a hard supply cap.",
 163|                 ["CWE-284 (Improper Access Control)", "SWC-106"],
 164|             ))
 165| 
 166|         # 4. fee/tax setter (rug indicator)
 167|         for m in _FEE_SETTER_RE.finditer(content):
 168|             if not mask[m.start()] or not _once("fee setter"):
 169|                 continue
 170|             findings.append(_mk(
 171|                 rel, _line_no(m.start()),
 172|                 "Owner-controlled fee/tax setter (rug indicator)",
 173|                 "MEDIUM",
 174|                 "buy/sell fee is owner-settable with no visible upper bound — "
 175|                 "can be raised to confiscate transfers",
 176|                 "Cap the fee at a low, documented maximum and enforce it in code.",
 177|                 ["Rug pull (owner-controlled fee)", "CWE-284"],
 178|             ))
 179| 
 180|     return findings
```

---

### GS044 — `gs044_trading_bots.py` (echelon 2, noise_tier `sensitive`, 324 lines)
```
   1| # SPDX-License-Identifier: Apache-2.0
   2| # Copyright (c) 2026 Алексей Поляков
   3| # Licensed under Apache License 2.0 — see LICENSE
   4| 
   5| """
   6| GS044 — Trading bot audit.
   7| 
   8| Detects security defects in cryptocurrency trading-bot code:
   9| 
  10|   - Replay-prone request signing: hardcoded nonce, timestamp used as nonce,
  11|     recvWindow explicitly disabled.
  12|   - Unvalidated order parameters taken straight from untrusted input
  13|     (input(), sys.argv, HTTP request) without sanity checks.
  14|   - Non-atomic check-then-act races on shared position/balance state
  15|     (no lock around read-modify-write).
  16|   - Unauthenticated webhook/RPC endpoints that can place trades.
  17| 
  18| Exchange API keys are intentionally NOT handled here — GS041 already
  19| covers leaked exchange credentials, so this detector does not duplicate it.
  20| 
  21| All matches are filtered through a lexical code mask so that comments,
  22| string literals and docstrings never produce findings.
  23| """
  24| 
  25| from __future__ import annotations
  26| 
  27| import re
  28| from pathlib import Path
  29| 
  30| from . import AuditContext, Finding
  31| 
  32| RULE_ID = "GS044"
  33| ECHELON = 2
  34| NOISE_TIER = "sensitive"
  35| description = (
  36|     "Trading bot security — replay-prone signing, unvalidated orders, "
  37|     "check-then-act races, unauthenticated trading endpoints"
  38| )
  39| 
  40| # File extensions this detector inspects.
  41| _EXTS = (".py", ".js", ".jsx", ".ts", ".mjs", ".cjs")
  42| 
  43| # Trading-context keywords: a file is only inspected for signing/order defects
  44| # if it is clearly a trading bot, not e.g. an e-commerce "create_order".
  45| _TRADING_CONTEXT = (
  46|     "trading", "exchange", "ccxt", "binance", "bybit", "okx", "okex",
  47|     "coinbase", "kraken", "huobi", "gateio", "gate.io", "kucoin", "deribit",
  48|     "bitmex", "order_book", "orderbook", "ticker", "candle", "ohlcv",
  49|     "leverage", "stop_loss", "stop-loss", "take_profit", "take-profit",
  50|     "futures", "margin", "pnl", "spot trade", "cryptocurrency", "altcoin",
  51| )
  52| 
  53| # Order-placement calls (snake_case + camelCase, case-insensitive). The
  54| # trailing `\s*\(` requires an invocation, so `import place_order` or a bare
  55| # reference does not count.
  56| _ORDER_CALL_RE = re.compile(
  57|     r"(?i)\b(?:create|place|submit|execute|post)_?"
  58|     r"(?:market|limit)?_?"
  59|     r"(?:buy|sell)?_?"
  60|     r"order\w*\s*\("
  61| )
  62| 
  63| # ── Rule 1: replay-prone signing ────────────────────────────────────────────
  64| 
  65| TS_AS_NONCE_RE = re.compile(
  66|     r"(?i)\bnonce\s*[:=]\s*"
  67|     r"(?:int\s*\(\s*)?(?:time\.time\s*\(|datetime\.now\s*\(|"
  68|     r"Date\.now\s*\(|performance\.now\s*\(|gettimeofday)"
  69| )
  70| 
  71| NONCE_HARDCODED_RE = re.compile(
  72|     r"(?i)\bnonce\s*[:=]\s*[\"']?\d{1,10}[\"']?\s*(?:#.*)?$",
  73|     re.MULTILINE,
  74| )
  75| 
  76| RECVWINDOW_ZERO_RE = re.compile(r"(?i)\brecv_?[Ww]indow\s*[:=]\s*0\b")
  77| 
  78| 
  79| # ── Rule 2: unvalidated order parameters ────────────────────────────────────
  80| 
  81| _UNTRUSTED_SOURCE = (
  82|     r"input\s*\(|sys\.argv|request\.(?:args|form|json|values|get_json)|"
  83|     r"req\.(?:query|body|params)"
  84| )
  85| _UNVALIDATED_QTY_RE = re.compile(
  86|     r"(?i)\b(?:qty|quantity|amount|size|volume|price)\s*=\s*"
  87|     r"(?:float|int|Decimal|Number)\s*\(\s*(?:" + _UNTRUSTED_SOURCE + r")"
  88| )
  89| 
  90| 
  91| # ── Rule 3: check-then-act race ─────────────────────────────────────────────
  92| 
  93| _SHARED_STATE_RE = re.compile(
  94|     r"(?i)\b(?:positions|open_positions|get_position|get_positions|"
  95|     r"balance|equity|get_balance|margin_balance|available_balance|"
  96|     r"self\.position|current_position)\b"
  97| )
  98| _LOCK_RE = re.compile(
  99|     r"(?i)\b(?:threading\.)?(?:Lock|RLock|Semaphore)\s*\(|"
 100|     r"asyncio\.Lock\s*\(|"
 101|     r"with\s+self\.(?:lock|mutex)\b|"
 102|     r"\.acquire\s*\(|@synchronized"
 103| )
 104| 
 105| 
 106| # ── Rule 4: unauthenticated trading endpoint ────────────────────────────────
 107| 
 108| _ROUTE_RE = re.compile(
 109|     r"(?i)@(?:app|application|bp|blueprint|router|api|server)\.(?:route|get|post|put|delete|add_url_rule)\s*\(|"
 110|     r"\b(?:app|router|server|api)\.(?:get|post|put|delete)\s*\(\s*[\"']"
 111| )
 112| _AUTH_RE = re.compile(
 113|     r"(?i)@(?:login_required|require_?auth|auth_?required|token_?required|"
 114|     r"jwt_?required|roles_?required|permission_?required|is_authenticated)\b|"
 115|     r"Depends\s*\(\s*(?:get_current|get_user|verify|auth|require|check)|"
 116|     r"passport\.authenticate|verify_?token\s*\(|authorization\s*(?:=|in)|"
 117|     r"\bapi[_-]?key\b"
 118| )
 119| 
 120| # window (in lines) searched around an order call for route/auth/lock context
 121| _WINDOW = 40
 122| 
 123| # A line whose text up to the order-call token is a def/class/function/arrow
 124| # declaration — i.e. the token is a *definition*, not an invocation.
 125| _DEF_PREFIX_RE = re.compile(r"(?:async\s+def|def|function|class|=>)\s*$")
 126| 
 127| 
 128| def _code_mask(content: str) -> list[bool]:
 129|     """Per-character mask: True where real code, False in comments/strings."""
 130|     n = len(content)
 131|     mask = [True] * n
 132|     i = 0
 133|     while i < n:
 134|         c = content[i]
 135|         if content.startswith(('"""', "'''"), i):
 136|             q = content[i:i + 3]
 137|             j = content.find(q, i + 3)
 138|             end = n if j == -1 else j + 3
 139|             for k in range(i, end):
 140|                 mask[k] = False
 141|             i = end
 142|             continue
 143|         if c == '#':
 144|             j = content.find('\n', i)
 145|             end = n if j == -1 else j
 146|             for k in range(i, end):
 147|                 mask[k] = False
 148|             i = end
 149|             continue
 150|         if c in ('"', "'"):
 151|             j = i + 1
 152|             while j < n:
 153|                 if content[j] == '\\':
 154|                     j += 2
 155|                     continue
 156|                 if content[j] == c:
 157|                     j += 1
 158|                     break
 159|                 j += 1
 160|             end = min(j, n)
 161|             for k in range(i, end):
 162|                 mask[k] = False
 163|             i = end
 164|             continue
 165|         i += 1
 166|     return mask
 167| 
 168| 
 169| def _is_definition(content: str, m: re.Match) -> bool:
 170|     """True when the matched order-call token is a definition, not a call."""
 171|     line_start = content.rfind("\n", 0, m.start()) + 1
 172|     prefix = content[line_start:m.start()]
 173|     return bool(_DEF_PREFIX_RE.search(prefix))
 174| 
 175| 
 176| def _is_trading(content: str) -> bool:
 177|     low = content.lower()
 178|     return any(k in low for k in _TRADING_CONTEXT)
 179| 
 180| 
 181| def _mk(rel_path: str, line_no: int, title: str, severity: str, detail: str,
 182|         fix: str, refs: list[str]) -> Finding:
 183|     return Finding(
 184|         rule_id=RULE_ID,
 185|         category=severity,
 186|         title=title,
 187|         file_path=rel_path,
 188|         line=line_no,
 189|         detail=detail,
 190|         fix_suggestion=fix,
 191|         references=refs,
 192|     )
 193| 
 194| 
 195| def _window(lines: list[str], line_idx: int, before: int, after: int) -> str:
 196|     lo = max(0, line_idx - before)
 197|     hi = min(len(lines), line_idx + after)
 198|     return "\n".join(lines[lo:hi])
 199| 
 200| 
 201| def detect(ctx: AuditContext) -> list[Finding]:
 202|     if RULE_ID in ctx.skipped_detectors:
 203|         return []
 204| 
 205|     findings: list[Finding] = []
 206| 
 207|     for fp in ctx.get_files(extensions=_EXTS):
 208|         if ctx.is_test_file(fp):
 209|             continue
 210|         try:
 211|             content = ctx.read_file(fp)
 212|         except Exception:
 213|             continue
 214|         if not content:
 215|             continue
 216|         rel = str(fp.relative_to(ctx.path))
 217| 
 218|         has_order_call = _ORDER_CALL_RE.search(content) is not None
 219|         if not has_order_call and not _is_trading(content):
 220|             # neither an order call nor trading context -> not a trading bot
 221|             continue
 222| 
 223|         mask = _code_mask(content)
 224|         lines = content.split("\n")
 225| 
 226|         def _line_no(pos: int) -> int:
 227|             return content[:pos].count("\n") + 1
 228| 
 229|         def _is_code(m: re.Match) -> bool:
 230|             return mask[m.start()]
 231| 
 232|         # ── Rule 1a: timestamp used as nonce (replay) ──
 233|         for m in TS_AS_NONCE_RE.finditer(content):
 234|             if not _is_code(m):
 235|                 continue
 236|             findings.append(_mk(
 237|                 rel, _line_no(m.start()), "Timestamp used as request nonce (replayable)",
 238|                 "HIGH",
 239|                 "nonce derived from wall-clock time only; requests can be replayed "
 240|                 "within the same timestamp window",
 241|                 "Use a strictly monotonic nonce (increment a counter per request) "
 242|                 "and enable recvWindow.",
 243|                 ["CWE-294 (Authentication Bypass by Capture-replay)"],
 244|             ))
 245| 
 246|         # ── Rule 1b: hardcoded nonce (replay) ──
 247|         for m in NONCE_HARDCODED_RE.finditer(content):
 248|             if not _is_code(m):
 249|                 continue
 250|             findings.append(_mk(
 251|                 rel, _line_no(m.start()), "Hardcoded nonce (replay attack)",
 252|                 "HIGH",
 253|                 "nonce is a constant; every signed request reuses the same value",
 254|                 "Generate a fresh, monotonic nonce per request.",
 255|                 ["CWE-294 (Authentication Bypass by Capture-replay)"],
 256|             ))
 257| 
 258|         # ── Rule 1c: recvWindow disabled ──
 259|         for m in RECVWINDOW_ZERO_RE.finditer(content):
 260|             if not _is_code(m):
 261|                 continue
 262|             findings.append(_mk(
 263|                 rel, _line_no(m.start()), "recvWindow disabled (replay window open)",
 264|                 "MEDIUM",
 265|                 "recvWindow is 0, removing the server-side timestamp validity window",
 266|                 "Set a sane recvWindow (e.g. 5000 ms) so stale signed requests are rejected.",
 267|                 ["CWE-294 (Authentication Bypass by Capture-replay)"],
 268|             ))
 269| 
 270|         # ── Rule 2: unvalidated order parameters from untrusted input ──
 271|         for m in _UNVALIDATED_QTY_RE.finditer(content):
 272|             if not _is_code(m):
 273|                 continue
 274|             findings.append(_mk(
 275|                 rel, _line_no(m.start()),
 276|                 "Order size/price from unvalidated external input",
 277|                 "HIGH",
 278|                 "order quantity/price is parsed directly from untrusted input "
 279|                 "(input()/argv/HTTP) with no bounds check — a malformed value can "
 280|                 "submit a wrong-sized order",
 281|                 "Validate against min/max bounds, precision and sign before placing the order.",
 282|                 ["CWE-20 (Improper Input Validation)",
 283|                  "CWE-1284 (Improper Validation of Specified Quantity in Input)"],
 284|             ))
 285| 
 286|         if not has_order_call:
 287|             continue
 288| 
 289|         # ── Rules 3 & 4: per order-call context ──
 290|         for m in _ORDER_CALL_RE.finditer(content):
 291|             if not _is_code(m):
 292|                 continue
 293|             if _is_definition(content, m):
 294|                 continue  # interface/abstract method, not an actual order
 295|             line_no = _line_no(m.start())
 296|             line_idx = line_no - 1
 297|             w = _window(lines, line_idx, _WINDOW, 10)
 298| 
 299|             # Rule 4: unauthenticated trading endpoint
 300|             if _ROUTE_RE.search(w) and not _AUTH_RE.search(w):
 301|                 findings.append(_mk(
 302|                     rel, line_no,
 303|                     "Unauthenticated trading endpoint",
 304|                     "CRITICAL",
 305|                     "an HTTP route places orders with no authentication check — "
 306|                     "any caller can submit trades",
 307|                     "Require authentication/authorization on every order-placing endpoint.",
 308|                     ["CWE-306 (Missing Authentication for Critical Function)"],
 309|                 ))
 310| 
 311|             # Rule 3: check-then-act race on shared state
 312|             if _SHARED_STATE_RE.search(w) and not _LOCK_RE.search(w):
 313|                 findings.append(_mk(
 314|                     rel, line_no,
 315|                     "Non-atomic check-then-act on position/balance",
 316|                     "MEDIUM",
 317|                     "shared position/balance state is read and then mutated by an "
 318|                     "order call without locking — concurrent cycles can double-fill",
 319|                     "Guard read-modify-write with a lock (threading.Lock / asyncio.Lock) "
 320|                     "or use an atomic exchange-side conditional order.",
 321|                     ["CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)"],
 322|                 ))
 323| 
 324|     return findings
```

---

### GS045 — `gs045_github_actions.py` (echelon 1, noise_tier `sensitive`, 126 lines)
```
   1| #!/usr/bin/env python3
   2| # SPDX-License-Identifier: Apache-2.0
   3| """GS045 — GitHub Actions CI/CD Security Audit (v1.0).
   4| 
   5| Complements GS033 (CI/CD anti-patterns) with workflow-level checks GS033 misses:
   6|   - Missing ``permissions:`` block (least-privilege — default is write-all)
   7|   - Hardcoded secrets in ``env:`` (literal values, not ``${{ secrets.* }}``)
   8|   - ``pull_request_target`` + checkout of untrusted fork head (RCE via fork)
   9|   - ``workflow_run`` + checkout without ref pinning (runs on default branch)
  10| """
  11| from __future__ import annotations
  12| 
  13| import re
  14| import hashlib
  15| from typing import Any
  16| 
  17| # ── PATTERNS ──────────────────────────────────────────────────────────
  18| 
  19| GHA_PATTERNS: list[tuple[str, str, str, float]] = [
  20|     # pull_request_target + checkout of attacker-controlled fork head → RCE.
  21|     # Widened window (multi-job workflows), head_ref/head_sha aliases, quoted ref.
  22|     ("pr_target_checkout_head",
  23|      r'pull_request_target[\s\S]{0,1500}?ref:\s*["\']?\s*\${{?\s*github\.(?:head_ref|head_sha|event\.pull_request\.head\.(?:sha|ref))',
  24|      "CRITICAL", 0.92),
  25| 
  26|     # workflow_run + checkout of the *untrusted trigger* (head) → RCE. Only the
  27|     # dangerous ref matters — a bare checkout of one's own default branch is safe.
  28|     ("workflow_run_untrusted_checkout",
  29|      r'workflow_run[\s\S]{0,1500}?actions/checkout@[\s\S]{0,200}?ref:\s*["\']?\s*\${{?\s*github\.event\.workflow_run\.head_',
  30|      "HIGH", 0.75),
  31| 
  32|     # hardcoded secret in env — literal value, NOT a ${{ secrets.* }}/${{ env.* }}
  33|     # reference; accepts quoted and unquoted scalars and compound key names.
  34|     ("hardcoded_env_secret",
  35|      r'(?i)^\s{2,}(?:aws_access_key_id|aws_secret_access_key|db_password|github_token|private_key|password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*:\s*(?!\s*["\']?\s*\$)\s*["\']?[^"\'\n\r$]{8,}["\']?\s*$',
  36|      "HIGH", 0.80),
  37| ]
  38| 
  39| WORKFLOW_RE = re.compile(r'\.github/workflows/.*\.ya?ml$', re.IGNORECASE)
  40| # Workflow-level only: `permissions:` must sit at column 0 (job-level blocks are indented).
  41| PERMISSIONS_RE = re.compile(r'^permissions\s*:', re.MULTILINE)
  42| 
  43| 
  44| def _finding(rule_id: str, severity: str, title: str, file_path: str,
  45|              line_no: int, snippet: str, confidence: float) -> dict[str, Any]:
  46|     key = hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode()).hexdigest()[:12]
  47|     return {
  48|         "finding_key": key,
  49|         "rule_id": rule_id,
  50|         "title": title,
  51|         "severity": severity,
  52|         "category": severity,
  53|         "confidence": confidence,
  54|         "file_path": file_path,
  55|         "line_number": line_no,
  56|         "detail": f"{title} at line {line_no}",
  57|         "snippet": snippet,
  58|         "language": "yaml",
  59|         "metadata": {"detector": "GS045", "pattern_id": rule_id.replace("GS045-", "")},
  60|     }
  61| 
  62| 
  63| def _snippet(content: str, line_no: int, window: int = 2) -> str:
  64|     lines = content.splitlines()
  65|     start = max(0, line_no - 1 - window)
  66|     end = min(len(lines), line_no + window)
  67|     return "\n".join(lines[start:end])
  68| 
  69| 
  70| # ── DETECTOR ──────────────────────────────────────────────────────────
  71| 
  72| class GS045GitHubActionsDetector:
  73|     rule_id = "GS045"
  74|     name = "GitHub Actions CI/CD Security"
  75|     requires_llm = False
  76| 
  77|     def detect(self, file_path: str, content: str, language: str = "auto") -> list[dict[str, Any]]:
  78|         findings: list[dict[str, Any]] = []
  79|         if not content or not WORKFLOW_RE.search(file_path):
  80|             return findings
  81| 
  82|         # 1) least-privilege: workflow-level permissions block absent →
  83|         #    every job defaults to write-all (GITHUB_TOKEN = full scope)
  84|         if not PERMISSIONS_RE.search(content):
  85|             findings.append(_finding(
  86|                 "GS045-missing_permissions", "HIGH",
  87|                 "GitHub Actions workflow without permissions block (least-privilege)",
  88|                 file_path, 1, _snippet(content, 1), 0.75))
  89| 
  90|         # 2) pattern-based checks
  91|         for pattern_id, regex, severity, base_conf in GHA_PATTERNS:
  92|             for match in re.finditer(regex, content, re.MULTILINE | re.DOTALL):
  93|                 line_no = content[:match.start()].count("\n") + 1
  94|                 findings.append(_finding(
  95|                     f"GS045-{pattern_id}", severity,
  96|                     f"GitHub Actions: {pattern_id}",
  97|                     file_path, line_no, _snippet(content, line_no), base_conf))
  98| 
  99|         return findings
 100| 
 101| 
 102| # ── Registry bridge ───────────────────────────────────────────────────
 103| 
 104| RULE_ID = "GS045"
 105| ECHELON = 1
 106| NOISE_TIER = "sensitive"
 107| description = "GS045: GitHub Actions CI/CD Security Audit — least-privilege permissions, env secrets, PR-target RCE"
 108| 
 109| 
 110| def detect(ctx) -> list[dict]:
 111|     """Bridge function for registry compatibility."""
 112|     det = GS045GitHubActionsDetector()
 113|     findings = []
 114|     files = ctx.files if ctx.files else list(ctx.path.rglob("*"))
 115|     for fp in files:
 116|         if not fp.is_file():
 117|             continue
 118|         rel = str(fp.relative_to(ctx.path)) if ctx.path in fp.parents else str(fp)
 119|         if not WORKFLOW_RE.search(rel):
 120|             continue
 121|         try:
 122|             content = ctx.file_contents.get(str(fp), fp.read_text(errors='replace'))
 123|         except Exception:
 124|             continue
 125|         findings.extend(det.detect(rel, content))
 126|     return findings
```

---

### YAML custom rules

#### yaml_rules/ssti_injection.py
```
   1| # SSTI-001 — Server-Side Template Injection
   2| # Based on: OWASP SSTI, PortSwigger SSTI labs, pentesting cheatsheet
   3| 
   4| from ..base import RegexDetector
   5| 
   6| RULE_ID = "YAML-SSTI001"
   7| ECHELON = 2
   8| NOISE_TIER = "precise"
   9| description = (
  10|     "Server-Side Template Injection (SSTI): user input flowing into "
  11|     "template render without sanitization — can lead to RCE"
  12| )
  13| 
  14| patterns = [
  15|     # Flask/Jinja2: render_template_string with request data
  16|     [r"render_template_string\s*\(\s*(?:request\.(?:args|form|values|data|json|get_json))",
  17|      "Flask SSTI: render_template_string with user input — RCE risk"],
  18| 
  19|     # Flask/Jinja2: render_template with user-controlled template name
  20|     [r"render_template\s*\(\s*(?:request\.(?:args|form|values)\.get)",
  21|      "Flask SSTI: user-controlled template name — potential SSTI"],
  22| 
  23|     # Jinja2: direct template compilation from user input
  24|     [r"jinja2\.(?:Template|Environment)\s*\(\s*(?:request\.|user_input|input_data)",
  25|      "Jinja2 SSTI: Template/Environment from user input — RCE risk"],
  26| 
  27|     # Jinja2: env.from_string with request data
  28|     [r"\.from_string\s*\(\s*(?:request\.(?:args|form|values|data))",
  29|      "Jinja2 SSTI: from_string() with user input — RCE risk"],
  30| 
  31|     # Django: Template() with request.GET/POST
  32|     [r"Template\s*\(\s*request\.(?:GET|POST)\b",
  33|      "Django SSTI: Template() with request data — code execution risk"],
  34| 
  35|     # Generic: template rendering with string formatting of user input
  36|     [r"\.render\s*\(\s*\*\*\s*(?:request\.(?:args|form|values))",
  37|      "SSTI: .render(**request data) — template context injection"],
  38| 
  39|     # SSTI exploit payloads in code (pentest tools/debug endpoints)
  40|     [r"\{\{\s*(?:config|self\._TemplateReference__context|''\.__class__\.__mro__)",
  41|      "SSTI exploit payload: {{ config }} or MRO traversal — backdoor indicator"],
  42| 
  43|     # f-string in render_template_string (double injection)
  44|     [r"render_template_string\s*\(\s*f['\"]",
  45|      "SSTI + f-string: template rendered from Python f-string — critical"],
  46| ]
  47| 
  48| detector = RegexDetector(
  49|     rule_id=RULE_ID,
  50|     name="ssti-injection",
  51|     patterns=patterns,
  52|     severity="CRITICAL",
  53|     confidence=0.92,
  54|     languages=('python',),
  55| )
  56| 
  57| def detect(file_path, content, language="auto"):
  58|     return detector.detect(file_path, content, language)
```

#### yaml_rules/reverse_shell.py
```
   1| # Auto-generated from pentesting-cheatsheet
   2| # Rule: reverse-shell — Reverse shell one-liners in code = definitive backdoor
   3| 
   4| from ..base import RegexDetector
   5| 
   6| RULE_ID = "YAML-A7E2F001"
   7| ECHELON = 2
   8| NOISE_TIER = "precise"
   9| description = "Reverse shell one-liner detected — definitive backdoor indicator"
  10| 
  11| patterns = [
  12|     # Netcat reverse shells
  13|     [r"\bnc\s+.*-e\s+/bin/(?:sh|bash)", "nc -e /bin/sh — netcat reverse shell"],
  14|     [r"/bin/sh\s*\|\s*nc\s+", "/bin/sh | nc — piped netcat reverse shell"],
  15|     [r"mknod\s+/tmp/p\s+p\s+&&\s+nc\s+", "mknod + nc — named pipe reverse shell"],
  16|     [r"\btelnet\s+.*\|.*(/bin/sh|/bin/bash)\b", "telnet piped to shell — reverse shell"],
  17| 
  18|     # Bash TCP reverse shells
  19|     [r"bash\s+-i\s*>&\s*/dev/tcp/", "bash -i >& /dev/tcp — interactive reverse shell"],
  20|     [r"exec\s+\d+<>/dev/tcp/", "exec <> /dev/tcp — bash TCP reverse shell"],
  21|     [r"/dev/tcp/.*\b(?:sh|bash)\b", "/dev/tcp with shell — bash reverse shell"],
  22| 
  23|     # Python reverse shells
  24|     [r"pty\.spawn\s*\(\s*['\"]/bin/(?:sh|bash)['\"]", "pty.spawn('/bin/bash') — Python reverse shell"],
  25|     [r"socket\.socket.*connect.*dup2.*execve?\s*\(['\"]/bin/(?:sh|bash)", "Python socket dup2 exec — reverse shell"],
  26|     [r"subprocess\.call\s*\(\s*\[.*['\"]/bin/(?:sh|bash)['\"].*shell\s*=\s*True", "subprocess /bin/sh shell=True — reverse shell"],
  27| 
  28|     # PHP reverse shells
  29|     [r"\bexec\s*\(\s*['\"]/bin/(?:sh|bash)\b", "exec('/bin/sh') — PHP reverse shell"],
  30|     [r"\bshell_exec\s*\(\s*.*(?:nc\s+|/dev/tcp|/bin/sh)", "shell_exec with shell command — PHP reverse shell"],
  31| 
  32|     # Perl reverse shells
  33|     [r"\bperl\b.*socket.*PF_INET.*SOCK_STREAM.*exec\s*['\"]/bin/sh", "Perl socket + exec — reverse shell"],
  34| 
  35|     # Ruby reverse shells
  36|     [r"ruby\s+.*TCPSocket.*exec.*/bin/sh", "Ruby TCPSocket + exec — reverse shell"],
  37| ]
  38| 
  39| detector = RegexDetector(
  40|     rule_id=RULE_ID,
  41|     name="reverse-shell",
  42|     patterns=patterns,
  43|     severity="CRITICAL",
  44|     confidence=0.95,
  45|     languages=('python', 'javascript', 'shell', 'php', 'ruby', 'perl'),
  46| )
  47| 
  48| def detect(file_path, content, language="auto"):
  49|     return detector.detect(file_path, content, language)
```

#### yaml_rules/no_print_secrets.py
```
   1| # Auto-generated from gsc-rules/sample.yml
   2| # Rule: no-print-secrets — Printing potentially sensitive data to stdout
   3| 
   4| from ..base import RegexDetector
   5| 
   6| RULE_ID = "YAML-B39DC08C"
   7| ECHELON = 2
   8| NOISE_TIER = "custom"
   9| description = """Printing potentially sensitive data to stdout"""
  10| 
  11| patterns = [["\\bprint\\s*\\(.*(?:password|secret|token|key|api_key)", "print() with sensitive variable"], ["\\blogging\\.\\w+\\(.*(?:password|secret|token|key|api_key)", "logging sensitive data"]]
  12| 
  13| detector = RegexDetector(
  14|     rule_id=RULE_ID,
  15|     name="no-print-secrets",
  16|     patterns=patterns,
  17|     severity="HIGH",
  18|     confidence=0.75,
  19|     languages=('python',),
  20| )
  21| 
  22| def detect(file_path, content, language="auto"):
  23|     return detector.detect(file_path, content, language)
```

#### yaml_rules/no_eval_exec.py
```
   1| # Auto-generated from gsc-rules/sample.yml
   2| # Rule: no-eval-exec — Use of eval() or exec() with dynamic input can lead to code injection
   3| 
   4| from ..base import RegexDetector
   5| 
   6| RULE_ID = "YAML-36ACF0AD"
   7| ECHELON = 2
   8| NOISE_TIER = "custom"
   9| description = """Use of eval() or exec() with dynamic input can lead to code injection"""
  10| 
  11| patterns = [["\\beval\\s*\\(", "eval() call — potential code injection"], ["\\bexec\\s*\\(", "exec() call — potential code injection"], ["\\bcompile\\s*\\([^,]+,\\s*['\\\"](eval|exec|single)['\\\"]", "compile() in exec/eval mode"]]
  12| 
  13| detector = RegexDetector(
  14|     rule_id=RULE_ID,
  15|     name="no-eval-exec",
  16|     patterns=patterns,
  17|     severity="LOW",    # bare eval()/exec() without taint — duplicated by GS036/GS037 taint-guard
  18|     confidence=0.6,    # pattern-only, no taint analysis
  19|     languages=('python', 'javascript'),
  20| )
  21| 
  22| def detect(file_path, content, language="auto"):
  23|     return detector.detect(file_path, content, language)
```

#### yaml_rules/no_debug_true.py
```
   1| # Auto-generated from gsc-rules/sample.yml
   2| # Rule: no-debug-true — DEBUG=True in production Django/Flask config
   3| 
   4| from ..base import RegexDetector
   5| 
   6| RULE_ID = "YAML-ECB85AD8"
   7| ECHELON = 2
   8| NOISE_TIER = "custom"
   9| description = """DEBUG=True in production Django/Flask config"""
  10| 
  11| patterns = [["\\bDEBUG\\s*=\\s*True\\b", "DEBUG=True — should be False in production"]]
  12| 
  13| detector = RegexDetector(
  14|     rule_id=RULE_ID,
  15|     name="no-debug-true",
  16|     patterns=patterns,
  17|     severity="MEDIUM",
  18|     confidence=0.85,
  19|     languages=('python',),
  20| )
  21| 
  22| def detect(file_path, content, language="auto"):
  23|     return detector.detect(file_path, content, language)
```


---

## 5. Constraints — what you may / may not change

### MAY change
- `*_PATTERNS` / `*_RULES` lists and their regexes.
- Local helper functions (`_has_sanitizer`, `_is_placeholder`, `_mask_*`, ...).
- Add **new** local skip/downgrade filters inside `detect()`.

### MUST NOT change
- `RULE_ID`, `ECHELON`, `NOISE_TIER` (unless explicitly argued + approved).
- The `Finding` / `AuditContext` contract.
- `description` strings (cosmetic only).
- The module's public signature `detect(ctx)`.

### Recall is non-negotiable
- Before suppressing a pattern, prove the real-vulnerability cases still match.
- Downgrade (`CRITICAL`→`HIGH`/`MEDIUM`) is preferred over deletion when the
  pattern is ambiguous. Only **delete** a pattern when it has **zero TP value**
  (name-only matches, fake CVEs, aggregate markers).

### Already fixed (do NOT re-propose)
- GS037: docstring masking + aggregate `GS037-high_risk` demoted to INFO.
- GS005: removed `execute with <collection>[idx]` unpacking; skip DB migrations; `SLEEP` no longer matches `time.sleep()`.
- GS001: exclude `tests.py`/`testing.py`; `input()`/`getpass()` prompt is not a secret; removed `sqlite://`; internal dev hosts (localhost/cache/db, even `@user:pass`) → config.
- GS019: abstractmethod lookbehind (`\b` not `\s*$`); stub body (`pass`/`...`/`raise NotImplementedError`); `contrib.auth|cycle_key` (Django login rotation); test/`e2e`/`__tests__`/example path exclude.
- GS025: vendor test-secret markers (`0x0000`, `ffff-ffff`, …).
- GS016: skip provision/migrate/setup/install scripts.
- GS017: test/`e2e` path exclude; enum-member role filter (`ADMIN="admin"` — UPPER lhs only).
- GS032: skip tutorial/docs/example/readme.
- `main.py` `_pattern_search`: migration/provision exclude for the DB-pattern layer.
- DB seed `Hardcoded encryption key`: narrowed (bare `key` removed).
- DB pattern `pickle.load()`: deactivated (duplicate of GS037).
- GS001 (recall): `app.config['SECRET_KEY']` / `JWT_SECRET_KEY` covered; 0/1→1/1 (`eec5d42`).
- GS005 (recall): two-step SQLi (%-formatting + concat query building) with taint window 150 lines; 1/3→3/3 (`eec5d42`).
- GS007 (recall): `.objects.get/filter(key=request.GET/POST/COOKIES/...)`; 0/1→1/1 (`eec5d42`).
- GS017: `_is_weak_value` — long mixed-case (≥13) → not weak; KEY/mixed-case gates (`6691959`).
- GS002: config/data files (.yaml/.yml/.json/.log) → not sensitive, narrowed suffix list (`e50afca`).
- `gsc_rule_attribution`: hardcoded IP/admin-ID/CIDR → quality, not GS029 (`dd6e6a3`).
- `main.py` docstring filter: closing triple-quote in expression (`''' % request.url`) not a docstring opener (`eec5d42`).

---

## 6. ANTI-HALLUCINATION guardrails (from past agent failures)

1. **Do not invent signatures.** A past agent rewrote `load_patterns()` with a
   non-existent `cursor.execute(...)` + `ORDER BY priority`. → Only diff code
   that appears verbatim in §3.
2. **Do not invent a DB layer.** If a detector is a plain regex module (no
   `sqlite3`, no `load_patterns`, no `rule_id` column), say so — do not add one.
3. **Trace the FP to its exact pattern.** A past agent "fixed" the OWASP `chmod`
   pattern while the FP actually came from `_perm_finding()`. → For every FP you
   cite, give `file:line` and the exact pattern/loop that produced it.
4. **Check for mirrors.** Some rules live in more than one file (e.g. a regex in
   a detector AND in the DB `patterns` table). State whether the file is unique
   or list every mirror.

Additional rules:
- If you need a symbol not in §3 → `UNKNOWN:<name>` and ask. Never fabricate.
- No vague "add a filter" answers — give the exact regex and insertion point.
- Never claim a "TP" on a vulnerable benchmark project without showing the
  snippet and arguing why it is genuinely exploitable (a `HOST="localhost"`
  default or a `!= '127.0.0.1'` comparison is NOT an SSRF TP).

---

## 7. Response format

For each detector you touch, emit a block:

```
## <GS0xx> <detector-name>
Type: <suppress | downgrade | narrow-regex | delete-pattern | add-taint-check>
File: <path.py>
Pattern/loop: <the exact _PATTERNS entry or loop that produces the FP>
FP evidence: <project file:line → snippet → why not a vuln>
Before:
    <current code>
After:
    <proposed code>
Rationale: <1-2 sentences>
FP-removed: <clean-project: N → 0>
TP-impact: <vuln-project: still N/N detected — with snippet proof>
Verification: <exact scan command + expected result>
```

Rank proposals by FP volume (biggest noise first). End with a summary table:

```
| Detector | Change | FP-removed | TP-impact |
```

---

## 8. Verification commands

```bash
cd ~/gsc
# Full test suite (must stay green — 668 passed, 6 skipped)
python3 -m pytest -q

# Clean projects (FP should drop)
python3 gsc.py scan benchmark/real_world/piccolo-api --ci --json | grep -c CRITICAL
python3 gsc.py scan benchmark/real_world/cyberbro --ci --json | grep -c CRITICAL
python3 gsc.py scan benchmark/real_world/python-sdk --ci --json | grep -c CRITICAL

# Vulnerable projects (TP must NOT drop)
python3 gsc.py scan /tmp/gsc-calibration/pygoat --ci --json | grep -c CRITICAL
python3 gsc.py scan /tmp/gsc-calibration/dvpwa --ci --json | grep -c CRITICAL

# 100-project benchmark (track 0.14.2)
python3 scripts/gsc_benchmark_100.py --scan && python3 scripts/gsc_benchmark_100.py --report
```

Expected after a correct fix: clean-project CRITICAL drops toward 0 while
vuln-project CRITICAL stays ≥ its current baseline. Always report the exact
before/after numbers.
