#!/usr/bin/env python3
"""SARIF 2.1.0 из JSON-отчёта GSC — для GitHub Code Scanning.

    gsc scan . --ci --json > gsc_report.json
    python3 scripts/gsc_sarif.py --report gsc_report.json --out gsc.sarif

Зачем отдельный конвертер: флаг `gsc scan --sarif` в текущей сборке движка
SARIF не отдаёт (печатает тот же JSON), а `action.yml` при этом передаёт его
и рассчитывает на файл. Здесь SARIF строится из уже полученного отчёта —
без второго скана и без зависимости от движка.

Exit-коды: 0 ок · 2 ошибка использования · 3 отчёт не прочитан.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

SEV_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def sev_of(f: dict) -> str:
    s = str(f.get("severity") or f.get("category") or "MEDIUM").upper()
    return s if s in SEV_RANK else "MEDIUM"


def path_of(f: dict) -> str:
    p = str(f.get("file_path") or f.get("file") or "")
    p = p.replace("\\", "/")
    while p.startswith("/repo/"):
        p = p[len("/repo/"):]
    return p.lstrip("/")


def line_of(f: dict) -> int:
    try:
        return max(1, int(f.get("line_number") or f.get("line") or 1))
    except (TypeError, ValueError):
        return 1


def fingerprint(f: dict) -> str:
    raw = "|".join((str(f.get("rule_id") or ""), path_of(f),
                    str(f.get("title") or f.get("detail") or "")[:200]))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GSC → SARIF 2.1.0")
    ap.add_argument("--report", required=True, help="JSON-отчёт `gsc scan --json`")
    ap.add_argument("--out", required=True, help="Куда записать .sarif")
    args = ap.parse_args(argv)

    try:
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"gsc_sarif: отчёт не прочитан: {e}", file=sys.stderr)
        return 3
    if isinstance(data, dict):
        data = data.get("findings") or []
    if not isinstance(data, list):
        print("gsc_sarif: ожидался список находок", file=sys.stderr)
        return 3

    rules, rule_index = [], {}
    results = []
    for f in data:
        if not isinstance(f, dict):
            continue
        rule_id = str(f.get("rule_id") or f.get("rule") or "GSC")
        sev = sev_of(f)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                "defaultConfiguration": {"level": SEV_TO_LEVEL[sev]},
                "help": {"text": str(f.get("detail") or f.get("title") or "")[:2000]},
            })
        else:
            cur = rules[rule_index[rule_id]]["defaultConfiguration"]["level"]
            if SEV_RANK[sev] < SEV_RANK.get(
                    next((k for k, v in SEV_TO_LEVEL.items() if v == cur), "MEDIUM"), 2):
                rules[rule_index[rule_id]]["defaultConfiguration"]["level"] = SEV_TO_LEVEL[sev]

        region = {"startLine": line_of(f)}
        uri = path_of(f)
        physical = {"artifactLocation": {"uri": uri or "unknown"}}
        if uri:
            physical["region"] = region

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": SEV_TO_LEVEL[sev],
            "message": {"text": str(f.get("title") or rule_id) +
                                (f" — {f['detail']}" if f.get("detail") else "")},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"gscFindingKey/v1": fingerprint(f)},
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "GSC",
                "informationUri": "https://github.com/poliakarmai/gsc",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    Path(args.out).write_text(json.dumps(sarif, ensure_ascii=False, indent=2) + "\n",
                              encoding="utf-8")
    print(f"SARIF: {len(results)} находок, {len(rules)} правил → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())