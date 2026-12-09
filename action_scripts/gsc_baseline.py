#!/usr/bin/env python3
"""Baseline для GSC: в отчёт и в CI-гейт идут только НОВЫЕ находки.

    gsc scan . --ci --json > gsc_report.json
    python3 scripts/gsc_baseline.py --report gsc_report.json \
        --baseline .gsc-baseline.json              # отфильтровать известное
    python3 scripts/gsc_baseline.py --report gsc_report.json \
        --baseline .gsc-baseline.json --write      # зафиксировать текущее состояние

Печатает в stdout: new=N suppressed=M total=T (T до фильтрации).

Ключ находки — rule_id + файл + заголовок. Номер строки намеренно не входит:
иначе сдвиг кода на строку вниз превращает все известные находки в «новые»
и гейт блокирует каждый коммит.

Exit-коды: 0 ок · 2 ошибка использования · 3 отчёт/baseline не прочитан.
"""
import argparse
import json
import sys
from pathlib import Path


def finding_key(f: dict) -> str:
    rule = f.get("rule_id") or f.get("rule") or "?"
    path = str(f.get("file_path") or f.get("file") or "").replace("\\", "/")
    title = (f.get("title") or f.get("pattern_title") or f.get("detail") or "").strip()
    return "|".join((rule, path, title))


def load_findings(path: str) -> list:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("findings") or []
    if not isinstance(data, list):
        raise ValueError(f"{path}: ожидался список находок")
    return [f for f in data if isinstance(f, dict)]


def load_baseline(path: str) -> set:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("keys", data.get("findings")) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError(f"{path}: ожидался список ключей или {{'keys': [...]}}")
    return {i if isinstance(i, str) else finding_key(i) for i in items}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GSC baseline: только новые находки")
    ap.add_argument("--report", required=True, help="JSON-отчёт `gsc scan --json`")
    ap.add_argument("--baseline", required=True, help="Файл принятых находок")
    ap.add_argument("--write", action="store_true",
                    help="Записать текущие находки в baseline (перезапись)")
    ap.add_argument("--out", help="Куда записать отфильтрованный отчёт "
                                  "(по умолчанию: <report>.new.json)")
    args = ap.parse_args(argv)

    try:
        findings = load_findings(args.report)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"gsc_baseline: отчёт не прочитан: {e}", file=sys.stderr)
        return 3

    if args.write:
        keys = sorted({finding_key(f) for f in findings})
        Path(args.baseline).write_text(
            json.dumps({"version": 1, "keys": keys}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        print(f"baseline записан: {args.baseline} ({len(keys)} ключей)")
        return 0

    if Path(args.baseline).exists():
        try:
            known = load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            print(f"gsc_baseline: baseline не прочитан: {e}", file=sys.stderr)
            return 3
    else:
        known = set()

    new = [f for f in findings if finding_key(f) not in known]
    out = args.out or args.report + ".new.json"
    Path(out).write_text(json.dumps(new, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    print(f"new={len(new)} suppressed={len(findings) - len(new)} total={len(findings)} out={out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())