# Дорожная карта MCP-сервера GSC — что осталось

> **as_of: 2026-10-26** · источник: внешнее ревью `gsc_cloud/gsc_mcp_server.py` + проверка по коду.
> Закрыто и запушено (`gsc-core`): `0d835291` (волна 1: честность покрытия, антиинъекция ref,
> confinement файла, коды ошибок, фильтр по проекту), `96684e33` (PoC в `finding_poc` → `verify_finding`
> без перескана, `verify_fix`, кэш+лок), `a08fa114` (state-каталог в образе), `429d1620`
> (`instructions`, `get_poc`, `verify_findings`, `doctor`). Полный прогон: 3818 passed, 6 skipped.
> Образ: `ghcr.io/poliakarmai/gsc-scanner:v1` @ `sha256:aa47b9a4554e…` — 10 тулов, `instructions` приходят клиенту.

---

## Волна 3 — принятие (S, 1–2 дня)

- [ ] **Prompts `gsc:review_pr` и `gsc:triage`** — кодируют порядок вызовов
      (scan_diff → partial? → get_poc → fix → verify_fix).
- [ ] **`submit_feedback(finding_key, verdict)`** — self-learning заявлен, а канала разметки из MCP нет.
- [ ] **`server.json` в официальный реестр MCP + Smithery** (one-click install),
      keywords: security, sast, secrets-detection, code-scanning, vulnerability.
- [ ] **`uvx gsc-mcp`** — тонкий лаунчер на PyPI, который делает тот же `docker run`;
      конфиг сжимается с 10 строк до двух.
- [ ] **Windows-сниппет** (`${PWD}` не работает) + вариант с `@sha256:` пиннингом образа.

## Дальше по продукту

- [ ] **`check_gate(profile)` / `score`+`grade` в ответе скана** — ответ на «пройдёт ли PR гейт»
      теми же входами, что у Action (`fail_on_critical` / `fail_on_score`).
- [x] **Детерминированные PoC прикрепляются при скане, без `confidence`** — раньше regex-only
      скан давал `pocs_persisted: 0` и `verify_finding` отвечал «no PoC attached»; теперь шаблон
      идёт первым слоем (`attach_deterministic_pocs` в `gsc_external.py`), LLM-PoC — вторым, для
      `confidence ≥ 0.80`. Плюс два бага песочницы: проба flask под bwrap (`[bwrap, run, IMAGE]`
      не работает) и `--proc` без CAP_SYS_ADMIN (`Can't mount proc` → `--ro-bind /proc /proc`).
      Живой прогон в образе: `persisted: true`, `pocs_persisted: 2`, `isolation: "bwrap"`.
- [ ] **Точность шаблонных PoC** (endpoint/param) — шаблон бьёт в `TARGET_URL` с угаданным
      параметром (`input`), поэтому `not_reproducible` на реальной уязвимости = «не попали в
      маршрут/параметр», а не «ложная находка». Нужен вывод endpoint из находки (route/AST) или
      перебор кандидатов. Ceiling отмечен в `gsc_poc_deterministic.py`.
- [ ] **Расширить покрытие шаблонов** — GS005 SQLi, GS037 path traversal пока без своих payload'ов.

## Мелкие чистки (по пути, XS)

- `_audit: _caller()` в tool-ответах — убрать из ответов, оставить в серверном логе.
- `list_findings`: нет `offset`/пагинации и фильтров по severity/status; поле `category` в выводе
  содержит severity — переименовать.
- `scan_repo`/`scan_diff` отдают `top[:20]` без ссылки «дальше через `list_findings`».
- Два разных контракта `get_finding` (`file` из БД vs `file_path` из скана) — единый сериализатор.
- `sse`-транспорт deprecated — убрать из choices.
- `verify_finding` зовёт приватный `PoFSandbox()._execute` — публичная обёртка.
- `_severity()` fallback на `category` маскирует грязь в схеме — нормализовать при записи.

## Осознанно НЕ делаем

- **Remote/hosted MCP** и **MCP sampling** — ломают позиционирование «regex-only, без LLM» и
  «код не уходит наружу». Возвращаться только при явном продуктовом решении с честной рамкой.
- **Деструктивные действия** (auto-patch / PR) остаются в CLI/human-лупе.
