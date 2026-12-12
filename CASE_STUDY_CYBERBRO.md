# Cyberbro XSS — First Public Case Study

> Август 2026. Первый публичный proof-of-concept GSC на реальном проекте.

## Проект

| Параметр | Значение |
|----------|----------|
| Репозиторий | stanfrbd/cyberbro |
| Звёзды | 122 ⭐ (на дату скана, 2026-08-08) |
| Языки | файлов: Python 97, HTML 86, JS 12 (на дату скана) |
| Размер | 46,677 LOC, 281 файл |
| Тип | OSINT threat intelligence platform |

## Уязвимость

| Параметр | Значение |
|----------|----------|
| CWE | CWE-79 — Cross-Site Scripting |
| Детектор | **GS020** (gs020_xss_injection) |
| Файл | `static/history.js:50` |
| Суть | `p.innerHTML = p.title.replace(...)` — XSS через поисковый highlight |
| Severity | MEDIUM (CVSS 5.4) — reflected XSS, без аутентификации |

## Фикс

| Параметр | Значение |
|----------|----------|
| Строк в патче | 9 |
| Файлов изменено | 1 (`static/history.js`) |
| Подход | экранирование входной строки + `<span>` через `textContent`, вставка через `outerHTML` (см. дифф PR #212) |
| PR | [#212](https://github.com/stanfrbd/cyberbro/pull/212) |
| Статус | ✅ Merged (2026-08-10) |

## Отзыв автора

> «Thank you so much for bringing that out! I will merge it ASAP & release new version.»
> — stanfrbd, maintainer of Cyberbro

## Метрики продажи

| Метрика | Значение |
|---------|----------|
| Время до патча | Минуты машинного времени; замеряется по логу прогона `gsc scan … --ci`, приложенному к PR |
| Время до merge | 2 дня: скан `2026-08-08`, merge `2026-08-10` — после ревью мейнтейнера |
| Стоимость ручного фикса* | ~$200 (2 ч × $100/ч) |
| Стоимость GSC-фикса | $0 для open-source (Additional Use Grant в BSL 1.1; коммерческое использование — по лицензии) |
| Другие находки в проекте | 18 находок GS020 (XSS); прочие классы в этом прогоне не подсчитаны |

\* Оценка: поиск уязвимости + ручной аудит + написание фикса + тестирование

## Публикации

- DEV.to Bug Smash: [Clear the Lineup submission](https://dev.to/alexey_polyakov_cfe2095e3/clear-the-lineup-xss-via-innerhtml-in-cyberbro-found-and-fixed-by-gsc-14mg)
- GitHub PR: [stanfrbd/cyberbro#212](https://github.com/stanfrbd/cyberbro/pull/212)
