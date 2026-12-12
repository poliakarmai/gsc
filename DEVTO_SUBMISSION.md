---
title: "Clear the Lineup: XSS via innerHTML in cyberbro — Found & Fixed by GSC"
tags: [bugsmash, security, xss, javascript, webdev]
---

## What I Fixed

A **Cross-Site Scripting (XSS)** vulnerability in [cyberbro](https://github.com/stanfrbd/cyberbro) (122 ⭐ at scan time, 2026-08-08), an open-source OSINT platform. The search highlight feature used `.innerHTML` with unsanitized user input, allowing reflected XSS in search results.

**Found by:** [GSC (Git Security Checker)](https://github.com/poliakarmai/gsc) — self-learning SAST scanner.

## The Bug

**File:** `static/history.js:50`

The search highlight function took user search terms and injected them directly into the DOM via `.innerHTML`:

```javascript
// ❌ VULNERABLE: user input in innerHTML
element.innerHTML = highlightSearchTerms(element.textContent, query);
```

The `highlightSearchTerms()` function wrapped matched terms in `<mark>` tags — but if the search query itself contained HTML tags or JavaScript, they'd be rendered as live HTML:

```
Search query: <img src=x onerror=alert(document.cookie)>
→ Result: DOM XSS execution in victim's browser
```

## The Fix

The merged fix escapes the query before it reaches the regexp and builds the highlight through `textContent`, so the interpolated substring can no longer carry markup:

```javascript
// ✅ MERGED (PR #212): escape the query, build the span from textContent
const escaped = searchValue.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
p.innerHTML = p.title.replace(new RegExp(escaped, 'gi'), match => {
    const span = document.createElement('span');
    span.style.backgroundColor = 'yellow';
    span.textContent = match;          // no HTML parsing of user input
    return span.outerHTML;
});
```

**PR:** [stanfrbd/cyberbro#212](https://github.com/stanfrbd/cyberbro/pull/212) — **✅ Merged**

## Impact

**Severity:** MEDIUM (CVSS 5.4) — reflected XSS, CWE-79, no-auth context. The detector rates the sink HIGH; the reported severity is MEDIUM after context review (attacker cannot trigger it without the victim interacting with the search box).
- **Vector:** Search functionality — accessible to any unauthenticated user
- **Affected versions:** all releases before PR #212 was merged (2026-08-10)
- **Exploit:** One click by victim → attacker-controlled JavaScript execution → data exfiltration of analysis results
- **Note:** Cyberbro has no authentication, so credential theft is not applicable

## Why `.innerHTML` is Dangerous

The three golden rules of DOM security:

1. **Never use `.innerHTML` with user input.** Use `.textContent` + create elements programmatically.
2. **Even `.innerHTML` with "sanitized" input is risky.** Sanitizers have bypasses (see mXSS attacks).
3. **Defense-in-depth:** Content-Security-Policy + output encoding + safe APIs.

This is OWASP Top 10 (A03:2021 — Injection) and CWE-79 (Cross-Site Scripting).

## How GSC Found It

[GSC](https://github.com/poliakarmai/gsc) (Git Security Checker) is a self-learning SAST platform that detected this with its GS020 XSS detector. The detector uses pattern-based regex matching for DOM sinks (`innerHTML`, `document.write`, `dangerouslySetInnerHTML`) and template injection patterns across 7+ languages.

```bash
gsc scan cyberbro/ --ci --json
# → GS020 HIGH: "DOM XSS: .innerHTML assignment — use .textContent instead"
```

The detector rates the bare `.innerHTML =` sink HIGH; the finding below is reported as MEDIUM (CVSS 5.4) after context review — see Impact.

GSC doesn't just find vulnerabilities — it proves them with auto-generated exploits, auto-generates verified fixes, and opens PRs. This cyberbro fix is one of [the security PRs](https://github.com/poliakarmai/gsc/blob/master/HALL_OF_FAME.md) created by GSC.

## Credits

- **Scanner:** [GSC — Git Security Checker](https://github.com/poliakarmai/gsc) by @poliakarmai
- **Repository:** [stanfrbd/cyberbro](https://github.com/stanfrbd/cyberbro)
- **Maintainer:** @stanfrbd — thank you for the quick review and merge!
