# Contributing to Awesome AI-Cited Pages

Want your SaaS, creator tool, or utility audited for AI citation readiness?

## What We Measure (Deterministic & Public)
1. No-JS HTTP status, `<meta name="robots">`, SSR visible word count, and heading structure.
2. Visible pricing without JavaScript + JSON-LD structured data types.
3. RFC 9309 `robots.txt` allowlist across 10 major AI crawlers (`OAI-SearchBot`, `GPTBot`, `ChatGPT-User`, `PerplexityBot`, `ClaudeBot`, `Claude-SearchBot`, `Google-Extended`, `Googlebot`, `Applebot-Extended`, `CCBot`).
4. `/llms.txt` plain-text presence (SPA HTML catch-alls excluded).
5. Guessed AI-404 paths (`/pricing`, `/plans`, `/faq`, `/free`).

## How to Submit a URL
Open an issue with:
- Public URL (e.g. `https://yourdomain.com/pricing`)
- Commercial buyer query you want to be cited for (e.g. `best <category> tool without subscription`)
- Vertical category

Do **not** submit private URLs, credentials, or internal revenue screenshots. All directory rebuilds pass `scripts/build_public_directory.py` and `tests/test_anti_leak.py`.
