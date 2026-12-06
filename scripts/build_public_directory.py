#!/usr/bin/env python3
"""Build CitePeel's public GitHub open directory (README.md, verticals/*.md,
and Dofollow GitHub Pages docs/index.html) from leaderboard-50.json.

Architecture inspired by BizPeel's `how-profitable-startups-grow/scripts/update.mjs`:
  1. Strict allowlist schema projection (paid Ch3-Ch6 fields dropped).
  2. Structural + regex anti-leak gate (`assert_no_paid_leak`) run on BOTH
     sanitized public rows AND rendered output files before writing to disk.
  3. Row-count drop guard (`<!-- rows: N -->`, max 20% drop without --allow-drop).
  4. Structured UTM backlinks + Dofollow GitHub Pages static site.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

DEFAULT_SITE = "https://citepeel.com"
CAMPAIGN_NAME = "awesome-ai-cited-pages"
MAX_ROW_DROP = 0.20

AI_CRAWLERS = (
    "OAI-SearchBot",
    "GPTBot",
    "ChatGPT-User",
    "PerplexityBot",
    "ClaudeBot",
    "Claude-SearchBot",
    "Google-Extended",
    "Googlebot",
    "Applebot-Extended",
    "CCBot",
)

AI_404_PATHS = ("/pricing", "/plans", "/faq", "/free")

# Keys belonging to paid Ch3-Ch6 teardowns or secrets; NEVER allowed in public objects.
FORBIDDEN_PAID_KEYS = frozenset(
    {
        "ch3",
        "ch4",
        "ch5",
        "ch6",
        "chapter_3",
        "chapter_4",
        "chapter_5",
        "chapter_6",
        "chapters_3_to_6",
        "paid_chapters",
        "paid_teardown",
        "teardown_full",
        "teardown_body",
        "copy_ready_patches",
        "patch_queue",
        "patches",
        "exact_patch",
        "private_pricing_matrix",
        "pricing_matrix",
        "pricing_anchor_audit",
        "prompt_to_heading_map",
        "co_cited_ecosystem",
        "outreach_templates",
        "outreach_emails",
        "internal_notes",
        "api_key",
        "secret",
        "secret_key",
        "access_token",
        "token",
        "password",
        "cookie",
        "private_key",
    }
)


class PaidLeakError(ValueError):
    """Raised when paid Ch3-Ch6 content, private pricing matrices, or secrets leak."""


class RowGuardError(ValueError):
    """Raised when dataset is empty or shrinks unexpectedly (>20% drop)."""


# ---------------------------------------------------------------------------
# Anti-leak regex rules (calibrated for zero false positives on clean public
# technical telemetry while strictly blocking Ch3-6 teardowns, patch code,
# private pricing matrices, BizPeel-style financial leaks, and secrets).

COMMON_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Paid Ch3-Ch6 teardown markers
    ("paywall-boundary", re.compile(r"PAYWALL\s+BOUNDARY", re.IGNORECASE)),
    ("paid-chapter-ref", re.compile(r"\b(?:Chapter|Ch\.?)\s*[3-6]\b", re.IGNORECASE)),
    (
        "paid-chapter-title",
        re.compile(
            r"\b(?:Copy-Ready\s+Patch\s+Queue|Pricing\s+Anchor\s*&\s*Anti-Hallucination|"
            r"Co-Cited\s+Ecosystem|Prompt-to-Heading\s+(?:Map|Coverage)|"
            r"Outreach\s+Pitch\s+Template|Pro\s+Pass\s+Exclusive)\b",
            re.IGNORECASE,
        ),
    ),
    # Private pricing matrices / confidential financial figures
    (
        "private-pricing-matrix",
        re.compile(
            r"\b(?:private_pricing_matrix|competitor\s+pricing\s+matrix|"
            r"internal_margin|exact\s+MRR|estimated\s+monthly\s+revenue|"
            r"net\s+revenue\s+split|unit\s+economics\s+sheet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "multi-tier-price-dump",
        re.compile(
            r"\$\d{1,4}(?:\.\d{2})?\s*/\s*mo(?:nth)?\s*[|/]\s*\$\d{1,4}(?:\.\d{2})?\s*/\s*mo(?:nth)?",
            re.IGNORECASE,
        ),
    ),
    # Secret keys, tokens, private keys, credentials, emails, local paths
    (
        "private-key-block",
        re.compile(r"-----(?:BEGIN|END)\s+[A-Z0-9 ]{0,24}PRIVATE\s+KEY-----", re.IGNORECASE),
    ),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "model-or-api-key",
        re.compile(
            r"(?<![A-Za-z0-9-])(?:sk-(?:proj-|ant-(?:api\d+-)?|svcacct-)?[A-Za-z0-9_-]{15,}|"
            r"pplx-[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{19,})\b"
        ),
    ),
    (
        "payment-or-cloud-key",
        re.compile(
            r"\b(?:(?:[rs]k|pk)_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{14,}|"
            r"(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{32,}|ph[cxs]_[A-Za-z0-9]{18,})\b"
        ),
    ),
    (
        "jwt-token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{9,}\.[A-Za-z0-9_-]{9,}\b"),
    ),
    (
        "bearer-token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b"),
    ),
    (
        "inline-secret-assignment",
        re.compile(
            r"(?i)\b(?:API_KEY|CLIENT_SECRET|WEBHOOK_SECRET|AUTH_TOKEN|ACCESS_TOKEN)\s*=\s*['\"]?[A-Za-z0-9._~+/=-]{12,}"
        ),
    ),
    (
        "email-address",
        re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
    ),
    (
        "local-filesystem-path",
        re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|C:\\\\Users\\\\[A-Za-z0-9._-]+\\\\)"),
    ),
)

JSONLD_PATCH_LEAK_RULE: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "raw-jsonld-patch-leak",
        re.compile(r"<script\s+type=[\"']application/ld\+json[\"']", re.IGNORECASE),
    ),
)

# Extra rules ALWAYS enforced on row data, Markdown, AND HTML outputs (never exempted by allow_page_jsonld).
PATCH_CODE_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "raw-robots-patch-leak",
        re.compile(r"(?m)^User-agent:\s*\S+\s*\n(?:Allow|Disallow):\s*/"),
    ),
    (
        "raw-redirects-patch-leak",
        re.compile(r"(?m)^/(?:pricing|plans|faq|free)/?\s+/\S*\s+30[18]\b"),
    ),
    (
        "raw-meta-robots-patch-leak",
        re.compile(r"<meta\s+name=[\"']robots[\"']\s+content=[\"']index,\s*follow[\"']", re.IGNORECASE),
    ),
)

# BizPeel-inspired `carries_paid_figure` guard for free-text cells (`why_cited`, `gap_caught`):
# prevents exact paid teardown dollar pricing matrices, MRR figures, or clickable links
# from slipping into open directory summary cells.
FREE_TEXT_FIGURE_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "currency-figure-in-summary",
        re.compile(
            r"(?:[$€£¥₹]\s?\d+(?:,\d{3})*(?:\.\d{1,2})?|\b\d+(?:\.\d{1,2})?\s*(?:USD|EUR|GBP|MRR|ARR)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "financial-unit-in-summary",
        re.compile(
            r"\b(?:mrr|arr|ltv|cac|arpu|revenue\s+of|conversion\s+lift\s+of)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bare-link-in-summary",
        re.compile(r"https?://|\bwww\.[a-z0-9-]+", re.IGNORECASE),
    ),
)


def _scan_text(
    text: str,
    rules: tuple[tuple[str, re.Pattern[str]], ...],
    context: str,
) -> None:
    for rule_name, pattern in rules:
        match = pattern.search(text)
        if match:
            snippet = match.group(0)[:60].replace("\n", "\\n")
            raise PaidLeakError(
                f"Anti-leak gate blocked [{rule_name}] in {context}: matched '{snippet}'"
            )


def assert_no_paid_leak(
    data: Any,
    *,
    context: str = "output",
    allow_page_jsonld: bool = False,
    check_free_text_figures: bool = False,
) -> None:
    """Recursively verify data structures or rendered strings contain zero paid leaks.

    Raises PaidLeakError immediately on any violation.
    """
    if data is None or isinstance(data, (bool, int, float)):
        return

    if isinstance(data, str):
        _scan_text(data, COMMON_LEAK_RULES, context)
        _scan_text(data, PATCH_CODE_LEAK_RULES, context)
        if not allow_page_jsonld:
            _scan_text(data, JSONLD_PATCH_LEAK_RULE, context)
        if check_free_text_figures:
            _scan_text(data, FREE_TEXT_FIGURE_LEAK_RULES, context)
        return

    if isinstance(data, (list, tuple)):
        for idx, item in enumerate(data):
            assert_no_paid_leak(
                item,
                context=f"{context}[{idx}]",
                allow_page_jsonld=allow_page_jsonld,
                check_free_text_figures=check_free_text_figures,
            )
        return

    if isinstance(data, dict):
        for key, value in data.items():
            key_str = str(key)
            if key_str.lower() in FORBIDDEN_PAID_KEYS:
                raise PaidLeakError(
                    f"Anti-leak gate blocked forbidden paid/private key '{key_str}' at {context}.{key_str}"
                )
            is_summary_text = key_str in {"why_cited", "gap_caught"}
            assert_no_paid_leak(
                value,
                context=f"{context}.{key_str}",
                allow_page_jsonld=allow_page_jsonld,
                check_free_text_figures=check_free_text_figures or is_summary_text,
            )
        return


# ---------------------------------------------------------------------------
# Dataset normalization & allowlist projection


def _pick_str(obj: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for k in keys:
        val = obj.get(k)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _pick_int(obj: dict[str, Any], keys: tuple[str, ...]) -> int | None:
    for k in keys:
        val = obj.get(k)
        if isinstance(val, bool):
            continue
        if isinstance(val, int):
            return val
        if isinstance(val, float) and val.is_integer():
            return int(val)
        if isinstance(val, str) and re.fullmatch(r"-?\d+", val.strip()):
            return int(val.strip())
    return None


def _pick_bool(obj: dict[str, Any], keys: tuple[str, ...]) -> bool | None:
    for k in keys:
        val = obj.get(k)
        if isinstance(val, bool):
            return val
    return None


def _extract_domain(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def slugify(label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    return slug or "general"


def _normalize_public_jargon(text: str) -> str:
    return re.sub(r"\bsearch_web\b", "grounded AI web search", text, flags=re.IGNORECASE)


def _pick_str_or_tags(obj: dict[str, Any], keys: tuple[str, ...], *, is_why: bool = False) -> str | None:
    for k in keys:
        val = obj.get(k)
        if isinstance(val, str) and val.strip():
            return _normalize_public_jargon(val.strip())
        if isinstance(val, list):
            parts: list[str] = []
            for item in val:
                if not isinstance(item, str):
                    continue
                cleaned = _normalize_public_jargon(item.strip())
                if not cleaned:
                    continue
                if re.match(r"^No major technical P0 gap", cleaned, re.IGNORECASE):
                    continue
                if is_why:
                    # Strip exact dollar figures from deterministic "Visible no-JS pricing ($XX, $YY)"
                    # tag so exact pricing details remain behind the paywall (BizPeel anti-leak discipline).
                    cleaned = re.sub(
                        r"^Visible no-JS pricing\s*\([^)]*\)$",
                        "Visible no-JS pricing",
                        cleaned,
                        flags=re.IGNORECASE,
                    )
                else:
                    # Strip https:// scheme from deterministic redirect-target tags so GitHub
                    # does not auto-link external domains inside public README summary cells.
                    cleaned = re.sub(r"https?://(?:www\.)?", "", cleaned, flags=re.IGNORECASE)
                parts.append(cleaned)
            if parts:
                return "; ".join(parts[:3])
    return None


def _parse_ai_bots(raw: dict[str, Any]) -> tuple[int | None, int]:
    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    direct = _pick_int(
        raw,
        ("ai_bots_allowed", "ai_bots_allowed_count", "robots_allowed_count", "robots_ai_allowed"),
    ) or _pick_int(probe, ("ai_bots_allowed", "ai_bots_allowed_count"))
    if direct is not None:
        return direct, len(AI_CRAWLERS)

    containers = [raw.get("robots_txt"), raw.get("robots"), raw.get("ai_bots"), probe.get("robots_txt")]
    for box in containers:
        if isinstance(box, dict):
            nested = _pick_int(box, ("allowed_count", "ai_bots_allowed", "ai_bots_allowed_count"))
            if nested is not None:
                total = _pick_int(box, ("total_checked", "total")) or len(AI_CRAWLERS)
                return nested, total
            bots_map = (
                box.get("bots")
                if isinstance(box.get("bots"), dict)
                else box.get("ai_bot_rules")
                if isinstance(box.get("ai_bot_rules"), dict)
                else box
            )
            allowed = 0
            checked = 0
            for bot in AI_CRAWLERS:
                entry = bots_map.get(bot)
                if isinstance(entry, bool):
                    checked += 1
                    if entry:
                        allowed += 1
                elif isinstance(entry, str):
                    checked += 1
                    if entry.strip().lower().startswith(("allow", "robots_missing_implicit_allow")):
                        allowed += 1
                elif isinstance(entry, dict) and isinstance(entry.get("allowed"), bool):
                    checked += 1
                    if entry["allowed"]:
                        allowed += 1
            if checked > 0:
                return allowed, checked
    return None, len(AI_CRAWLERS)


def _parse_ai_404(raw: dict[str, Any]) -> tuple[int | None, list[str], int, list[str]]:
    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    trap_paths: list[str] = []
    trap_count = 0

    for container in (raw.get("ai_404"), probe.get("ai_404")):
        if isinstance(container, dict):
            raw_traps = container.get("soft_404_or_trap_paths")
            if isinstance(raw_traps, list):
                trap_paths = [str(x) for x in raw_traps if isinstance(x, str)]
                trap_count = len(trap_paths)
                break
            tc = _pick_int(container, ("soft_404_or_trap_count",))
            if tc is not None:
                trap_count = tc
                break

    if isinstance(raw.get("ai_404_failed_paths"), list):
        paths = [str(x) for x in raw["ai_404_failed_paths"] if isinstance(x, str)]
        return len(paths), paths, trap_count, trap_paths

    containers = [
        raw.get("ai_404_paths"),
        raw.get("ai_404"),
        raw.get("guessed_paths"),
        probe.get("ai_404"),
        probe.get("ai_404_paths"),
    ]
    for box in containers:
        if isinstance(box, dict):
            list_field = box.get("failed_paths") if isinstance(box.get("failed_paths"), list) else box.get("ai_404_paths")
            if isinstance(list_field, list):
                paths = [str(x) for x in list_field if isinstance(x, str)]
                return len(paths), paths, trap_count, trap_paths
            results = box.get("results") if isinstance(box.get("results"), dict) else box
            failed: list[str] = []
            checked = 0
            for p in AI_404_PATHS:
                val = results.get(p) if p in results else results.get(p.lstrip("/"))
                if isinstance(val, int):
                    checked += 1
                    if val >= 400 or val == 0:
                        failed.append(p)
                elif isinstance(val, str):
                    checked += 1
                    if re.search(r"404|410|fail|err", val, re.IGNORECASE):
                        failed.append(p)
                elif isinstance(val, dict):
                    checked += 1
                    st = _pick_int(val, ("status", "http_status"))
                    outcome = (_pick_str(val, ("outcome", "result")) or "").lower()
                    if (st is not None and (st >= 400 or st == 0)) or outcome.startswith("fail"):
                        failed.append(p)
            if checked > 0:
                return len(failed), failed, trap_count, trap_paths
            count_val = _pick_int(box, ("ai_404_count", "failed_count"))
            if count_val is not None:
                return count_val, [], trap_count, trap_paths

    direct = _pick_int(raw, ("ai_404_failed_count", "ai_404_fails", "ai_404_count"))
    return direct, [], trap_count, trap_paths


def _parse_visible_pricing(raw: dict[str, Any]) -> bool | None:
    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    direct = _pick_bool(
        raw,
        (
            "has_visible_pricing",
            "has_visible_price_no_js",
            "visible_pricing",
            "ssr_pricing_visible",
            "pricing_visible_no_js",
        ),
    )
    if direct is None:
        direct = _pick_bool(probe, ("has_visible_price_no_js", "has_visible_pricing"))
    if direct is not None:
        return direct
    for k in ("visible_prices", "visible_prices_no_js", "price_strings", "visible_price_strings"):
        if isinstance(raw.get(k), list):
            return len(raw[k]) > 0
        if isinstance(probe.get(k), list):
            return len(probe[k]) > 0
    if isinstance(raw.get("ssr"), dict):
        return _pick_bool(raw["ssr"], ("has_visible_pricing",))
    return None


def _parse_llms_txt(raw: dict[str, Any]) -> bool | None:
    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    direct = _pick_bool(raw, ("llms_txt_present", "has_llms_txt", "llms_txt"))
    if direct is not None:
        return direct
    box = raw.get("llms_txt") if isinstance(raw.get("llms_txt"), dict) else probe.get("llms_txt")
    if isinstance(box, dict):
        nested = _pick_bool(box, ("present", "exists", "found"))
        if nested is not None:
            return nested
        st = _pick_int(box, ("http_status", "status"))
        if st is not None:
            return 200 <= st < 300
    return None


def _parse_json_ld_types(raw: dict[str, Any]) -> list[str]:
    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    cand = raw.get("json_ld_types") or raw.get("schema_types") or probe.get("json_ld_types")
    if cand is None and isinstance(raw.get("ssr"), dict):
        cand = raw["ssr"].get("json_ld_types")
    if isinstance(cand, list):
        return sorted({str(x).strip() for x in cand if isinstance(x, str) and str(x).strip()})
    if isinstance(cand, str) and cand.strip():
        return sorted({s.strip() for s in re.split(r"[,;|]", cand) if s.strip()})
    return []


def sanitize_public_row(
    raw: dict[str, Any],
    rank: int,
    site_url: str = DEFAULT_SITE,
) -> tuple[dict[str, Any], list[str]]:
    """Project ONLY public allowlisted fields from a raw leaderboard row.

    Returns (public_row, dropped_paid_keys).
    Raises PaidLeakError if any public field itself carries a paid leak, figure
    matrix, or secret.
    """
    dropped_paid = sorted(k for k in raw.keys() if str(k).lower() in FORBIDDEN_PAID_KEYS)

    url = _pick_str(raw, ("url", "cited_url", "page_url", "final_url")) or ""
    domain = _pick_str(raw, ("domain", "host", "hostname"))
    if domain:
        domain = domain.lower().removeprefix("www.")
    elif url:
        domain = _extract_domain(url)
    else:
        raise ValueError(f"Row {rank} missing both domain and url")

    if not url:
        url = f"https://{domain}/"

    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    vertical = _pick_str(raw, ("vertical", "category", "niche", "segment")) or "General"
    buyer_query = _pick_str(raw, ("buyer_query", "query", "prompt", "target_query")) or ""
    http_status = _pick_int(raw, ("http_status", "status_code", "status"))
    if http_status is None:
        http_status = _pick_int(probe, ("http_status", "status"))

    ssr_words = _pick_int(raw, ("ssr_word_count", "ssr_words", "word_count", "nojs_word_count"))
    if ssr_words is None:
        ssr_words = _pick_int(probe, ("ssr_word_count", "word_count"))
    if ssr_words is None and isinstance(raw.get("ssr"), dict):
        ssr_words = _pick_int(raw["ssr"], ("word_count",))

    bots_allowed, bots_total = _parse_ai_bots(raw)
    ai404_fails, ai404_paths, trap_count, trap_paths = _parse_ai_404(raw)
    has_pricing = _parse_visible_pricing(raw)
    llms_present = _parse_llms_txt(raw)
    json_ld = _parse_json_ld_types(raw)

    why_cited = _pick_str_or_tags(raw, ("why_cited", "citation_reason", "strength"), is_why=True) or "Grounded retrieval match"
    raw_gap = _pick_str_or_tags(raw, ("gap_caught", "primary_gap", "gap"), is_why=False)
    if raw_gap and re.fullmatch(r"(?:none|no\s+gap|null|n/a|-|—)", raw_gap, re.IGNORECASE):
        raw_gap = None

    explicit_has_gap = _pick_bool(raw, ("has_gap",))
    has_gap = (
        explicit_has_gap
        if explicit_has_gap is not None
        else bool(
            raw_gap
            or (ai404_fails is not None and ai404_fails > 0)
            or trap_count > 0
            or (bots_allowed is not None and bots_allowed < bots_total)
            or (ssr_words is not None and ssr_words < 250)
        )
    )

    clean_site = site_url.rstrip("/")
    row_slug = re.sub(r"[^a-z0-9.-]+", "-", domain)

    ai404_box = probe.get("ai_404") if isinstance(probe.get("ai_404"), dict) else {}
    ai404_healthy = _pick_int(ai404_box, ("healthy_paths_count",))
    ai404_blocked = False
    if isinstance(ai404_box.get("checked_paths"), list):
        ai404_blocked = any(
            isinstance(x, dict) and x.get("status_class") == "blocked_403"
            for x in ai404_box["checked_paths"]
        )

    public_row: dict[str, Any] = {
        "rank": _pick_int(raw, ("rank", "id", "index")) or rank,
        "domain": domain,
        "url": url,
        "vertical": vertical,
        "vertical_slug": slugify(vertical),
        "buyer_query": buyer_query,
        "http_status": http_status,
        "ssr_word_count": ssr_words,
        "has_visible_pricing": has_pricing,
        "ai_bots_allowed": bots_allowed,
        "ai_bots_total": bots_total,
        "llms_txt_present": llms_present,
        "ai_404_failed_count": ai404_fails,
        "ai_404_failed_paths": ai404_paths,
        "ai_404_trap_count": trap_count,
        "ai_404_trap_paths": trap_paths,
        "ai_404_blocked_waf": ai404_blocked or (http_status == 403 and ai404_healthy == 0),
        "json_ld_types": json_ld,
        "why_cited": why_cited,
        "gap_caught": raw_gap,
        "has_gap": has_gap,
        # Single-site canonical report links omit UTM (BizPeel canonical SEO pattern)
        "report_url": f"{clean_site}/site/{row_slug}",
    }

    assert_no_paid_leak(public_row, context=f"row[{domain}]")
    return public_row, dropped_paid


def load_and_sanitize_dataset(
    raw_payload: Any,
    site_url: str = DEFAULT_SITE,
) -> dict[str, Any]:
    data_as_of: str | None = None
    if isinstance(raw_payload, list):
        raw_rows = raw_payload
    elif isinstance(raw_payload, dict):
        data_as_of = _pick_str(raw_payload, ("audit_date", "data_as_of", "audited_at", "audited_at_utc", "generated_at", "date"))
        raw_rows = None
        for key in ("rows", "pages", "items", "leaderboard", "entries", "sites"):
            if isinstance(raw_payload.get(key), list):
                raw_rows = raw_payload[key]
                break
        if raw_rows is None:
            raise ValueError("Dataset JSON object missing a list under rows/pages/items/leaderboard")
    else:
        raise ValueError("Dataset JSON must be an object or array")

    sanitized_rows: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    all_dropped_paid: set[str] = set()

    for idx, item in enumerate(raw_rows, start=1):
        if not isinstance(item, dict):
            continue
        row, dropped = sanitize_public_row(item, rank=len(sanitized_rows) + 1, site_url=site_url)
        all_dropped_paid.update(dropped)
        dedup_key = f"{row['domain']}|{row['url']}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        row["rank"] = len(sanitized_rows) + 1
        sanitized_rows.append(row)

    return {
        "data_as_of": data_as_of or "2026-12-06",
        "total": len(sanitized_rows),
        "rows": sanitized_rows,
        "dropped_paid_fields": sorted(all_dropped_paid),
    }


# ---------------------------------------------------------------------------
# Row-count drop guard (BizPeel update.mjs pattern)


def read_rows_marker(readme_text: str | None) -> int | None:
    if not readme_text:
        return None
    m = re.search(r"<!--\s*rows:\s*(\d+)\s*-->", readme_text)
    return int(m.group(1)) if m else None


def check_row_guard(current_rows: int, previous_rows: int | None) -> None:
    if current_rows <= 0:
        raise RowGuardError("Dataset has 0 rows; refusing to overwrite public directory.")
    if previous_rows is not None and current_rows < previous_rows * (1.0 - MAX_ROW_DROP):
        raise RowGuardError(
            f"Dataset dropped from {previous_rows} to {current_rows} rows (>20% drop); "
            f"pass --allow-drop to override intentionally."
        )


# ---------------------------------------------------------------------------
# Rendering helpers (UTM links, Markdown escaping, README, Verticals, GitHub Pages)


def md_escape(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    return text or "—"


def utm_url(site_url: str, path: str, medium: str, content: str, extra: dict[str, str] | None = None) -> str:
    base = site_url.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    route, sep, fragment = clean_path.partition("#")
    params = {
        "utm_source": "github" if medium == "readme" else "github_pages",
        "utm_medium": medium,
        "utm_campaign": CAMPAIGN_NAME,
        "utm_content": content,
    }
    if extra:
        params.update(extra)
    query = urlencode(params)
    return f"{base}{route}?{query}#{fragment}" if sep else f"{base}{route}?{query}"


def _fmt_bots(row: dict[str, Any]) -> str:
    if row["ai_bots_allowed"] is None:
        return "—"
    return f"{row['ai_bots_allowed']}/{row['ai_bots_total']}"


def _fmt_bool(val: bool | None) -> str:
    if val is True:
        return "Yes"
    if val is False:
        return "No"
    return "—"


def _fmt_ai404(row: dict[str, Any]) -> str:
    fails = row["ai_404_failed_count"]
    traps = row.get("ai_404_trap_count", 0) or 0
    trap_paths = row.get("ai_404_trap_paths") or []

    if fails is not None and fails > 0 and traps > 0:
        return f"{fails}/4 404 + {traps} trap"
    if fails is not None and fails > 0:
        paths = ", ".join(row["ai_404_failed_paths"][:2])
        suffix = f" ({paths})" if paths else ""
        return f"{fails}/4 404{suffix}"
    if traps > 0:
        if row.get("ai_404_blocked_waf") or row.get("http_status") == 403:
            return f"{traps}/4 trap (WAF/redirect)"
        paths = ", ".join(trap_paths[:2])
        suffix = f" ({paths})" if paths else ""
        return f"{traps}/4 trap{suffix}"
    if row.get("ai_404_blocked_waf"):
        return "403 WAF"
    if fails is None:
        return "—"
    return "0/4 (Clean)"


def _fmt_words(val: int | None) -> str:
    if val is None:
        return "—"
    return f"{val:,}"


def _group_by_vertical(rows: list[dict[str, Any]]) -> list[tuple[str, str, list[dict[str, Any]]]]:
    groups: dict[str, tuple[str, list[dict[str, Any]]]] = {}
    for row in rows:
        slug = row["vertical_slug"]
        if slug not in groups:
            groups[slug] = (row["vertical"], [])
        groups[slug][1].append(row)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1][1]), kv[1][0].lower()))
    return [(slug, label, items) for slug, (label, items) in ordered]


def _render_md_table(rows: list[dict[str, Any]], include_vertical: bool = True) -> str:
    headers = ["#", "Domain", "Vertical"] if include_vertical else ["#", "Domain"]
    headers += ["SSR Words", "No-JS Price", "AI Bots", "llms.txt", "AI-404", "Why Cited / Public Gap", "Report"]
    align = ["---:", ":---", ":---"] if include_vertical else ["---:", ":---"]
    align += ["---:", ":---:", ":---:", ":---:", ":---", ":---", ":---"]

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(align) + " |",
    ]
    for row in rows:
        note = md_escape(row["why_cited"])
        if row["gap_caught"]:
            note += f" · **Gap:** {md_escape(row['gap_caught'])}"
        domain_cell = f"[{md_escape(row['domain'])}]({row['report_url']})"
        cells = [str(row["rank"]), domain_cell]
        if include_vertical:
            cells.append(f"[{md_escape(row['vertical'])}](verticals/{row['vertical_slug']}.md)")
        cells += [
            _fmt_words(row["ssr_word_count"]),
            _fmt_bool(row["has_visible_pricing"]),
            _fmt_bots(row),
            _fmt_bool(row["llms_txt_present"]),
            md_escape(_fmt_ai404(row)),
            note,
            f"[X-Ray]({row['report_url']})",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render_readme(dataset: dict[str, Any], site_url: str) -> str:
    rows: list[dict[str, Any]] = dataset["rows"]
    total = dataset["total"]
    data_as_of = dataset["data_as_of"]
    groups = _group_by_vertical(rows)
    gap_rows = sorted(
        (r for r in rows if r["has_gap"]),
        key=lambda r: (
            0 if r["http_status"] == 403 else 1,
            0 if (r["ssr_word_count"] is not None and r["ssr_word_count"] < 300) else 1,
            0 if "/pricing" in r["ai_404_failed_paths"] else 1,
            -(r["ai_404_failed_count"] or 0),
            r["rank"],
        ),
    )
    pricing_visible_count = sum(1 for r in rows if r["has_visible_pricing"] is True)
    llms_count = sum(1 for r in rows if r["llms_txt_present"] is True)
    ai404_fail_sites = sum(
        1 for r in rows if (r["ai_404_failed_count"] or 0) > 0
    )
    trap_sites = sum(
        1 for r in rows if (r.get("ai_404_trap_count") or 0) > 0
    )
    all_4_clean_sites = sum(
        1
        for r in rows
        if (r["ai_404_failed_count"] or 0) == 0
        and (r.get("ai_404_trap_count") or 0) == 0
        and not r.get("ai_404_blocked_waf")
    )

    home_cta = utm_url(site_url, "/", "readme", "hero")
    board_cta = utm_url(site_url, "/#index", "readme", "leaderboard")
    mcp_cta = utm_url(site_url, "/#mcp", "readme", "mcp")
    pricing_cta = utm_url(site_url, "/#pricing", "readme", "pricing")

    badge_pages = f"[![Audited Pages: {total}](https://img.shields.io/badge/Audited_Pages-{total}-0d6847)]({board_cta})"
    badge_date = f"[![Data As Of: {data_as_of}](https://img.shields.io/badge/Data_As_Of-{data_as_of.replace('-', '--')}-0e7490)]({board_cta})"
    badge_gaps = f"[![Pages With Gaps: {len(gap_rows)}](https://img.shields.io/badge/Gaps_Caught-{len(gap_rows)}-b45309)]({board_cta})"

    vertical_summary_lines = [
        "| Vertical | Audited Pages | With Gaps | No-JS Pricing Visible | /llms.txt | AI-404 / Trap Sites | Directory |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for slug, label, vrows in groups:
        v_gaps = sum(1 for r in vrows if r["has_gap"])
        v_price = sum(1 for r in vrows if r["has_visible_pricing"] is True)
        v_llms = sum(1 for r in vrows if r["llms_txt_present"] is True)
        v_404_or_trap = sum(
            1
            for r in vrows
            if (r["ai_404_failed_count"] or 0) > 0
            or (r.get("ai_404_trap_count") or 0) > 0
            or r.get("ai_404_blocked_waf")
        )
        vertical_summary_lines.append(
            f"| {md_escape(label)} | {len(vrows)} | {v_gaps} | {v_price}/{len(vrows)} | {v_llms}/{len(vrows)} | {v_404_or_trap}/{len(vrows)} | "
            f"[View {len(vrows)} pages](verticals/{slug}.md) |"
        )

    parts = [
        "# Awesome AI-Cited Pages (CitePeel Open Directory)",
        "",
        f"{badge_pages} {badge_date} {badge_gaps}",
        "",
        f"> A weekly, deterministic technical audit of **{total} commercial-intent web pages** cited across grounded AI web search queries — measuring no-JS SSR word count, visible no-JS pricing, 10 AI crawler `robots.txt` rules, `/llms.txt`, and guessed AI-404 routes (`/pricing`, `/plans`, `/faq`, `/free`).",
        "",
        f"**Explore full interactive X-Rays on [CitePeel]({home_cta})** · [Live Leaderboard]({board_cta}) · [Remote MCP Server]({mcp_cta}) · [Category Packs]({pricing_cta})",
        "",
        "## Snapshot Telemetry",
        "",
        f"- **Total audited commercial-intent pages:** `{total}` across `{len(groups)}` verticals (data as of `{data_as_of}`)",
        f"- **Pages with actionable technical GEO gaps:** `{len(gap_rows)}/{total}`",
        f"- **Pages with visible pricing without JavaScript:** `{pricing_visible_count}/{total}`",
        f"- **Pages publishing same-domain `/llms.txt`:** `{llms_count}/{total}`",
        f"- **Sites with hard AI-404s:** `{ai404_fail_sites}/{total}` · **Sites with soft-404 / login-wall / WAF / cross-domain traps:** `{trap_sites}/{total}` · **Sites cleanly public on all 4 guessed paths:** `{all_4_clean_sites}/{total}`",
        "",
        "## Browse by Vertical",
        "",
        "\n".join(vertical_summary_lines),
        "",
        f"## Full Public Leaderboard ({total} Pages)",
        "",
        f"[Filter and compare full teardowns on CitePeel ->]({board_cta})",
        "",
        _render_md_table(rows, include_vertical=True),
        "",
        f"## Highlighted Technical Gaps ({len(gap_rows)} Sites)",
        "",
        _render_md_table(gap_rows[:20], include_vertical=True) if gap_rows else "_No technical gaps detected in this snapshot._",
        "",
        "## Audit Your Own URL via Remote MCP",
        "",
        "Run the exact same deterministic no-JS + 10-bot + AI-404 check inside Claude Desktop, Cursor, Claude Code, or Codex:",
        "",
        "```json",
        '{',
        '  "mcpServers": {',
        '    "citepeel": {',
        '      "url": "https://citepeel.com/mcp"',
        '    }',
        '  }',
        '}',
        "```",
        "",
        f"See the [CitePeel MCP guide]({mcp_cta}) for `check_my_geo_gap`, `list_cited_pages`, and `get_citation_signals`.",
        "",
        "## Methodology & Public Boundary",
        "",
        "- Every metric in this open repository is measured deterministically from live HTTP no-JS fetches, RFC 9309 `robots.txt` checks, `/llms.txt` inspection, and 4 guessed AI-404 route probes.",
        "- Unmeasured logged-in chatbot UI panes are never fabricated.",
        "- This public directory publishes high-level technical telemetry only; deep teardown playbooks, outreach graphs, and custom patch queues remain on [CitePeel](%s)." % pricing_cta,
        "- Protected by an automated anti-leak gate (`scripts/build_public_directory.py`) and row-drop guard on every rebuild.",
        "",
        f"<!-- rows: {total} -->",
        "",
    ]
    return "\n".join(parts)


def render_vertical_page(
    slug: str,
    label: str,
    rows: list[dict[str, Any]],
    data_as_of: str,
    site_url: str,
) -> str:
    cta = utm_url(site_url, "/#index", "readme", f"vertical-{slug}", {"vertical": slug})
    parts = [
        f"# {md_escape(label)} — AI-Cited Pages",
        "",
        f"Part of [Awesome AI-Cited Pages](../README.md) · **{len(rows)} audited pages** (as of `{data_as_of}`).",
        "",
        f"[Inspect full teardowns for {md_escape(label)} on CitePeel ->]({cta})",
        "",
        _render_md_table(rows, include_vertical=False),
        "",
        f"[Back to full directory](../README.md) · [Run live MCP gap check]({utm_url(site_url, '/#mcp', 'readme', f'vertical-{slug}-mcp')})",
        "",
    ]
    return "\n".join(parts)


def render_github_pages_html(dataset: dict[str, Any], site_url: str) -> str:
    """Generate a clean, self-contained Dofollow GitHub Pages static site (`docs/index.html`)."""
    rows: list[dict[str, Any]] = dataset["rows"]
    total = dataset["total"]
    data_as_of = dataset["data_as_of"]
    groups = _group_by_vertical(rows)
    gap_count = sum(1 for r in rows if r["has_gap"])
    pricing_count = sum(1 for r in rows if r["has_visible_pricing"] is True)
    llms_count = sum(1 for r in rows if r["llms_txt_present"] is True)

    home_link = utm_url(site_url, "/", "github_pages", "nav_brand")
    hero_cta = utm_url(site_url, "/#index", "github_pages", "hero_cta")
    mcp_link = utm_url(site_url, "/#mcp", "github_pages", "mcp_cta")
    pricing_link = utm_url(site_url, "/#pricing", "github_pages", "pricing_cta")

    vertical_buttons = ['<button class="chip is-active" type="button" data-vertical="all">All (' + str(total) + ")</button>"]
    for slug, label, vrows in groups:
        vertical_buttons.append(
            f'<button class="chip" type="button" data-vertical="{html.escape(slug)}">'
            f'{html.escape(label)} ({len(vrows)})</button>'
        )

    table_rows_html: list[str] = []
    for row in rows:
        gap_flag = "1" if row["has_gap"] else "0"
        ai404_label = _fmt_ai404(row)
        ai404_class = (
            "badge-ok"
            if (row["ai_404_failed_count"] or 0) == 0
            and (row.get("ai_404_trap_count") or 0) == 0
            and not row.get("ai_404_blocked_waf")
            else "badge-warn"
        )
        price_label = _fmt_bool(row["has_visible_pricing"])
        price_class = "badge-ok" if row["has_visible_pricing"] is True else "badge-muted"
        note_html = f'<div class="note-win">{html.escape(row["why_cited"])}</div>'
        if row["gap_caught"]:
            note_html += f'<div class="note-gap">Gap: {html.escape(row["gap_caught"])}</div>'
        search_blob = html.escape(
            f"{row['domain']} {row['vertical']} {row['buyer_query']} {row['why_cited']} {row['gap_caught'] or ''}".lower()
        )
        table_rows_html.append(
            f'<tr data-vertical="{html.escape(row["vertical_slug"])}" data-gap="{gap_flag}" data-search="{search_blob}">'
            f'<td class="num">{row["rank"]:02d}</td>'
            f'<td><a class="domain-link" href="{html.escape(row["report_url"])}">{html.escape(row["domain"])}</a>'
            f'<div class="sub-query">{html.escape(row["buyer_query"])}</div></td>'
            f'<td><span class="pill">{html.escape(row["vertical"])}</span></td>'
            f'<td class="num">{html.escape(_fmt_words(row["ssr_word_count"]))}</td>'
            f'<td><span class="badge {price_class}">{html.escape(price_label)}</span></td>'
            f'<td class="num">{html.escape(_fmt_bots(row))}</td>'
            f'<td><span class="badge {ai404_class}">{html.escape(ai404_label)}</span></td>'
            f'<td>{note_html}</td>'
            f'<td><a class="cta-inline" href="{html.escape(row["report_url"])}">Inspect &rarr;</a></td>'
            f"</tr>"
        )

    dataset_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "Dataset",
            "name": "Awesome AI-Cited Pages — CitePeel Open GEO Directory",
            "description": f"Deterministic no-JS HTML, 10 AI crawler robots.txt, llms.txt, and AI-404 technical audit of {total} commercial-intent AI-cited pages.",
            "dateModified": data_as_of,
            "url": home_link,
            "creator": {
                "@type": "Organization",
                "name": "CitePeel",
                "url": site_url.rstrip("/") + "/",
            },
            "license": "https://opensource.org/licenses/MIT",
        },
        indent=2,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Awesome AI-Cited Pages ({total} Audited Sites) — CitePeel Open Directory</title>
  <meta name="description" content="Open deterministic GEO leaderboard of {total} commercial-intent AI-cited pages: no-JS SSR words, visible pricing, 10 AI crawlers, llms.txt, and AI-404 checks." />
  <script type="application/ld+json">
{dataset_ld}
  </script>
  <style>
    :root {{
      --bg: #f8f7f4;
      --surface: #ffffff;
      --ink: #141715;
      --muted: #5a635e;
      --line: #e3e6e2;
      --accent: #0d6847;
      --accent-soft: #e6f4ee;
      --warn: #9a4a0c;
      --warn-soft: #fdf2e6;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .wrap {{ max-width: 1220px; margin: 0 auto; padding: 0 20px; }}
    header {{
      background: var(--surface);
      border-bottom: 1px solid var(--line);
      padding: 16px 0;
    }}
    .nav {{ display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
    .brand {{ font-weight: 700; font-size: 1.05rem; color: var(--ink); letter-spacing: -0.02em; }}
    .nav-links {{ display: flex; gap: 18px; align-items: center; font-size: 0.92rem; }}
    .btn {{
      display: inline-block;
      padding: 8px 14px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.9rem;
      background: var(--accent);
      color: #fff;
    }}
    .btn:hover {{ text-decoration: none; opacity: 0.92; }}
    .hero {{ padding: 36px 0 24px; }}
    h1 {{ margin: 0 0 10px; font-size: clamp(1.7rem, 3vw, 2.35rem); letter-spacing: -0.03em; line-height: 1.15; }}
    .lead {{ margin: 0 0 20px; color: var(--muted); max-width: 740px; }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin: 22px 0;
    }}
    .stat {{
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 14px 16px;
    }}
    .stat-k {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
    .stat-v {{ font-family: var(--mono); font-size: 1.45rem; font-weight: 700; margin-top: 4px; }}
    .toolbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin: 18px 0 14px;
    }}
    .chips {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .chip {{
      border: 1px solid var(--line);
      background: var(--surface);
      color: var(--ink);
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 0.84rem;
      cursor: pointer;
    }}
    .chip.is-active {{ background: var(--ink); color: #fff; border-color: var(--ink); }}
    .controls {{ display: flex; gap: 10px; align-items: center; }}
    input[type="search"] {{
      padding: 7px 11px;
      border: 1px solid var(--line);
      border-radius: 6px;
      font-size: 0.88rem;
      min-width: 210px;
      background: var(--surface);
    }}
    .table-wrap {{
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 10px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ padding: 11px 12px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }}
    th {{ font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); background: #fafaf8; white-space: nowrap; }}
    tr:last-child td {{ border-bottom: 0; }}
    .num {{ font-family: var(--mono); text-align: right; white-space: nowrap; }}
    .domain-link {{ font-weight: 600; color: var(--ink); }}
    .sub-query {{ font-size: 0.78rem; color: var(--muted); margin-top: 2px; max-width: 260px; }}
    .pill {{
      display: inline-block;
      background: #f1f3f0;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 0.77rem;
      white-space: nowrap;
    }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 0.77rem; font-family: var(--mono); white-space: nowrap; }}
    .badge-ok {{ background: var(--accent-soft); color: var(--accent); }}
    .badge-warn {{ background: var(--warn-soft); color: var(--warn); }}
    .badge-muted {{ background: #f1f2f0; color: var(--muted); }}
    .note-win {{ color: var(--ink); font-size: 0.84rem; }}
    .note-gap {{ color: var(--warn); font-size: 0.8rem; margin-top: 3px; font-weight: 500; }}
    .cta-inline {{ font-weight: 600; white-space: nowrap; }}
    footer {{
      margin-top: 36px;
      padding: 24px 0 40px;
      border-top: 1px solid var(--line);
      color: var(--muted);
      font-size: 0.85rem;
      display: flex;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }}
  </style>
</head>
<body>
  <header>
    <div class="wrap nav">
      <a class="brand" href="{html.escape(home_link)}">CitePeel · Open AI-Cited Pages Directory</a>
      <div class="nav-links">
        <a href="{html.escape(hero_cta)}">Full Leaderboard</a>
        <a href="{html.escape(mcp_link)}">Remote MCP</a>
        <a class="btn" href="{html.escape(pricing_link)}">Inspect Full X-Rays</a>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="hero">
      <h1>Awesome AI-Cited Pages ({total} Audited URLs)</h1>
      <p class="lead">
        Deterministic no-JS HTML, 10 AI crawler <code>robots.txt</code>, <code>/llms.txt</code>, and AI-404 route telemetry across {len(groups)} commercial verticals.
        Snapshot date: <code>{html.escape(data_as_of)}</code>.
      </p>
      <div class="stats">
        <div class="stat"><div class="stat-k">Audited Pages</div><div class="stat-v">{total}</div></div>
        <div class="stat"><div class="stat-k">Actionable Gaps</div><div class="stat-v">{gap_count} / {total}</div></div>
        <div class="stat"><div class="stat-k">No-JS Pricing Visible</div><div class="stat-v">{pricing_count} / {total}</div></div>
        <div class="stat"><div class="stat-k">/llms.txt Present</div><div class="stat-v">{llms_count} / {total}</div></div>
      </div>
    </section>

    <section aria-label="Filterable directory">
      <div class="toolbar">
        <div class="chips" id="vertical-chips">{"".join(vertical_buttons)}</div>
        <div class="controls">
          <button class="chip" type="button" id="gaps-only-btn" aria-pressed="false">Gaps only</button>
          <input type="search" id="search-input" placeholder="Filter domain or query..." aria-label="Filter directory" />
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="num">#</th>
              <th>Domain &amp; Buyer Query</th>
              <th>Vertical</th>
              <th class="num">SSR Words</th>
              <th>No-JS Price</th>
              <th class="num">AI Bots</th>
              <th>AI-404</th>
              <th>Why Cited &amp; Public Gap</th>
              <th>Teardown</th>
            </tr>
          </thead>
          <tbody id="dir-body">
            {"".join(table_rows_html)}
          </tbody>
        </table>
      </div>
    </section>

    <footer>
      <div>Published by <a href="{html.escape(home_link)}">CitePeel</a> · Verified public technical telemetry only · Anti-leak gated build.</div>
      <div><a href="{html.escape(mcp_link)}">Run check_my_geo_gap via MCP</a> · <a href="{html.escape(pricing_link)}">Category Packs</a></div>
    </footer>
  </main>

  <script>
    (() => {{
      const rows = Array.from(document.querySelectorAll('#dir-body tr'));
      const chips = Array.from(document.querySelectorAll('#vertical-chips .chip'));
      const gapsBtn = document.getElementById('gaps-only-btn');
      const searchInput = document.getElementById('search-input');
      let activeVertical = 'all';
      let gapsOnly = false;

      function applyFilters() {{
        const q = (searchInput.value || '').trim().toLowerCase();
        for (const tr of rows) {{
          const matchVert = activeVertical === 'all' || tr.dataset.vertical === activeVertical;
          const matchGap = !gapsOnly || tr.dataset.gap === '1';
          const matchSearch = !q || (tr.dataset.search || '').includes(q);
          tr.hidden = !(matchVert && matchGap && matchSearch);
        }}
      }}

      for (const chip of chips) {{
        chip.addEventListener('click', () => {{
          activeVertical = chip.dataset.vertical || 'all';
          chips.forEach((c) => c.classList.toggle('is-active', c === chip));
          applyFilters();
        }});
      }}

      gapsBtn.addEventListener('click', () => {{
        gapsOnly = !gapsOnly;
        gapsBtn.classList.toggle('is-active', gapsOnly);
        gapsBtn.setAttribute('aria-pressed', String(gapsOnly));
        applyFilters();
      }});

      searchInput.addEventListener('input', applyFilters);
    }})();
  </script>
</body>
</html>
"""


def build_directory(
    input_path: Path,
    out_dir: Path,
    site_url: str = DEFAULT_SITE,
    allow_drop: bool = False,
) -> dict[str, Any]:
    raw_payload = json.loads(input_path.read_text(encoding="utf-8"))
    dataset = load_and_sanitize_dataset(raw_payload, site_url=site_url)

    readme_path = out_dir / "README.md"
    previous_rows = read_rows_marker(
        readme_path.read_text(encoding="utf-8") if readme_path.exists() else None
    )
    if not allow_drop:
        check_row_guard(dataset["total"], previous_rows)
    elif dataset["total"] <= 0:
        raise RowGuardError("Dataset has 0 rows; refusing to write empty directory.")

    files_to_write: dict[Path, str] = {}

    readme_content = render_readme(dataset, site_url)
    assert_no_paid_leak(readme_content, context="README.md", allow_page_jsonld=False)
    files_to_write[readme_path] = readme_content

    groups = _group_by_vertical(dataset["rows"])
    vertical_dir = out_dir / "verticals"
    valid_vertical_names: set[str] = set()
    for slug, label, vrows in groups:
        filename = f"{slug}.md"
        valid_vertical_names.add(filename)
        v_content = render_vertical_page(slug, label, vrows, dataset["data_as_of"], site_url)
        assert_no_paid_leak(v_content, context=f"verticals/{filename}", allow_page_jsonld=False)
        files_to_write[vertical_dir / filename] = v_content

    docs_html = render_github_pages_html(dataset, site_url)
    assert_no_paid_leak(docs_html, context="docs/index.html", allow_page_jsonld=True)
    files_to_write[out_dir / "docs" / "index.html"] = docs_html

    # Write only after ALL anti-leak and row-guard checks pass!
    written: list[str] = []
    for target, content in files_to_write.items():
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_text(encoding="utf-8") != content:
            target.write_text(content, encoding="utf-8")
            written.append(str(target.relative_to(out_dir)))

    # Clean stale vertical files if any
    if vertical_dir.exists():
        for existing in sorted(vertical_dir.glob("*.md")):
            if existing.name not in valid_vertical_names:
                existing.unlink()

    return {
        "total_rows": dataset["total"],
        "data_as_of": dataset["data_as_of"],
        "verticals": len(groups),
        "dropped_paid_fields": dataset["dropped_paid_fields"],
        "written_files": sorted(written),
    }


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_input = repo_root.parent / "data" / "leaderboard-50.json"

    parser = argparse.ArgumentParser(
        description="Build CitePeel public GitHub directory (README.md, verticals/*.md, docs/index.html) with strict anti-leak gate."
    )
    parser.add_argument("--input", type=Path, default=default_input, help="Path to leaderboard-50.json")
    parser.add_argument("--out", type=Path, default=repo_root, help="Output directory")
    parser.add_argument("--site", default=DEFAULT_SITE, help="Canonical CitePeel site base URL")
    parser.add_argument("--allow-drop", action="store_true", help="Allow >20% row count drop intentionally")
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"ERROR: input dataset not found: {args.input}", file=sys.stderr)
        return 2

    summary = build_directory(
        input_path=args.input,
        out_dir=args.out,
        site_url=args.site,
        allow_drop=args.allow_drop,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
