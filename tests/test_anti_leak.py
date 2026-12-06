#!/usr/bin/env python3
"""Unit tests proving CitePeel's anti-leak gate blocks paid Ch3-Ch6 teardowns,
private pricing matrices, copy-ready patch snippets, and secret keys while
cleanly rendering public directory rows + Dofollow GitHub Pages HTML."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from build_public_directory import (  # noqa: E402
    PaidLeakError,
    RowGuardError,
    assert_no_paid_leak,
    build_directory,
    check_row_guard,
    load_and_sanitize_dataset,
    read_rows_marker,
    sanitize_public_row,
)


def _clean_row(rank: int = 1, domain: str = "linear.app") -> dict:
    return {
        "rank": rank,
        "domain": domain,
        "url": f"https://{domain}/pricing",
        "vertical": "GEO / SEO / SaaS Tools",
        "buyer_query": "best issue tracker for software teams pricing",
        "http_status": 200,
        "ssr_word_count": 1240,
        "has_visible_pricing": True,
        "ai_bots_allowed": 10,
        "llms_txt_present": True,
        "ai_404_failed_paths": ["/plans", "/faq"],
        "json_ld_types": ["SoftwareApplication", "Offer"],
        "why_cited": "Clean SSR feature matrix and fast canonical docs",
        "gap_caught": "Guessed /plans and /faq paths return empty SPA shell",
    }


class TestAntiLeakGate(unittest.TestCase):
    def test_clean_public_row_passes(self) -> None:
        raw = _clean_row()
        raw["why_cited"] = ["Top search_web pick on commercial buyer query", "Visible no-JS pricing ($10, $16)"]
        public_row, dropped = sanitize_public_row(raw, rank=1)
        self.assertEqual(dropped, [])
        assert_no_paid_leak(public_row, context="clean_row")
        self.assertNotIn("search_web", public_row["why_cited"])
        self.assertIn("grounded AI web search", public_row["why_cited"])
        self.assertNotIn("$10", public_row["why_cited"])
        self.assertEqual(public_row["domain"], "linear.app")
        self.assertEqual(public_row["ssr_word_count"], 1240)
        self.assertEqual(public_row["ai_bots_allowed"], 10)
        self.assertTrue(public_row["has_gap"])

    def test_paid_keys_are_dropped_during_projection_and_blocked_directly(self) -> None:
        raw = _clean_row()
        raw["ch3"] = "Confidential pricing anchor audit"
        raw["chapters_3_to_6"] = {"ch6": "Custom patch queue"}
        raw["copy_ready_patches"] = ["User-agent: OAI-SearchBot\nAllow: /"]
        raw["private_pricing_matrix"] = {"enterprise": "custom"}
        raw["outreach_emails"] = ["Pitch draft"]

        # Direct check on raw object MUST fail with PaidLeakError
        with self.assertRaises(PaidLeakError):
            assert_no_paid_leak(raw, context="raw_input")

        # Projection drops paid keys cleanly and passes public check
        public_row, dropped = sanitize_public_row(raw, rank=1)
        self.assertIn("ch3", dropped)
        self.assertIn("chapters_3_to_6", dropped)
        self.assertIn("copy_ready_patches", dropped)
        self.assertIn("private_pricing_matrix", dropped)
        self.assertIn("outreach_emails", dropped)
        assert_no_paid_leak(public_row, context="sanitized_row")

    def test_blocks_paid_chapter_markers_and_paywall_boundary(self) -> None:
        forbidden_samples = [
            "--- PAYWALL BOUNDARY ---",
            "See Chapter 3 for exact pricing anchors",
            "Unlocked in Ch4 prompt-to-heading matrix",
            "Includes Ch. 5 Co-Cited Ecosystem list",
            "Chapter 6: Copy-Ready Patch Queue",
            "Pricing Anchor & Anti-Hallucination breakdown",
            "Co-Cited Ecosystem backlink pitch",
            "Pro Pass Exclusive teardown note",
        ]
        for sample in forbidden_samples:
            with self.subTest(sample=sample):
                with self.assertRaises(PaidLeakError):
                    assert_no_paid_leak(sample, context="chapter_leak")

    def test_blocks_raw_patch_code_and_private_pricing_matrices(self) -> None:
        leaked_patches = [
            '<script type="application/ld+json">{"@type":"FAQPage"}</script>',
            "User-agent: OAI-SearchBot\nDisallow: /",
            "/pricing  /workbooks/  301",
            '<meta name="robots" content="index, follow" />',
            "Competitor pricing matrix: $29/mo | $79/mo | $199/mo",
            "Estimated monthly revenue tracked in internal_margin sheet",
        ]
        for sample in leaked_patches:
            with self.subTest(sample=sample[:40]):
                with self.assertRaises(PaidLeakError):
                    assert_no_paid_leak(sample, context="patch_or_pricing_leak")

        # allow_page_jsonld=True may ONLY exempt <script type="application/ld+json">,
        # NEVER robots.txt, _redirects, or meta-robots patch leaks!
        assert_no_paid_leak(
            '<script type="application/ld+json">{"@type":"Dataset"}</script>',
            context="html_dataset_schema",
            allow_page_jsonld=True,
        )
        for must_still_block in (
            "User-agent: OAI-SearchBot\nDisallow: /",
            "/pricing  /workbooks/  301",
            '<meta name="robots" content="index, follow" />',
        ):
            with self.subTest(html_leak=must_still_block[:35]):
                with self.assertRaises(PaidLeakError):
                    assert_no_paid_leak(
                        must_still_block,
                        context="docs_index_html_leak",
                        allow_page_jsonld=True,
                    )

    def test_blocks_free_text_currency_or_link_leaks_in_summary_cells(self) -> None:
        bad_currency = _clean_row()
        bad_currency["why_cited"] = "Beats rival at $49/mo with $55K MRR"
        with self.assertRaises(PaidLeakError):
            sanitize_public_row(bad_currency, rank=1)

        bad_link = _clean_row()
        bad_link["gap_caught"] = "Compare against https://competitor.example/secret"
        with self.assertRaises(PaidLeakError):
            sanitize_public_row(bad_link, rank=1)

    def test_blocks_secret_keys_tokens_emails_and_local_paths(self) -> None:
        # Constructed dynamically so static credential scanners see zero literal secrets.
        samples = [
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "ghp" + "_" + "a" * 24,
            "sk" + "-proj-" + "b" * 24,
            "AKIA" + "1234567890ABCDEF",
            "phc" + "_" + "z" * 22,
            "Bearer " + "x" * 20,
            "API_" + "KEY=" + "demo" + "value1234567890",
            "founder" + "@" + "private-startup.io",
            "/Users/" + "alice/private/workspace/secret.txt",
        ]
        for sample in samples:
            with self.subTest(prefix=sample[:12]):
                with self.assertRaises(PaidLeakError):
                    assert_no_paid_leak(sample, context="secret_leak")

    def test_row_guard_blocks_empty_and_large_drop(self) -> None:
        with self.assertRaises(RowGuardError):
            check_row_guard(0, 50)
        with self.assertRaises(RowGuardError):
            check_row_guard(35, 50)  # 30% drop > 20% cap
        check_row_guard(45, 50)  # 10% drop OK
        self.assertEqual(read_rows_marker("hello\n<!-- rows: 50 -->\n"), 50)

    def test_end_to_end_build_produces_clean_readme_verticals_and_dofollow_pages(self) -> None:
        dataset = {
            "data_as_of": "2026-12-06",
            "rows": [
                _clean_row(1, "linear.app"),
                {
                    **_clean_row(2, "otterly.ai"),
                    "vertical": "GEO / SEO / SaaS Tools",
                    "ai_404_failed_paths": [],
                    "gap_caught": None,
                    "ch4": "Paid chapter 4 field that must be dropped",
                },
                {
                    **_clean_row(3, "suno.com"),
                    "vertical": "AI Audio/Video & Creator Tools",
                    "has_visible_pricing": False,
                    "llms_txt_present": False,
                    "gap_caught": "No visible pricing rendered without JavaScript",
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            input_file = tmp_path / "leaderboard-50.json"
            out_dir = tmp_path / "repo"
            input_file.write_text(json.dumps(dataset), encoding="utf-8")

            summary = build_directory(input_file, out_dir)
            self.assertEqual(summary["total_rows"], 3)
            self.assertEqual(summary["verticals"], 2)
            self.assertIn("ch4", summary["dropped_paid_fields"])

            readme = (out_dir / "README.md").read_text(encoding="utf-8")
            html_page = (out_dir / "docs" / "index.html").read_text(encoding="utf-8")

            # Verify row marker, valid UTM-before-hash backlinks, Dofollow HTML, no cross-domain canonical,
            # no internal search_web jargon, and zero leaked paid strings
            self.assertIn("<!-- rows: 3 -->", readme)
            self.assertIn("utm_source=github", readme)
            self.assertIn("utm_campaign=awesome-ai-cited-pages", readme)
            self.assertNotIn("#index?utm_", readme)
            self.assertNotIn("#mcp?utm_", readme)
            self.assertIn("&utm_content=leaderboard#index", readme)
            self.assertNotIn("Paid chapter 4", readme)
            self.assertNotIn("search_web", readme)

            self.assertIn("utm_source=github_pages", html_page)
            self.assertNotIn("#index?utm_", html_page)
            self.assertNotIn('rel="canonical"', html_page)
            self.assertNotIn("search_web", html_page)
            self.assertIn("https://citepeel.com/site/linear.app", html_page)
            self.assertNotIn('rel="nofollow"', html_page)
            self.assertNotIn("Paid chapter 4", html_page)

            # Re-verify outputs directly through assert_no_paid_leak
            assert_no_paid_leak(readme, context="built_README")
            assert_no_paid_leak(html_page, context="built_docs_index", allow_page_jsonld=True)

            # Verify leaking a Ch3 marker inside a PUBLIC field aborts write cleanly
            leaked_dataset = {
                "data_as_of": "2026-12-06",
                "rows": [
                    {
                        **_clean_row(1, "bad.example"),
                        "why_cited": "Leaked PAYWALL BOUNDARY Chapter 5 content",
                    }
                ],
            }
            leaked_input = tmp_path / "leaked.json"
            leaked_input.write_text(json.dumps(leaked_dataset), encoding="utf-8")
            with self.assertRaises(PaidLeakError):
                build_directory(leaked_input, tmp_path / "blocked_out")
            self.assertFalse((tmp_path / "blocked_out" / "README.md").exists())


if __name__ == "__main__":
    unittest.main()
