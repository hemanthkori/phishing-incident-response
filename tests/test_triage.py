"""Tests for the triage scoring.

The one that matters is the benign case. A triage tool that calls everything
malicious is worse than no tool, because it trains the analyst to ignore it.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from triage import defang, domain_of, looks_like, parse  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PHISH = ROOT / "evidence" / "phish-invoice-overdue.eml"
BENIGN = ROOT / "evidence" / "benign-invoice-legitimate.eml"


class TestHelpers:
    def test_defang_kills_scheme_and_dots(self):
        assert defang("http://evil.com/a") == "hxxp://evil[.]com/a"

    def test_domain_of(self):
        assert domain_of("a.b@Example.COM") == "example.com"

    def test_lookalike_catches_hyphenated_imitation(self):
        assert looks_like("harbourline-invoices.com", "harbourline.ie")

    def test_lookalike_ignores_the_real_domain(self):
        assert not looks_like("harbourline.ie", "harbourline.ie")

    def test_lookalike_ignores_unrelated_domains(self):
        assert not looks_like("microsoft.com", "harbourline.ie")

    def test_lookalike_needs_a_long_enough_stem(self):
        # A three-letter org name would match half the internet.
        assert not looks_like("abcdefg.com", "abc.ie")


class TestPhish:
    def test_verdict_is_malicious(self):
        assert parse(PHISH, "harbourline.ie").verdict == "MALICIOUS"

    def test_reply_to_split_is_detected(self):
        keys = {f.key for f in parse(PHISH, "harbourline.ie").findings}
        assert "replyto_split" in keys
        assert "freemail_reply" in keys

    def test_auth_failures_are_detected(self):
        keys = {f.key for f in parse(PHISH, "harbourline.ie").findings}
        assert {"spf_fail", "dmarc_fail", "dkim_missing"} <= keys

    def test_url_is_extracted_once(self):
        r = parse(PHISH, "harbourline.ie")
        assert len(r.urls) == 1
        assert "harbourline-invoices.com" in r.urls[0]

    def test_score_is_capped_at_100(self):
        assert parse(PHISH, "harbourline.ie").score == 100


class TestBenign:
    def test_legitimate_invoice_is_not_flagged_malicious(self):
        # Same shape of message, same urgency wording, but it authenticates
        # and the reply address matches. This is the false-positive guard.
        r = parse(BENIGN, "harbourline.ie")
        assert r.verdict == "LIKELY BENIGN", [f.detail for f in r.findings]

    def test_benign_has_no_auth_findings(self):
        keys = {f.key for f in parse(BENIGN, "harbourline.ie").findings}
        assert "spf_fail" not in keys
        assert "dmarc_fail" not in keys
        assert "lookalike" not in keys
