#!/usr/bin/env python3
"""Triage a suspicious .eml the way a tier-1 analyst would, but in one pass.

The manual version of this is ten minutes of copying headers into four
different web tools. It is the same ten minutes every time, which is exactly
what a script is for.

Checks, in the order they actually matter:
  1. Authentication  - did SPF, DKIM and DMARC pass, and what did the gateway
                       decide to do about it
  2. Sender identity - display name vs envelope, Reply-To mismatch, lookalike
                       domain against the org's own domain
  3. Payload         - URLs (defanged), attachments, hashes
  4. Language        - the urgency and consequence cues that make a lure work

Output is a verdict plus the reasons behind it. The reasons are the point: an
analyst has to justify the call to someone, and "the tool said malicious" is
not a justification.

Usage:  python3 tools/triage.py evidence/phish-invoice-overdue.eml --org harbourline.ie
"""
from __future__ import annotations

import argparse
import email
import email.policy
import hashlib
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

C = {"red": "\x1b[1;31m", "yel": "\x1b[33m", "grn": "\x1b[32m", "gb": "\x1b[1;32m",
     "cyn": "\x1b[1;36m", "dim": "\x1b[90m", "b": "\x1b[1m", "r": "\x1b[0m"}

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)

# Weighted because not every signal is worth the same. DMARC failing on a
# domain that looks like ours is near-conclusive; urgency wording on its own
# is just a real invoice chaser having a bad day.
SIGNALS = {
    "spf_fail":       (25, "SPF failed"),
    "dkim_missing":   (10, "no DKIM signature"),
    "dmarc_fail":     (25, "DMARC failed"),
    "lookalike":      (30, "sender domain is a lookalike of the recipient's own domain"),
    "replyto_split":  (20, "Reply-To points to a different domain than From"),
    "freemail_reply": (15, "Reply-To is a free webmail account"),
    "urgency":        (10, "urgency or consequence language"),
    "credential_url": (15, "link embeds the recipient's username"),
    "archive_link":   (15, "links to an archive download"),
}

FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me",
            "protonmail.com", "mailfence.com", "gmx.com", "aol.com"}

URGENCY = ["final notice", "immediately", "overdue", "before close of business",
           "suspended", "will be referred", "collections", "past terms",
           "urgent", "act now", "failure to"]


@dataclass
class Finding:
    key: str
    detail: str
    weight: int


@dataclass
class Result:
    subject: str = ""
    from_display: str = ""
    from_addr: str = ""
    reply_to: str = ""
    to: str = ""
    date: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.findings))

    @property
    def verdict(self) -> str:
        s = self.score
        return "MALICIOUS" if s >= 70 else "SUSPICIOUS" if s >= 40 else "LIKELY BENIGN"


def defang(url: str) -> str:
    return url.replace("http", "hxxp").replace(".", "[.]")


def domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def looks_like(candidate: str, real: str) -> bool:
    """Cheap lookalike check: does the org's name appear inside another domain?

    harbourline-invoices.com contains 'harbourline'. That is the whole trick in
    most invoice fraud, and it does not need edit distance to catch.
    """
    if not candidate or not real or candidate == real:
        return False
    stem = real.split(".")[0]
    return len(stem) >= 4 and stem in candidate.replace(".", "").replace("-", "")


def parse(path: Path, org_domain: str) -> Result:
    msg = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
    r = Result()

    r.subject = str(msg.get("Subject", ""))
    r.date = str(msg.get("Date", ""))
    r.to = str(msg.get("To", ""))
    raw_from = str(msg.get("From", ""))
    m = re.match(r'\s*"?([^"<]*)"?\s*<?([^<>]*@[^<>]*)>?', raw_from)
    r.from_display = (m.group(1).strip() if m else "").strip()
    r.from_addr = (m.group(2).strip() if m else raw_from).lower()
    r.reply_to = str(msg.get("Reply-To", "")).strip("<> ").lower()

    auth = str(msg.get("Authentication-Results", "")).lower()
    if "spf=fail" in auth or "spf=softfail" in auth:
        r.findings.append(Finding("spf_fail", "Authentication-Results reports spf=fail", SIGNALS["spf_fail"][0]))
    if "dkim=none" in auth or not auth:
        r.findings.append(Finding("dkim_missing", "message carries no DKIM signature", SIGNALS["dkim_missing"][0]))
    if "dmarc=fail" in auth:
        r.findings.append(Finding("dmarc_fail", "Authentication-Results reports dmarc=fail", SIGNALS["dmarc_fail"][0]))

    from_dom = domain_of(r.from_addr)
    if looks_like(from_dom, org_domain):
        r.findings.append(Finding("lookalike", f"{from_dom} imitates {org_domain}", SIGNALS["lookalike"][0]))

    if r.reply_to:
        rt_dom = domain_of(r.reply_to)
        if rt_dom and rt_dom != from_dom:
            r.findings.append(Finding("replyto_split", f"From is @{from_dom} but replies go to @{rt_dom}", SIGNALS["replyto_split"][0]))
        if rt_dom in FREEMAIL:
            r.findings.append(Finding("freemail_reply", f"Reply-To {r.reply_to} is free webmail", SIGNALS["freemail_reply"][0]))

    body = ""
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        fn = part.get_filename()
        if fn:
            payload = part.get_payload(decode=True) or b""
            r.attachments.append((fn, hashlib.sha256(payload).hexdigest()))
            continue
        try:
            body += part.get_content()
        except Exception:  # noqa: BLE001
            pass

    seen = set()
    for u in URL_RE.findall(body):
        u = u.rstrip(".,)")
        if u not in seen:
            seen.add(u)
            r.urls.append(u)

    low = body.lower()
    hits = [w for w in URGENCY if w in low]
    if hits:
        r.findings.append(Finding("urgency", f"urgency cues: {', '.join(hits[:4])}", SIGNALS["urgency"][0]))

    local = r.to.split("@")[0].strip("<> ").replace(".", "")
    if local and any(local in u.lower().replace(".", "") for u in r.urls):
        r.findings.append(Finding("credential_url", "link pre-fills the recipient's username, typical of a harvesting page", SIGNALS["credential_url"][0]))
    if any(re.search(r"\.(zip|rar|7z|iso|img)(\?|$)", u, re.I) for u in r.urls):
        r.findings.append(Finding("archive_link", "link points to an archive download", SIGNALS["archive_link"][0]))

    return r


def report(r: Result, path: Path) -> None:
    col = C["red"] if r.verdict == "MALICIOUS" else C["yel"] if r.verdict == "SUSPICIOUS" else C["grn"]
    print(f"{C['dim']}${C['r']} {C['cyn']}triage{C['r']} {path.name}\n")
    print(f"  {C['b']}subject{C['r']}    {r.subject}")
    print(f"  {C['b']}from{C['r']}       {r.from_display} <{r.from_addr}>")
    if r.reply_to:
        print(f"  {C['b']}reply-to{C['r']}   {r.reply_to}")
    print(f"  {C['b']}to{C['r']}         {r.to}")
    print(f"  {C['b']}date{C['r']}       {r.date}\n")

    print(f"  {C['b']}VERDICT{C['r']}    {col}{r.verdict}{C['r']}  {C['dim']}(score {r.score}/100){C['r']}\n")
    print(f"  {C['b']}why{C['r']}")
    for f in sorted(r.findings, key=lambda f: -f.weight):
        print(f"    {col}+{f.weight:<3}{C['r']} {f.detail}")

    if r.urls:
        print(f"\n  {C['b']}urls{C['r']} {C['dim']}(defanged){C['r']}")
        for u in r.urls:
            print(f"    {defang(u)}")
    if r.attachments:
        print(f"\n  {C['b']}attachments{C['r']}")
        for fn, h in r.attachments:
            print(f"    {fn}  sha256={h}")
    print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Triage a suspicious email.")
    ap.add_argument("eml")
    ap.add_argument("--org", default="", help="your own mail domain, used for lookalike detection")
    a = ap.parse_args(argv)

    p = Path(a.eml)
    if not p.exists():
        print(f"error: no such file: {p}", file=sys.stderr)
        return 2

    r = parse(p, a.org.lower())
    report(r, p)
    return 1 if r.verdict == "MALICIOUS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
