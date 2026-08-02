# IR-2026-0417 — phishing to C2 in under four minutes

A full phishing incident, investigated end to end and written up the way it
would be handed to a manager: **[INCIDENT-REPORT.md](INCIDENT-REPORT.md)**.

An invoice-themed email from a lookalike domain reaches a finance mailbox. The
user follows the link, downloads an archive, and opens a shortcut disguised as a
PDF. Encoded PowerShell pulls a loader, the loader writes a Run key, runs three
domain reconnaissance commands, and starts beaconing.

**Click to C2: 3 minutes 41 seconds. C2 to detection: 10 minutes 19 seconds.**

## What's here

| | |
| --- | --- |
| [`INCIDENT-REPORT.md`](INCIDENT-REPORT.md) | The deliverable. Timeline, initial access analysis, execution chain, IOCs, ATT&CK mapping, response actions, root cause, recommendations. |
| `evidence/` | The phishing `.eml`, a legitimate invoice email for contrast, and mail gateway, proxy and Sysmon logs. |
| `tools/triage.py` | 220 lines. Scores a `.eml` on authentication, sender identity, payload and language, and shows its reasoning. |
| `tests/` | 13 tests. The important ones assert the tool does **not** flag the legitimate invoice. |

## The triage tool

Manually triaging a suspicious email is ten minutes of pasting headers into four
different web tools, and it is the same ten minutes every time.

![triage of the phishing email](docs/img/01-triage-phish.png)

Every finding is weighted and shown. A verdict an analyst cannot explain to
someone else is not worth having, so the tool prints its reasoning rather than
just the answer.

The harder test is the email that looks the same but isn't. Below is an invoice
chase from a real supplier: same overdue framing, same "past terms" language,
same request for payment status.

![triage of a legitimate invoice](docs/img/02-triage-benign.png)

10/100, against the phishing email's 100/100. The separation comes from the
things that are expensive for an attacker to fake — SPF, DKIM and DMARC all
passing, and a Reply-To that matches the From — rather than from the wording,
which anyone chasing an invoice will use.

That contrast is why the benign sample is in the repository and in the tests. A
triage tool that flags everything is worse than no tool, because it teaches the
analyst to ignore it.

![tests](docs/img/03-tests.png)

## Running it

```
python3 tools/triage.py evidence/phish-invoice-overdue.eml --org harbourline.ie
python3 -m pytest tests -q
python3 tools/capture.py     # regenerates every image above from live output
```

Exits 1 on a malicious verdict, so it drops into a mail-pipeline hook.

## The finding that matters

The message failed SPF and failed DMARC. The gateway logged both and delivered
it anyway, because the domain's published DMARC policy is `p=none` — which tells
receiving servers to take no action on failure.

Everything downstream of that is consequence. The user did what a finance
mailbox is for: they opened an invoice chase that appeared to come from their
own company. The single control that stops this entire class of message is
finishing a DMARC rollout that was left parked at the monitoring stage.

## Limitations

- The scenario, hosts, users, domains and hashes are synthetic. The logs are
  hand-built to be realistic, not captured from a live environment.
- `triage.py` reads headers and body text. It does not detonate attachments,
  resolve URLs, or query threat intelligence.
- The lookalike check is a substring match on the organisation's name. It
  catches `harbourline-invoices.com`; it would not catch a homoglyph attack.

MIT licensed.
