# Phishing Email Header Analyzer

A small Python tool that reads a raw `.eml` file and scores it for phishing indicators. Built as a SOC L1 triage aid: it automates the first checks an analyst does by hand when a user reports a suspicious email.

## What it checks

| Area | Checks |
|---|---|
| Authentication | SPF, DKIM and DMARC results recorded in `Authentication-Results` (falls back to `Received-SPF`) |
| Sender consistency | `Reply-To` vs `From`, `Return-Path` vs `From`, `Message-ID` domain, display name that contains a different domain |
| Links | raw IP addresses, punycode hosts, URL shorteners, plain HTTP, and link text that shows one domain but points to another |
| Routing | number of `Received` hops and the originating IP |

Each finding adds points. The total (capped at 100) maps to **LOW**, **MEDIUM** or **HIGH** risk.

## Usage

Requires Python 3.8+ and no third-party packages.

```
python email_header_analyzer.py samples/phishing.eml
python email_header_analyzer.py samples/phishing.eml --json
```

Exit code: `0` low risk, `1` medium, `2` high. This makes it easy to use in scripts.

## Example output

![Demo](assets/demo.png)

```
Subject        : Urgent: verify your account within 24 hours
Originating IP : 203.0.113.45
------------------------------------------------------------
[HIGH  ] +30  DMARC: FAIL
[HIGH  ] +25  SPF: FAIL
[HIGH  ] +25  Link text shows examplebank.com but goes to 192.0.2.10
[HIGH  ] +20  Reply-To domain (examplebank-help.example) differs from From domain (examplebank-alerts.example)
...
Risk score: 100/100  ->  HIGH RISK
```

## Tests

```
python -m unittest discover -s tests -v
```

## Limitations

- It reads authentication results that the receiving server already wrote. It does not do its own DNS lookups, so it cannot verify SPF or DKIM itself.
- Headers can be forged before the final hop. Only trust the `Authentication-Results` header added by your own mail server.
- Domain comparison uses the last two labels, so it does not handle suffixes like `co.uk` correctly.
- Heuristic scoring gives a triage signal, not a verdict. Always confirm manually.
- The sample emails use reserved example domains and documentation IP ranges.

## Possible next steps

- Live SPF/DMARC record lookups with `dnspython`
- Attachment hashing and VirusTotal lookup
- Parsing the full `Received` chain for time gaps

## License

MIT

