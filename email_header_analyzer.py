#!/usr/bin/env python3
"""Phishing Email Header Analyzer.

Parses a raw .eml file and scores it for phishing indicators:
SPF / DKIM / DMARC results, sender mismatches and suspicious links.
Offline only: it reads the results the receiving mail server recorded
in the Authentication-Results header and does not do DNS lookups.
"""
import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
              "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
DOMAIN_IN_NAME_RE = re.compile(r"\b([a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
IP_IN_RECEIVED_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")


class LinkParser(HTMLParser):
    """Collects (href, visible text) pairs from HTML anchors."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def addr_domain(value):
    """Domain part of an address header value, lowercased."""
    return parseaddr(value or "")[1].rpartition("@")[2].lower()


def base_domain(domain):
    """Naive registered domain (last two labels). Does not handle co.uk etc."""
    return ".".join(domain.split(".")[-2:]) if domain else ""


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def get_auth_results(msg):
    """Return {'spf': 'pass', 'dkim': 'fail', 'dmarc': ...} (None if absent)."""
    text = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    results = {}
    for name in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{name}=(\w+)", text, re.I)
        results[name] = m.group(1).lower() if m else None
    if results["spf"] is None:
        received_spf = str(msg.get("Received-SPF", "")).split()
        if received_spf:
            results["spf"] = received_spf[0].lower()
    return results


def get_bodies(msg):
    """Yield (content_type, text) for text parts."""
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                yield ctype, part.get_content()
            except (LookupError, UnicodeDecodeError):
                continue


def extract_links(msg):
    """Return list of (href, display_text_or_None)."""
    links = []
    for ctype, text in get_bodies(msg):
        if ctype == "text/html":
            parser = LinkParser()
            parser.feed(text)
            links.extend(parser.links)
        else:
            links.extend((u, None) for u in URL_RE.findall(text))
    return links


def analyze(msg):
    findings = []  # (severity, points, message)

    def add(sev, pts, text):
        findings.append({"severity": sev, "points": pts, "message": text})

    from_hdr = str(msg.get("From", ""))
    from_name, from_addr = parseaddr(from_hdr)
    from_dom = addr_domain(from_hdr)

    # 1. Authentication results
    auth = get_auth_results(msg)
    weights = {"spf": 25, "dkim": 25, "dmarc": 30}
    for name, result in auth.items():
        label = name.upper()
        if result is None:
            add("low", 10, f"{label}: no result recorded in headers")
        elif result == "pass":
            add("info", 0, f"{label}: pass")
        elif result in ("fail", "hardfail"):
            add("high", weights[name], f"{label}: FAIL")
        elif result in ("softfail", "permerror", "temperror"):
            add("medium", 15, f"{label}: {result}")
        else:  # none, neutral, policy ...
            add("low", 10, f"{label}: {result}")

    # 2. Sender consistency
    reply_dom = addr_domain(msg.get("Reply-To"))
    if reply_dom and base_domain(reply_dom) != base_domain(from_dom):
        add("high", 20, f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})")

    rpath_dom = addr_domain(msg.get("Return-Path"))
    if rpath_dom and base_domain(rpath_dom) != base_domain(from_dom):
        add("medium", 10, f"Return-Path domain ({rpath_dom}) differs from From domain ({from_dom})")

    mid_dom = str(msg.get("Message-ID", "")).strip("<>").rpartition("@")[2].lower()
    if mid_dom and base_domain(mid_dom) != base_domain(from_dom):
        add("low", 5, f"Message-ID domain ({mid_dom}) differs from From domain ({from_dom})")

    m = DOMAIN_IN_NAME_RE.search(from_name or "")
    if m and base_domain(m.group(0).lower()) != base_domain(from_dom):
        add("high", 15, f"Display name contains a domain ({m.group(0)}) that does not match the sender domain")

    # 3. Links
    seen = set()
    for href, text in extract_links(msg):
        if not href or href in seen or not href.lower().startswith(("http://", "https://")):
            continue
        seen.add(href)
        host = host_of(href)
        if IP_RE.match(host):
            add("high", 20, f"Link points to a raw IP address: {href}")
        if host.startswith("xn--") or ".xn--" in host:
            add("medium", 15, f"Link uses punycode (possible look-alike domain): {href}")
        if host in SHORTENERS:
            add("medium", 10, f"Link uses a URL shortener: {href}")
        if href.lower().startswith("http://"):
            add("low", 5, f"Link is not HTTPS: {href}")
        if text:
            shown = URL_RE.search(text)
            if shown and base_domain(host_of(shown.group(0))) != base_domain(host):
                add("high", 25, f"Link text shows {host_of(shown.group(0))} but goes to {host}")

    score = min(100, sum(f["points"] for f in findings))
    verdict = "HIGH RISK" if score >= 60 else "MEDIUM RISK" if score >= 30 else "LOW RISK"

    hops = msg.get_all("Received") or []
    origin_ip = None
    if hops:
        ip = IP_IN_RECEIVED_RE.search(str(hops[-1]))
        origin_ip = ip.group(1) if ip else None

    return {
        "from": from_hdr,
        "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "subject": str(msg.get("Subject", "")),
        "received_hops": len(hops),
        "originating_ip": origin_ip,
        "authentication": auth,
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }


def print_report(result):
    print(f"Subject        : {result['subject']}")
    print(f"From           : {result['from']}")
    print(f"Reply-To       : {result['reply_to'] or '-'}")
    print(f"Return-Path    : {result['return_path'] or '-'}")
    print(f"Received hops  : {result['received_hops']}")
    print(f"Originating IP : {result['originating_ip'] or 'unknown'}")
    print("-" * 60)
    for f in sorted(result["findings"], key=lambda x: -x["points"]):
        print(f"[{f['severity'].upper():6}] +{f['points']:<3} {f['message']}")
    print("-" * 60)
    print(f"Risk score: {result['score']}/100  ->  {result['verdict']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Score an .eml file for phishing indicators.")
    ap.add_argument("eml", help="path to a raw .eml file")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a text report")
    args = ap.parse_args(argv)

    with open(args.eml, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)
    result = analyze(msg)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)
    return 2 if result["score"] >= 60 else 1 if result["score"] >= 30 else 0


if __name__ == "__main__":
    sys.exit(main())
