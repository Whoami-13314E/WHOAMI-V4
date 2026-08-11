#!/usr/bin/env python3
"""
WHOAMI — Security Assessment Toolkit v3
Structured findings, confidence, evidence and recommendations.

Use ONLY on systems you own or have explicit written authorization to test.
"""

import socket
import ssl
import sys
import json
import getpass
import platform
import concurrent.futures
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import dns.resolver  # pip install dnspython


# =========================================================
# BANNER
# =========================================================

BANNER = r"""
██╗    ██╗██╗  ██╗ ██████╗  █████╗ ███╗   ███╗██╗
██║    ██║██║  ██║██╔═══██╗██╔══██╗████╗ ████║██║
██║ █╗ ██║███████║██║   ██║███████║██╔████╔██║██║
██║███╗██║██╔══██║██║   ██║██╔══██║██║╚██╔╝██║██║
╚███╔███╔╝██║  ██║╚██████╔╝██║  ██║██║ ╚═╝ ██║██║
 ╚══╝╚══╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝
        Security Assessment Toolkit v4
"""


def print_banner():
    print(BANNER)


# =========================================================
# FINDING ENGINE
# =========================================================

FINDING_CATALOG = {
    "PORT-EXPOSURE": {
        "title": "Network service exposed",
        "default_severity": "INFO",
        "confidence": "HIGH",
        "status": "Observed Exposure",
        "why": "A TCP service accepted a connection on the scanned port.",
        "recommendation": "Confirm the service is intentionally exposed and restrict access when it is not required.",
        "reference": "NIST SP 800-41 — Guidelines on Firewalls and Firewall Policy",
    },
    "PORT-RISKY": {
        "title": "Potentially sensitive service exposed",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Observed Exposure",
        "why": "A service commonly associated with cleartext traffic, remote administration, or directly reachable databases is exposed.",
        "recommendation": "Confirm the exposure is intentional, restrict access with firewall/network controls, and use secure service configurations.",
        "reference": "NIST SP 800-41 — Guidelines on Firewalls and Firewall Policy",
    },
    "DNS-NXDOMAIN": {
        "title": "Domain does not resolve",
        "default_severity": "INFO",
        "confidence": "HIGH",
        "status": "Observed Configuration",
        "why": "The requested hostname returned NXDOMAIN.",
        "recommendation": "Verify the hostname and DNS configuration. This is not a security vulnerability by itself.",
        "reference": "RFC 8020 — NXDOMAIN",
    },
    "DNS-NO-AAAA": {
        "title": "No AAAA record observed",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Observed Configuration",
        "why": "No IPv6 address record was observed for the domain.",
        "recommendation": "If IPv6 support is intended, publish an appropriate AAAA record and verify the service is reachable over IPv6.",
        "reference": "RFC 3596 — DNS Extensions for IP Version 6",
    },
    "DNS-SPF-SOFTFAIL": {
        "title": "SPF uses soft-fail",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "The SPF policy uses ~all, which requests a soft failure for unauthorized senders.",
        "recommendation": "Review the SPF policy and use an appropriate enforcement mechanism after validating all legitimate senders.",
        "reference": "RFC 7208 — Sender Policy Framework",
    },
    "DNS-SPF-PASSALL": {
        "title": "SPF permits all senders",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "An SPF record using +all or ?all provides little or no effective restriction on authorized senders.",
        "recommendation": "Review the SPF record and define the legitimate sending infrastructure before applying an appropriate all mechanism.",
        "reference": "RFC 7208 — Sender Policy Framework",
    },
    "DNS-SPF-INCOMPLETE": {
        "title": "SPF record lacks an explicit all mechanism",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "The observed SPF record does not contain an explicit all mechanism.",
        "recommendation": "Review the SPF policy and ensure it ends with an intentional all mechanism.",
        "reference": "RFC 7208 — Sender Policy Framework",
    },
    "DNS-NO-SPF": {
        "title": "No SPF record observed",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "No SPF TXT record was found among the queried TXT records.",
        "recommendation": "If the domain sends email, publish an SPF policy describing its legitimate sending infrastructure.",
        "reference": "RFC 7208 — Sender Policy Framework",
    },
    "DNS-DMARC-NONE": {
        "title": "DMARC policy is monitor-only",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Observed Configuration",
        "why": "The DMARC policy is p=none, which requests monitoring rather than enforcement.",
        "recommendation": "Review DMARC reports and consider moving toward quarantine or reject after validating legitimate mail flows.",
        "reference": "RFC 7489 — DMARC",
    },
    "DNS-NO-DMARC": {
        "title": "No DMARC policy observed",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "No valid DMARC policy was observed at the standard _dmarc hostname.",
        "recommendation": "If the domain sends email, publish and validate a DMARC policy.",
        "reference": "RFC 7489 — DMARC",
    },
    "DNS-DKIM-NOT-FOUND": {
        "title": "DKIM not found at common selectors",
        "default_severity": "LOW",
        "confidence": "LOW",
        "status": "Needs Verification",
        "why": "No DKIM record was found at the small set of common selectors tested.",
        "recommendation": "Verify the domain's actual DKIM selector before concluding that DKIM is absent.",
        "reference": "RFC 6376 — DomainKeys Identified Mail",
    },
    "DNS-NS-SINGLE": {
        "title": "Single nameserver observed",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Availability Weakness",
        "why": "Only one authoritative nameserver was observed in the queried records.",
        "recommendation": "Use multiple authoritative nameservers with appropriate network and geographic diversity.",
        "reference": "RFC 2182 — Selection and Operation of Secondary DNS Servers",
    },
    "DNS-NO-CAA": {
        "title": "No CAA record observed",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Configuration Weakness",
        "why": "No Certification Authority Authorization record was observed for the domain.",
        "recommendation": "Consider publishing CAA records to restrict which certificate authorities may issue certificates for the domain.",
        "reference": "RFC 8659 — DNS Certification Authority Authorization",
    },
    "HTTP-MISSING-HSTS": {
        "title": "Missing HSTS",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The HTTPS response did not include Strict-Transport-Security.",
        "recommendation": "If HTTPS is intended for the site, configure an appropriate Strict-Transport-Security policy after validating all subdomains and HTTPS availability.",
        "reference": "MDN — Strict-Transport-Security",
    },
    "HTTP-HSTS-SHORT": {
        "title": "Short HSTS max-age",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The observed HSTS max-age is shorter than the assessment threshold.",
        "recommendation": "Review the HSTS policy and use a duration appropriate for the deployment.",
        "reference": "MDN — Strict-Transport-Security",
    },
    "HTTP-MISSING-CSP": {
        "title": "Missing Content-Security-Policy",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The response did not include a Content-Security-Policy header.",
        "recommendation": "Consider deploying a carefully tested CSP appropriate for the application.",
        "reference": "MDN — Content-Security-Policy",
    },
    "HTTP-WEAK-CSP": {
        "title": "CSP contains unsafe directives",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Security Weakness",
        "why": "The observed CSP contains unsafe-inline or unsafe-eval, which can reduce the protection CSP provides.",
        "recommendation": "Review whether unsafe-inline or unsafe-eval can be removed and use nonces, hashes, or safer script policies where appropriate.",
        "reference": "MDN — Content-Security-Policy",
    },
    "HTTP-MISSING-XFO": {
        "title": "Missing X-Frame-Options",
        "default_severity": "LOW",
        "confidence": "MEDIUM",
        "status": "Needs Verification",
        "why": "X-Frame-Options was not observed. CSP frame-ancestors may provide equivalent protection.",
        "recommendation": "Check CSP frame-ancestors and configure an appropriate anti-framing policy when needed.",
        "reference": "MDN — X-Frame-Options",
    },
    "HTTP-MISSING-XCTO": {
        "title": "Missing X-Content-Type-Options",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "X-Content-Type-Options was not observed.",
        "recommendation": "Consider setting X-Content-Type-Options: nosniff for responses where MIME sniffing protection is appropriate.",
        "reference": "MDN — X-Content-Type-Options",
    },
    "HTTP-BAD-XCTO": {
        "title": "Unexpected X-Content-Type-Options value",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The header was present but did not use the expected nosniff value.",
        "recommendation": "Review the header and use nosniff where appropriate.",
        "reference": "MDN — X-Content-Type-Options",
    },
    "HTTP-MISSING-REFERRER": {
        "title": "Missing Referrer-Policy",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Potential Privacy/Security Misconfiguration",
        "why": "No Referrer-Policy header was observed.",
        "recommendation": "Consider setting an explicit Referrer-Policy suitable for the application.",
        "reference": "MDN — Referrer-Policy",
    },
    "HTTP-SERVER-DISCLOSURE": {
        "title": "Server header discloses implementation information",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Information Disclosure",
        "why": "The HTTP response exposes a Server header that may reveal implementation details.",
        "recommendation": "Minimize unnecessary server identification information where practical.",
        "reference": "OWASP — Information Exposure",
    },
    "HTTP-POWERED-BY": {
        "title": "X-Powered-By disclosure",
        "default_severity": "LOW",
        "confidence": "HIGH",
        "status": "Information Disclosure",
        "why": "The response exposes an X-Powered-By header that may identify backend technology.",
        "recommendation": "Remove or minimize unnecessary framework identification headers where practical.",
        "reference": "OWASP — Information Exposure",
    },
    "HTTP-COOKIE-FLAGS": {
        "title": "Cookie security attributes missing",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "A Set-Cookie response was observed without one or more common security attributes.",
        "recommendation": "Review whether Secure, HttpOnly and SameSite should be enabled for the cookie.",
        "reference": "OWASP — Session Management Cheat Sheet",
    },
    "HTTP-PLAIN-FINAL": {
        "title": "Final URL uses plain HTTP",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The final URL after redirects remained on HTTP.",
        "recommendation": "For sites that handle sensitive traffic, redirect HTTP to HTTPS and ensure sensitive content is not served over plain HTTP.",
        "reference": "MDN — HTTPS",
    },
    "TLS-EXPIRED": {
        "title": "TLS certificate expired",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Confirmed Certificate Problem",
        "why": "The certificate presented by the service is past its validity period.",
        "recommendation": "Renew and correctly deploy a valid certificate.",
        "reference": "RFC 5280 — Internet X.509 Public Key Infrastructure",
    },
    "TLS-EXPIRING": {
        "title": "TLS certificate expires soon",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Certificate Maintenance Warning",
        "why": "The certificate is approaching its expiration date.",
        "recommendation": "Plan certificate renewal before expiration.",
        "reference": "RFC 5280 — Internet X.509 Public Key Infrastructure",
    },
    "TLS-HOSTNAME": {
        "title": "Certificate hostname mismatch",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Potential Certificate Problem",
        "why": "The requested hostname was not observed in the certificate identity information.",
        "recommendation": "Verify the deployed certificate and ensure the hostname is covered by an appropriate SAN entry.",
        "reference": "RFC 6125 — Service Identity",
    },
    "TLS-LEGACY": {
        "title": "Legacy TLS protocol negotiated",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Confirmed Configuration Weakness",
        "why": "The negotiated protocol is obsolete and should not normally be used for modern HTTPS services.",
        "recommendation": "Disable obsolete TLS versions and support current secure protocol versions.",
        "reference": "RFC 8996 — Deprecating TLS 1.0 and TLS 1.1",
    },
    "TLS-WEAK-CIPHER": {
        "title": "Weak TLS cipher negotiated",
        "default_severity": "HIGH",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The negotiated cipher matches a known weak/obsolete cipher pattern.",
        "recommendation": "Remove obsolete or weak cipher suites and prefer modern authenticated encryption.",
        "reference": "Mozilla — TLS Configuration",
    },
    "TLS-LOW-STRENGTH": {
        "title": "TLS cipher key strength is low",
        "default_severity": "MEDIUM",
        "confidence": "HIGH",
        "status": "Potential Security Misconfiguration",
        "why": "The negotiated cipher reports a key strength below the assessment threshold.",
        "recommendation": "Review the server's cipher configuration and use modern cryptographic suites.",
        "reference": "Mozilla — TLS Configuration",
    },
}


def make_finding(finding_id, severity=None, message="", evidence=None, **extra):
    meta = FINDING_CATALOG.get(finding_id, {})
    return {
        "id": finding_id,
        "severity": severity or meta.get("default_severity", "INFO"),
        "confidence": extra.get("confidence", meta.get("confidence", "MEDIUM")),
        "status": extra.get("status", meta.get("status", "Needs Verification")),
        "title": extra.get("title", meta.get("title", finding_id)),
        "message": message,
        "evidence": evidence or message,
        "why": extra.get("why", meta.get("why", "")),
        "recommendation": extra.get("recommendation", meta.get("recommendation", "")),
        "reference": extra.get("reference", meta.get("reference", "")),
    }


# =========================================================
# MODULE: whoami
# =========================================================

def whoami():
    info = {}
    info["user"] = getpass.getuser()
    info["hostname"] = socket.gethostname()

    try:
        info["local_ip"] = socket.gethostbyname(socket.gethostname())
    except Exception:
        info["local_ip"] = "unresolvable"

    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=5)
        info["public_ip"] = resp.json().get("ip", "unknown")
    except Exception:
        info["public_ip"] = "unavailable (no network or blocked)"

    info["os"] = f"{platform.system()} {platform.release()}"
    info["python_version"] = platform.python_version()
    info["timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    return info


def print_whoami():
    print_banner()
    info = whoami()
    print("=" * 50)
    print("SCANNER ENVIRONMENT (whoami)")
    print("=" * 50)
    for k, v in info.items():
        print(f"  {k:16}: {v}")
    print("=" * 50)
    return info


# =========================================================
# MODULE 1: Port Scanner
# =========================================================

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB"
}

RISKY_PORTS = {
    21: "unencrypted FTP may expose credentials and traffic",
    23: "Telnet transmits traffic without transport encryption",
    3306: "MySQL directly reachable from the network",
    5432: "PostgreSQL directly reachable from the network",
    6379: "Redis directly reachable; authentication and exposure should be reviewed",
    27017: "MongoDB directly reachable; authentication and exposure should be reviewed",
    3389: "RDP is a commonly targeted remote administration service",
}


def grab_banner(host, port, timeout=1.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            if port in (80, 8080):
                s.sendall(
                    f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                )
            elif port in (443, 8443):
                return None
            banner = s.recv(256).decode(errors="ignore").strip()
            return banner if banner else None
    except Exception:
        return None


def scan_port(host, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                return (port, COMMON_PORTS.get(port, "unknown"), True)
    except Exception:
        pass
    return (port, COMMON_PORTS.get(port, "unknown"), False)


def scan_ports(host, ports=None, max_workers=50):
    """
    TCP connect scan with explicit open-port output and conservative findings.
    A port is reported OPEN only when connect_ex() succeeds.
    """
    ports = ports or sorted(COMMON_PORTS)
    open_ports = []

    print("\n" + "=" * 70)
    print("OPEN PORTS — TCP CONNECT SCAN")
    print("=" * 70)
    print(f"Target: {host}")
    print(f"Ports tested: {len(ports)}")
    print("-" * 70)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(scan_port, host, p) for p in ports]
        results = [f.result() for f in concurrent.futures.as_completed(futures)]

    results.sort(key=lambda x: x[0])

    for port, service, is_open in results:
        if is_open:
            entry = {"port": port, "service": service, "state": "OPEN", "protocol": "tcp"}
            open_ports.append(entry)
            print(f"[OPEN] {port}/tcp  {service}")

    if not open_ports:
        print("[NONE] No tested TCP ports were confirmed open.")
    print("=" * 70 + "\n")

    # Banner collection is best-effort and never changes the OPEN state.
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        banner_futures = {
            executor.submit(grab_banner, host, p["port"]): p for p in open_ports
        }
        for fut in concurrent.futures.as_completed(banner_futures):
            p = banner_futures[fut]
            try:
                p["banner"] = fut.result()
            except Exception:
                p["banner"] = None

    findings = []
    for p in open_ports:
        banner_txt = f' — banner: "{p["banner"][:120]}"' if p.get("banner") else ""
        port = p["port"]

        if port in RISKY_PORTS:
            findings.append({
                "severity": "MEDIUM",
                "message": (
                    f"Confirmed open TCP port {port}/{p['protocol']} "
                    f"({p['service']}). {RISKY_PORTS[port]}{banner_txt}"
                ),
                "confidence": "HIGH",
                "evidence": f"TCP connect succeeded on {port}/tcp"
            })
        else:
            findings.append({
                "severity": "INFO",
                "message": (
                    f"Confirmed open TCP port {port}/{p['protocol']} "
                    f"({p['service']}).{banner_txt}"
                ),
                "confidence": "HIGH",
                "evidence": f"TCP connect succeeded on {port}/tcp"
            })

    return {
        "open_ports": open_ports,
        "tested_ports": ports,
        "scan_method": "TCP connect",
        "findings": findings
    }

# =========================================================
# MODULE 2: DNS Analyzer
# =========================================================

def analyze_dns(domain):
    findings = []
    records = {}

    record_types = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME"]

    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except dns.resolver.NoAnswer:
            records[rtype] = []
        except dns.resolver.NXDOMAIN:
            findings.append(
                make_finding(
                    "DNS-NXDOMAIN",
                    message=f"{domain} returned NXDOMAIN.",
                    evidence=f"DNS resolver returned NXDOMAIN for {domain}.",
                )
            )
            return {"records": {}, "findings": findings}
        except Exception as e:
            records[rtype] = []
            findings.append(
                make_finding(
                    "DNS-LOOKUP-ERROR",
                    severity="ERROR",
                    message=f"{rtype} lookup failed for {domain}: {e}",
                    confidence="HIGH",
                    status="Scan Error",
                    title="DNS lookup error",
                    why="The scanner could not complete this DNS query.",
                    recommendation="Retry the scan and check DNS connectivity.",
                    reference="dnspython documentation",
                )
            )

    if records.get("A"):
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"A records: {', '.join(records['A'])}",
                confidence="HIGH",
                status="Observed Information",
                title="A records observed",
                why="IPv4 address records were returned.",
                recommendation="No action required; verify the addresses are expected.",
                reference="RFC 1035 — Domain Names",
            )
        )

    if records.get("AAAA"):
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"AAAA records: {', '.join(records['AAAA'])}",
                confidence="HIGH",
                status="Observed Information",
                title="AAAA records observed",
                why="IPv6 address records were returned.",
                recommendation="Verify the addresses are expected.",
                reference="RFC 3596 — DNS Extensions for IPv6",
            )
        )
    else:
        findings.append(
            make_finding(
                "DNS-NO-AAAA",
                message="No AAAA (IPv6) record observed.",
                evidence="AAAA query returned no answer.",
            )
        )

    if records.get("MX"):
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"Mail routed via: {', '.join(records['MX'])}",
                confidence="HIGH",
                status="Observed Information",
                title="MX records observed",
                why="Mail exchanger records were returned.",
                recommendation="Verify the listed mail exchangers are expected.",
                reference="RFC 1035 — Domain Names",
            )
        )

    txt_records = records.get("TXT", [])
    spf_record = next((t for t in txt_records if "v=spf1" in t.lower()), None)

    if spf_record:
        if "~all" in spf_record:
            findings.append(
                make_finding(
                    "DNS-SPF-SOFTFAIL",
                    message=f"SPF uses soft-fail (~all): {spf_record}",
                    evidence=f"Observed TXT record: {spf_record}",
                )
            )
        elif "+all" in spf_record or "?all" in spf_record:
            findings.append(
                make_finding(
                    "DNS-SPF-PASSALL",
                    message=f"SPF uses {('+all' if '+all' in spf_record else '?all')}: {spf_record}",
                    evidence=f"Observed TXT record: {spf_record}",
                )
            )
        elif "-all" in spf_record:
            findings.append(
                make_finding(
                    "DNS-INFO",
                    severity="INFO",
                    message=f"SPF uses hard-fail (-all): {spf_record}",
                    confidence="HIGH",
                    status="Observed Configuration",
                    title="SPF hard-fail observed",
                    why="The SPF record ends with an explicit hard-fail mechanism.",
                    recommendation="Continue monitoring legitimate senders and SPF syntax.",
                    reference="RFC 7208 — Sender Policy Framework",
                )
            )
        else:
            findings.append(
                make_finding(
                    "DNS-SPF-INCOMPLETE",
                    message=f"SPF record has no explicit all mechanism: {spf_record}",
                    evidence=f"Observed SPF record: {spf_record}",
                )
            )
    else:
        findings.append(
            make_finding(
                "DNS-NO-SPF",
                message=f"No SPF TXT record found among {len(txt_records)} TXT record(s).",
                evidence=f"Queried {len(txt_records)} TXT record(s); no v=spf1 record observed.",
            )
        )

    try:
        dmarc = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc_records = [str(r).strip('"') for r in dmarc]
        dmarc_txt = next((d for d in dmarc_records if "v=DMARC1" in d), None)

        if dmarc_txt:
            if "p=none" in dmarc_txt:
                findings.append(
                    make_finding(
                        "DNS-DMARC-NONE",
                        message=f"DMARC policy is p=none: {dmarc_txt}",
                        evidence=f"Observed _dmarc TXT: {dmarc_txt}",
                    )
                )
            elif "p=quarantine" in dmarc_txt:
                findings.append(
                    make_finding(
                        "DNS-INFO",
                        severity="INFO",
                        message=f"DMARC policy is p=quarantine: {dmarc_txt}",
                        confidence="HIGH",
                        status="Observed Configuration",
                        title="DMARC quarantine policy observed",
                        why="The domain requests quarantine handling for failing mail.",
                        recommendation="Continue monitoring DMARC reports.",
                        reference="RFC 7489 — DMARC",
                    )
                )
            elif "p=reject" in dmarc_txt:
                findings.append(
                    make_finding(
                        "DNS-INFO",
                        severity="INFO",
                        message=f"DMARC policy is p=reject: {dmarc_txt}",
                        confidence="HIGH",
                        status="Observed Configuration",
                        title="DMARC reject policy observed",
                        why="The domain requests rejection handling for failing mail.",
                        recommendation="Continue monitoring DMARC reports and legitimate mail flows.",
                        reference="RFC 7489 — DMARC",
                    )
                )
            else:
                findings.append(
                    make_finding(
                        "DNS-NO-DMARC",
                        severity="MEDIUM",
                        message=f"DMARC record present but policy was unclear: {dmarc_txt}",
                        evidence=f"Observed _dmarc TXT: {dmarc_txt}",
                    )
                )
        else:
            findings.append(
                make_finding(
                    "DNS-NO-DMARC",
                    message=f"_dmarc.{domain} exists but no valid v=DMARC1 record was observed.",
                    evidence=f"TXT records at _dmarc.{domain}: {dmarc_records}",
                )
            )
    except Exception:
        findings.append(
            make_finding(
                "DNS-NO-DMARC",
                message=f"No valid DMARC record observed at _dmarc.{domain}.",
                evidence=f"DNS TXT query for _dmarc.{domain} did not return a valid DMARC record.",
            )
        )

    dkim_hit = None
    for selector in ["default", "google", "selector1", "selector2", "k1", "mail"]:
        try:
            ans = dns.resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            dkim_hit = (selector, str(ans[0])[:60])
            break
        except Exception:
            continue

    if dkim_hit:
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"DKIM found at selector '{dkim_hit[0]}': {dkim_hit[1]}...",
                confidence="HIGH",
                status="Observed Configuration",
                title="DKIM selector observed",
                why="A DKIM record was found at one of the common selectors tested.",
                recommendation="Verify the selector and public key are expected.",
                reference="RFC 6376 — DomainKeys Identified Mail",
            )
        )
    else:
        findings.append(
            make_finding(
                "DNS-DKIM-NOT-FOUND",
                message="No DKIM record found at common selectors (default/google/selector1/selector2/k1/mail).",
                evidence="Common selector queries returned no usable DKIM record.",
            )
        )

    ns_list = records.get("NS", [])
    if len(ns_list) < 2:
        findings.append(
            make_finding(
                "DNS-NS-SINGLE",
                message=f"Only {len(ns_list)} nameserver(s) observed: {', '.join(ns_list) or 'none'}",
                evidence=f"NS records returned: {ns_list or 'none'}",
            )
        )
    else:
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"{len(ns_list)} nameservers: {', '.join(ns_list)}",
                confidence="HIGH",
                status="Observed Configuration",
                title="Multiple nameservers observed",
                why="More than one nameserver was observed.",
                recommendation="Verify nameserver diversity and availability.",
                reference="RFC 2182 — Secondary DNS Servers",
            )
        )

    try:
        caa = dns.resolver.resolve(domain, "CAA")
        caa_records = [str(r) for r in caa]
        records["CAA"] = caa_records
        findings.append(
            make_finding(
                "DNS-INFO",
                severity="INFO",
                message=f"CAA records: {', '.join(caa_records)}",
                confidence="HIGH",
                status="Observed Configuration",
                title="CAA record observed",
                why="CAA records restrict certificate issuance to authorized certificate authorities.",
                recommendation="Verify the listed CAs are expected.",
                reference="RFC 8659 — DNS Certification Authority Authorization",
            )
        )
    except Exception:
        records["CAA"] = []
        findings.append(
            make_finding(
                "DNS-NO-CAA",
                message="No CAA record observed.",
                evidence=f"CAA query for {domain} returned no usable record.",
            )
        )

    return {"records": records, "findings": findings}


# =========================================================
# MODULE 3: HTTP Security Headers
# =========================================================

def check_headers(url):
    findings = []
    header_data = {}

    try:
        resp = requests.get(
            url,
            timeout=8,
            allow_redirects=True,
            headers={"User-Agent": "WHOAMI-SecurityAssessment/3.0"},
        )

        headers = resp.headers
        header_data = dict(headers)

        hsts = headers.get("Strict-Transport-Security")
        if not hsts:
            findings.append(
                make_finding(
                    "HTTP-MISSING-HSTS",
                    message="Strict-Transport-Security header was not observed.",
                    evidence="Strict-Transport-Security: NOT PRESENT",
                )
            )
        else:
            max_age = None
            for part in hsts.split(";"):
                if "max-age" in part.lower():
                    try:
                        max_age = int(part.strip().split("=")[1])
                    except Exception:
                        pass

            if max_age is not None and max_age < 15552000:
                findings.append(
                    make_finding(
                        "HTTP-HSTS-SHORT",
                        message=f"HSTS max-age is {max_age}s (~{max_age // 86400} days): {hsts}",
                        evidence=f"Strict-Transport-Security: {hsts}",
                    )
                )
            else:
                findings.append(
                    make_finding(
                        "HTTP-INFO",
                        severity="INFO",
                        message=f"HSTS configured: {hsts}",
                        confidence="HIGH",
                        status="Observed Configuration",
                        title="HSTS observed",
                        why="The response contains an HSTS policy.",
                        recommendation="Verify the policy matches the deployment requirements.",
                        reference="MDN — Strict-Transport-Security",
                    )
                )

        csp = headers.get("Content-Security-Policy")
        if not csp:
            findings.append(
                make_finding(
                    "HTTP-MISSING-CSP",
                    message="Content-Security-Policy header was not observed.",
                    evidence="Content-Security-Policy: NOT PRESENT",
                )
            )
        elif "unsafe-inline" in csp or "unsafe-eval" in csp:
            findings.append(
                make_finding(
                    "HTTP-WEAK-CSP",
                    message=f"CSP contains unsafe-inline/unsafe-eval: {csp[:180]}",
                    evidence=f"Content-Security-Policy: {csp[:180]}",
                )
            )
        else:
            findings.append(
                make_finding(
                    "HTTP-INFO",
                    severity="INFO",
                    message=f"CSP configured: {csp[:180]}",
                    confidence="HIGH",
                    status="Observed Configuration",
                    title="Content-Security-Policy observed",
                    why="The response contains a CSP without the two simple unsafe directives checked by this module.",
                    recommendation="Review the full policy for application-specific requirements.",
                    reference="MDN — Content-Security-Policy",
                )
            )

        xfo = headers.get("X-Frame-Options")
        if not xfo:
            findings.append(
                make_finding(
                    "HTTP-MISSING-XFO",
                    message="X-Frame-Options header was not observed; CSP frame-ancestors was not evaluated as an equivalent here.",
                    evidence="X-Frame-Options: NOT PRESENT",
                )
            )
        else:
            findings.append(
                make_finding(
                    "HTTP-INFO",
                    severity="INFO",
                    message=f"X-Frame-Options: {xfo}",
                    confidence="HIGH",
                    status="Observed Configuration",
                    title="X-Frame-Options observed",
                    why="The response contains an X-Frame-Options policy.",
                    recommendation="Verify the policy matches the intended framing behavior.",
                    reference="MDN — X-Frame-Options",
                )
            )

        xcto = headers.get("X-Content-Type-Options")
        if not xcto:
            findings.append(
                make_finding(
                    "HTTP-MISSING-XCTO",
                    message="X-Content-Type-Options header was not observed.",
                    evidence="X-Content-Type-Options: NOT PRESENT",
                )
            )
        elif xcto.lower().strip() != "nosniff":
            findings.append(
                make_finding(
                    "HTTP-BAD-XCTO",
                    message=f"X-Content-Type-Options has unexpected value: {xcto}",
                    evidence=f"X-Content-Type-Options: {xcto}",
                )
            )
        else:
            findings.append(
                make_finding(
                    "HTTP-INFO",
                    severity="INFO",
                    message="X-Content-Type-Options: nosniff",
                    confidence="HIGH",
                    status="Observed Configuration",
                    title="MIME sniffing protection observed",
                    why="The response sets X-Content-Type-Options to nosniff.",
                    recommendation="No action required for this check.",
                    reference="MDN — X-Content-Type-Options",
                )
            )

        rp = headers.get("Referrer-Policy")
        if not rp:
            findings.append(
                make_finding(
                    "HTTP-MISSING-REFERRER",
                    message="Referrer-Policy header was not observed.",
                    evidence="Referrer-Policy: NOT PRESENT",
                )
            )
        else:
            findings.append(
                make_finding(
                    "HTTP-INFO",
                    severity="INFO",
                    message=f"Referrer-Policy: {rp}",
                    confidence="HIGH",
                    status="Observed Configuration",
                    title="Referrer-Policy observed",
                    why="The response contains an explicit Referrer-Policy.",
                    recommendation="Verify the policy matches privacy and application requirements.",
                    reference="MDN — Referrer-Policy",
                )
            )

        if "Server" in headers:
            server_val = headers["Server"]
            findings.append(
                make_finding(
                    "HTTP-SERVER-DISCLOSURE",
                    message=f'Server header discloses: "{server_val}"',
                    evidence=f"Server: {server_val}",
                )
            )

        if "X-Powered-By" in headers:
            findings.append(
                make_finding(
                    "HTTP-POWERED-BY",
                    message=f'X-Powered-By discloses backend stack: "{headers["X-Powered-By"]}"',
                    evidence=f'X-Powered-By: {headers["X-Powered-By"]}',
                )
            )

        raw_cookies = (
            resp.raw.headers.get_all("Set-Cookie")
            if hasattr(resp.raw.headers, "get_all")
            else ([headers.get("Set-Cookie")] if headers.get("Set-Cookie") else [])
        )

        for ck in raw_cookies or []:
            if not ck:
                continue

            name = ck.split("=")[0]
            issues = []

            if "Secure" not in ck:
                issues.append("missing Secure")
            if "HttpOnly" not in ck:
                issues.append("missing HttpOnly")
            if "SameSite" not in ck:
                issues.append("missing SameSite")

            if issues:
                findings.append(
                    make_finding(
                        "HTTP-COOKIE-FLAGS",
                        message=f"Cookie '{name}': {', '.join(issues)}",
                        evidence=f"Set-Cookie: {ck[:180]}",
                    )
                )
            else:
                findings.append(
                    make_finding(
                        "HTTP-INFO",
                        severity="INFO",
                        message=f"Cookie '{name}' has Secure/HttpOnly/SameSite attributes.",
                        confidence="HIGH",
                        status="Observed Configuration",
                        title="Cookie security attributes observed",
                        why="The inspected cookie contains the three common attributes checked by this module.",
                        recommendation="Verify the attributes are appropriate for the application's cookie purpose.",
                        reference="OWASP — Session Management Cheat Sheet",
                    )
                )

        if resp.url.startswith("http://"):
            findings.append(
                make_finding(
                    "HTTP-PLAIN-FINAL",
                    message=f"Final URL after redirects is still plain HTTP: {resp.url}",
                    evidence=f"Final response URL: {resp.url}",
                )
            )

        if resp.history:
            chain = " -> ".join([r.url for r in resp.history] + [resp.url])
            findings.append(
                make_finding(
                    "HTTP-INFO",
                    severity="INFO",
                    message=f"Redirect chain ({len(resp.history)} hop(s)): {chain}",
                    confidence="HIGH",
                    status="Observed Information",
                    title="HTTP redirect chain observed",
                    why="The request followed one or more HTTP redirects.",
                    recommendation="Verify redirects are intentional and terminate at the expected HTTPS endpoint.",
                    reference="MDN — HTTP redirections",
                )
            )

        findings.append(
            make_finding(
                "HTTP-INFO",
                severity="INFO",
                message=(
                    f"HTTP status {resp.status_code}, {len(resp.content)} bytes, "
                    f"content-type: {headers.get('Content-Type', 'unspecified')}"
                ),
                confidence="HIGH",
                status="Observed Information",
                title="HTTP response metadata",
                why="Basic response metadata was collected.",
                recommendation="No action required; this is informational.",
                reference="HTTP Semantics — RFC 9110",
            )
        )

    except requests.exceptions.SSLError as e:
        findings.append(
            make_finding(
                "TLS-CONNECTION-ERROR",
                severity="HIGH",
                message=f"SSL error connecting to {url}: {e}",
                confidence="HIGH",
                status="Connection Verification Problem",
                title="TLS connection verification failed",
                why="The HTTPS connection could not be verified successfully.",
                recommendation="Verify the certificate chain, hostname and TLS configuration.",
                reference="RFC 5280 — X.509 Public Key Infrastructure",
            )
        )
    except requests.exceptions.RequestException as e:
        findings.append(
            make_finding(
                "HTTP-CONNECTION-ERROR",
                severity="ERROR",
                message=f"Could not connect to {url}: {e}",
                confidence="HIGH",
                status="Scan Error",
                title="HTTP connection failed",
                why="The scanner could not complete the HTTP request.",
                recommendation="Retry and verify network connectivity.",
                reference="Requests documentation",
            )
        )

    return {"headers": header_data, "findings": findings}


# =========================================================
# MODULE 4: SSL/TLS Analyzer
# =========================================================

def analyze_ssl(host, port=443):
    findings = []
    cert_info = {}

    try:
        ctx = ssl.create_default_context()

        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                cipher = ssock.cipher()

                not_after = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                not_before = datetime.strptime(
                    cert["notBefore"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                days_left = (not_after - datetime.now(timezone.utc)).days

                san = cert.get("subjectAltName", [])
                san_list = [v for k, v in san if k == "DNS"]

                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))

                cert_info = {
                    "subject": subject,
                    "issuer": issuer,
                    "not_before": str(not_before),
                    "not_after": str(not_after),
                    "protocol": protocol,
                    "cipher": cipher[0] if cipher else None,
                    "san": san_list,
                }

                cn = subject.get("commonName", "?")
                issuer_org = issuer.get(
                    "organizationName", issuer.get("commonName", "?")
                )

                if days_left < 0:
                    findings.append(
                        make_finding(
                            "TLS-EXPIRED",
                            message=(
                                f"Certificate for CN={cn} expired "
                                f"{abs(days_left)} days ago ({not_after.date()}), "
                                f"issued by {issuer_org}"
                            ),
                            evidence=f"notAfter={not_after.isoformat()}",
                        )
                    )
                elif days_left < 14:
                    findings.append(
                        make_finding(
                            "TLS-EXPIRING",
                            severity="HIGH",
                            message=(
                                f"Certificate for CN={cn} expires in {days_left} days "
                                f"({not_after.date()}), issued by {issuer_org}"
                            ),
                            evidence=f"notAfter={not_after.isoformat()}",
                            recommendation="Renew the certificate before expiration.",
                        )
                    )
                elif days_left < 30:
                    findings.append(
                        make_finding(
                            "TLS-EXPIRING",
                            message=(
                                f"Certificate for CN={cn} expires in {days_left} days "
                                f"({not_after.date()}), issued by {issuer_org}"
                            ),
                            evidence=f"notAfter={not_after.isoformat()}",
                        )
                    )
                else:
                    findings.append(
                        make_finding(
                            "TLS-INFO",
                            severity="INFO",
                            message=(
                                f"Certificate for CN={cn} valid until {not_after.date()} "
                                f"({days_left} days remaining), issued by {issuer_org}"
                            ),
                            confidence="HIGH",
                            status="Observed Configuration",
                            title="TLS certificate valid",
                            why="The certificate is currently within its validity period.",
                            recommendation="Continue normal certificate lifecycle monitoring.",
                            reference="RFC 5280 — X.509 Public Key Infrastructure",
                        )
                    )

                if host not in san_list and cn != host:
                    findings.append(
                        make_finding(
                            "TLS-HOSTNAME",
                            message=f"Hostname '{host}' was not observed in certificate SAN list.",
                            evidence=f"SAN entries: {san_list}; CN: {cn}",
                        )
                    )

                if protocol in ("TLSv1", "TLSv1.1"):
                    findings.append(
                        make_finding(
                            "TLS-LEGACY",
                            message=f"Negotiated legacy protocol: {protocol}",
                            evidence=f"Negotiated TLS protocol: {protocol}",
                        )
                    )
                elif protocol in ("SSLv3", "SSLv2"):
                    findings.append(
                        make_finding(
                            "TLS-LEGACY",
                            message=f"Negotiated obsolete protocol: {protocol}",
                            evidence=f"Negotiated protocol: {protocol}",
                        )
                    )
                else:
                    findings.append(
                        make_finding(
                            "TLS-INFO",
                            severity="INFO",
                            message=f"Negotiated protocol: {protocol}",
                            confidence="HIGH",
                            status="Observed Configuration",
                            title="TLS protocol observed",
                            why="The TLS handshake negotiated the reported protocol.",
                            recommendation="Verify the protocol is included in your approved TLS baseline.",
                            reference="Mozilla — TLS Configuration",
                        )
                    )

                if cipher:
                    cname, cproto, cbits = cipher

                    if any(
                        weak in cname
                        for weak in ["RC4", "DES", "MD5", "NULL", "EXPORT"]
                    ):
                        findings.append(
                            make_finding(
                                "TLS-WEAK-CIPHER",
                                message=f"Weak cipher negotiated: {cname} ({cbits}-bit)",
                                evidence=f"Cipher={cname}; protocol={cproto}; bits={cbits}",
                            )
                        )
                    elif cbits < 128:
                        findings.append(
                            make_finding(
                                "TLS-LOW-STRENGTH",
                                message=f"Cipher strength below 128 bits: {cname} ({cbits}-bit)",
                                evidence=f"Cipher={cname}; bits={cbits}",
                            )
                        )
                    else:
                        findings.append(
                            make_finding(
                                "TLS-INFO",
                                severity="INFO",
                                message=f"Negotiated cipher: {cname} ({cbits}-bit)",
                                confidence="HIGH",
                                status="Observed Configuration",
                                title="TLS cipher observed",
                                why="The TLS handshake negotiated the reported cipher.",
                                recommendation="Verify the cipher is included in your approved TLS baseline.",
                                reference="Mozilla — TLS Configuration",
                            )
                        )

                if len(san_list) > 1:
                    findings.append(
                        make_finding(
                            "TLS-INFO",
                            severity="INFO",
                            message=f"Certificate covers {len(san_list)} SAN entries.",
                            confidence="HIGH",
                            status="Observed Information",
                            title="Certificate SAN entries observed",
                            why="The certificate contains multiple DNS SAN entries.",
                            recommendation="Verify all SAN entries are expected.",
                            reference="RFC 5280 — X.509 Public Key Infrastructure",
                        )
                    )

    except ssl.SSLCertVerificationError as e:
        findings.append(
            make_finding(
                "TLS-CONNECTION-ERROR",
                severity="HIGH",
                message=f"Certificate verification failed for {host}:{port}: {e}",
                confidence="HIGH",
                status="Certificate Verification Problem",
                title="Certificate verification failed",
                why="The TLS certificate could not be verified by the local trust store.",
                recommendation="Review the certificate chain, hostname and trust configuration.",
                reference="RFC 5280 — X.509 Public Key Infrastructure",
            )
        )
    except socket.timeout:
        findings.append(
            make_finding(
                "TLS-CONNECTION-ERROR",
                severity="ERROR",
                message=f"Connection to {host}:{port} timed out during TLS handshake.",
                confidence="HIGH",
                status="Scan Error",
                title="TLS handshake timeout",
                why="The scanner did not receive a TLS response within the timeout.",
                recommendation="Retry and verify network reachability.",
                reference="TLS documentation",
            )
        )
    except ConnectionRefusedError:
        findings.append(
            make_finding(
                "TLS-CONNECTION-ERROR",
                severity="ERROR",
                message=f"Connection refused on {host}:{port}.",
                confidence="HIGH",
                status="Scan Error",
                title="TLS connection refused",
                why="The target refused the TCP connection.",
                recommendation="Verify the service is listening and reachable.",
                reference="TCP/IP documentation",
            )
        )
    except Exception as e:
        findings.append(
            make_finding(
                "TLS-CONNECTION-ERROR",
                severity="ERROR",
                message=f"SSL/TLS check failed for {host}:{port}: {e}",
                confidence="HIGH",
                status="Scan Error",
                title="TLS check failed",
                why="The scanner could not complete the TLS assessment.",
                recommendation="Retry and review the underlying connection error.",
                reference="Python ssl documentation",
            )
        )

    return {"certificate": cert_info, "findings": findings}


# =========================================================
# MODULE 5: Report Generator
# =========================================================

SEVERITY_ORDER = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2,
    "INFO": 3,
    "ERROR": 4,
}


def generate_report(target, results, output_format="text"):
    all_findings = []

    for module, data in results.items():
        for f in data.get("findings", []):
            all_findings.append({"module": module, **f})

    all_findings.sort(
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "ERROR"), 5)
    )

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
        "ERROR": 0,
    }

    for f in all_findings:
        sev = f.get("severity", "ERROR")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    scan_date = datetime.now(timezone.utc).isoformat()

    if output_format == "json":
        report = {
            "tool": "WHOAMI Security Assessment Toolkit",
            "version": "3.0",
            "target": target,
            "scan_date": scan_date,
            "summary": severity_counts,
            "findings": all_findings,
            "raw_results": results,
        }
        return json.dumps(report, indent=2, default=str)

    lines = [
        "=" * 78,
        "WHOAMI — SECURITY ASSESSMENT REPORT",
        f"Target: {target}",
        f"Date: {scan_date}",
        "=" * 78,
        "",
        "SUMMARY",
        "-" * 78,
    ]

    for sev in ["HIGH", "MEDIUM", "LOW", "INFO", "ERROR"]:
        if severity_counts.get(sev):
            lines.append(f"  {sev:8}: {severity_counts[sev]}")

    lines += [
        "",
        "DETAILED FINDINGS",
        "-" * 78,
    ]

    for f in all_findings:
        lines += [
            "",
            f"[{f['severity']}] {f.get('id', 'N/A')} — {f.get('title', 'Finding')}",
            f"Module      : {f.get('module', 'unknown')}",
            f"Confidence  : {f.get('confidence', 'UNKNOWN')}",
            f"Status      : {f.get('status', 'UNKNOWN')}",
            f"Finding     : {f.get('message', '')}",
            f"Evidence    : {f.get('evidence', '')}",
            f"Why it      : {f.get('why', '')}",
            f"Recommend.  : {f.get('recommendation', '')}",
            f"Reference   : {f.get('reference', '')}",
        ]

    lines += [
        "",
        "=" * 78,
        "Important: Findings are assessment results, not proof of compromise.",
        "Verify findings manually before taking action.",
        "=" * 78,
    ]

    return "\n".join(lines)


# =========================================================
# ORCHESTRATION
# =========================================================

def run_full_assessment(target, output_format="text", save_path=None):
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = parsed.hostname or target

    print(f"[*] Starting assessment of {host} ...\n")
    results = {}

    print("[*] Running port scan...")
    results["port_scan"] = scan_ports(host)

    print("[*] Running DNS analysis...")
    try:
        results["dns_analysis"] = analyze_dns(host)
    except Exception as e:
        results["dns_analysis"] = {
            "records": {},
            "findings": [
                make_finding(
                    "DNS-LOOKUP-ERROR",
                    severity="ERROR",
                    message=str(e),
                )
            ],
        }

    open_ports = [p["port"] for p in results["port_scan"]["open_ports"]]

    if any(p in open_ports for p in (80, 8080, 443)):
        print("[*] Checking HTTP security headers...")
        scheme = "https" if 443 in open_ports else "http"
        http_port = 443 if 443 in open_ports else (8080 if 8080 in open_ports else 80)
        default_port = "" if http_port in (80, 443) else f":{http_port}"
        results["http_headers"] = check_headers(f"{scheme}://{host}{default_port}")

    if 443 in open_ports:
        print("[*] Analyzing SSL/TLS configuration...")
        results["ssl_analysis"] = analyze_ssl(host)

    report = generate_report(host, results, output_format)

    if save_path:
        with open(save_path, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"\n[*] Report saved to {save_path}")

    return report


# =========================================================
# CLI
# =========================================================

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_banner()
        print("Usage: python scan.py <host|whoami> [--json] [--output FILE]")
        sys.exit(1)

    target = sys.argv[1]

    if target == "whoami":
        print_whoami()
        sys.exit(0)

    print_banner()

    fmt = "json" if "--json" in sys.argv else "text"

    save_path = None
    if "--output" in sys.argv:
        idx = sys.argv.index("--output")

        if idx + 1 >= len(sys.argv):
            print("Error: --output requires a filename")
            sys.exit(1)

        save_path = sys.argv[idx + 1]

    confirm = input(
        f"Confirm you are authorized to scan '{target}' (yes/no): "
    )

    if confirm.lower() != "yes":
        print("Aborted.")
        sys.exit(0)

    print("\n" + run_full_assessment(target, fmt, save_path))
