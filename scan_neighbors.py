#!/usr/bin/env python3
"""Scan the server's /24 neighbourhood for REALITY dest/SNI candidates.

Probes every host in a /24 for port 443, performs a TLS handshake
(offering h2 + http/1.1 ALPN), extracts the certificate SANs, and
keeps candidates that speak TLS 1.3 + h2. For each candidate domain
it then verifies that DNS resolution includes an IP inside the same
/24 and that an HTTPS request to the domain succeeds.

Zero third-party dependencies: SAN extraction uses `cryptography`
when available, otherwise falls back to a minimal DER parser for the
subjectAltName extension.

Usage:
    python3 scan_neighbors.py                 # auto-detect public IP /24
    python3 scan_neighbors.py 203.0.113.0/24  # explicit network
    python3 scan_neighbors.py --json          # machine-readable output
"""

import argparse
import concurrent.futures
import ipaddress
import json
import socket
import ssl
import sys
import urllib.request

# ---------------------------------------------------------------------------
# Minimal DER parser for the subjectAltName extension (fallback path).
# Only walks the certificate structure far enough to find extension
# OID 2.5.29.17 and pull out dNSName entries (context tag [2]).
# ---------------------------------------------------------------------------

def _read_len(data, pos):
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    n = first & 0x7F
    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def _read_tlv(data, pos):
    tag = data[pos]
    pos += 1
    # Multi-byte tags are not expected in certificates we care about.
    length, pos = _read_len(data, pos)
    return tag, pos, length, pos + length


def _oid_to_str(content):
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def sans_from_der_fallback(der):
    """Extract dNSName SANs from a DER certificate without dependencies."""
    try:
        # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, ... }
        _, pos, _, _ = _read_tlv(der, 0)
        # TBSCertificate ::= SEQUENCE { [0] version?, serial, signature,
        #   issuer, validity, subject, subjectPublicKeyInfo,
        #   [1] issuerUniqueID?, [2] subjectUniqueID?, [3] extensions? }
        _, pos, _, tbs_end = _read_tlv(der, pos)
        while pos < tbs_end:
            tag, start, length, end = _read_tlv(der, pos)
            if tag == 0xA3:  # [3] extensions wrapper
                # Inside: SEQUENCE OF Extension
                _, p, _, _ = _read_tlv(der, start)
                while p < end:
                    _, ext_start, _, ext_end = _read_tlv(der, p)
                    oid_tag, oid_start, oid_len, oid_end = _read_tlv(der, ext_start)
                    if oid_tag == 0x06 and _oid_to_str(der[oid_start:oid_start + oid_len]) == "2.5.29.17":
                        # Next element (skipping optional critical BOOLEAN)
                        q = oid_end
                        q_tag, q_start, _, q_end = _read_tlv(der, q)
                        if q_tag == 0x01:  # critical flag
                            q_tag, q_start, _, q_end = _read_tlv(der, q_end)
                        # OCTET STRING wrapping GeneralNames SEQUENCE
                        _, gn_start, _, gn_end = _read_tlv(der, q_start)
                        names = []
                        r = gn_start
                        while r < gn_end:
                            r_tag, r_start, r_len, r_end = _read_tlv(der, r)
                            if r_tag == 0x82:  # dNSName [2] IA5String
                                names.append(der[r_start:r_start + r_len].decode("ascii", "replace"))
                            r = r_end
                        return names
                    p = ext_end
            pos = end
    except Exception:
        return []
    return []


def sans_from_der(der):
    """Extract dNSName SANs, preferring `cryptography` when installed."""
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            return ext.value.get_values_for_type(x509.DNSName)
        except Exception:
            return []
    except ImportError:
        return sans_from_der_fallback(der)


# ---------------------------------------------------------------------------
# Probing
# ---------------------------------------------------------------------------

def probe(ip, timeout=3.0):
    """TLS-handshake one IP on 443; return dict or None."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((str(ip), 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=None) as tls:
                der = tls.getpeercert(binary_form=True)
                return {
                    "ip": str(ip),
                    "tls": tls.version(),
                    "alpn": tls.selected_alpn_protocol(),
                    "sans": sans_from_der(der) if der else [],
                }
    except Exception:
        return None


def resolve_ips(domain):
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


def https_ok(domain, timeout=8):
    try:
        req = urllib.request.Request(
            f"https://{domain}/", headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        # 4xx still proves a live HTTPS site behind the name.
        return exc.code
    except Exception:
        return None


def detect_public_network():
    """Best-effort: ask a public echo service for our egress IP."""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=8) as resp:
                ip = resp.read().decode().strip()
            return ipaddress.ip_network(f"{ip}/24", strict=False)
        except Exception:
            continue
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("network", nargs="?", help="network to scan, e.g. 203.0.113.0/24 (default: auto-detect)")
    parser.add_argument("--workers", type=int, default=20, help="probe concurrency (default 20)")
    parser.add_argument("--timeout", type=float, default=3.0, help="per-host TLS timeout seconds (default 3)")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    parser.add_argument("--no-verify", action="store_true", help="skip DNS/HTTPS verification of candidates")
    args = parser.parse_args()

    if args.network:
        try:
            network = ipaddress.ip_network(args.network, strict=False)
        except ValueError as exc:
            print(f"invalid network: {exc}", file=sys.stderr)
            return 2
    else:
        network = detect_public_network()
        if network is None:
            print("could not auto-detect public IP; pass a network explicitly, e.g. 203.0.113.0/24", file=sys.stderr)
            return 2

    hosts = list(network.hosts())
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for item in pool.map(lambda ip: probe(ip, args.timeout), hosts):
            if item:
                results.append(item)
    results.sort(key=lambda r: ipaddress.ip_address(r["ip"]))

    # Candidate domains: TLS 1.3 + h2, non-wildcard SAN.
    candidates = {}
    for item in results:
        if item["tls"] != "TLSv1.3" or item["alpn"] != "h2":
            continue
        for name in item["sans"]:
            if name.startswith("*.") or name.endswith(".internal"):
                continue
            candidates.setdefault(name, {"domain": name, "seen_on": []})["seen_on"].append(item["ip"])

    verified = []
    for cand in candidates.values():
        entry = dict(cand)
        if not args.no_verify:
            ips = resolve_ips(cand["domain"])
            entry["dns_ips"] = ips
            entry["dns_in_network"] = any(
                ipaddress.ip_address(ip) in network for ip in ips
                if ":" not in ip  # IPv4 membership only
            )
            entry["https_status"] = https_ok(cand["domain"])
            entry["recommended"] = bool(entry["dns_in_network"] and entry["https_status"])
        verified.append(entry)
    verified.sort(key=lambda e: (not e.get("recommended", False), e["domain"]))

    if args.json:
        print(json.dumps({"network": str(network), "open_443": results, "candidates": verified}, indent=2))
        return 0

    print(f"network {network}: {len(results)} hosts answer TLS on 443")
    for item in results:
        print(f"  {item['ip']:<16} {item['tls']:<8} {str(item['alpn']):<9} {', '.join(item['sans'][:4])}")
    print()
    if not verified:
        print("no TLS1.3+h2 candidates found; try a neighbouring /24 or lower the bar manually")
        return 0
    print("candidates (TLS1.3 + h2):")
    for entry in verified:
        mark = "*" if entry.get("recommended") else " "
        extra = ""
        if not args.no_verify:
            extra = f" dns={','.join(entry['dns_ips']) or '-'} https={entry['https_status']}"
        print(f" {mark} {entry['domain']:<40} seen_on={','.join(entry['seen_on'])}{extra}")
    print()
    print("* = DNS resolves inside the scanned /24 and HTTPS answers: preferred dest/SNI choice")
    return 0


if __name__ == "__main__":
    sys.exit(main())
