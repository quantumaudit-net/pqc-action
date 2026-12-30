"""
Real Live Domain / TLS Hybrid Post-Quantum Prober using OpenSSL 3.5+ / 4.x native
FIPS 203 ML-KEM & FIPS 204 ML-DSA support.

Features:
  - Single & parallel multi-domain batching with custom host:port (:443, :465, :993, :8443, etc.)
  - Strict SSRF protection blocking loopback / RFC1918 / link-local / multicast IPs unless allow_local=True
  - Negotiates real TLS 1.3 hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024)
  - Detects legacy TLS 1.2 downgrade availability
  - Parses full leaf certificate metadata (key type, bit length, signature algorithm, issuer, expiry)
"""
import base64
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from crypto_rules import ALGO_CATALOG, REMEDIATION_SNIPPETS

logger = logging.getLogger("QuantumAudit.TLSProber")

PQC_GROUP_PREFERENCE = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X448MLKEM1024:"
    "MLKEM1024:MLKEM768:MLKEM512:X25519:P-256:P-384"
)
CNSA_LEVEL5_GROUPS = "SecP384r1MLKEM1024:MLKEM1024:X448MLKEM1024"
CLASSICAL_BASELINE_GROUPS = "X25519:P-256:P-384"
# RFC 10024 / TLS 1.3 exact wire key-share sizes: (client_key_share_bytes, server_key_share_bytes)
KEX_WIRE_BYTES: Dict[str, Tuple[int, int]] = {
    "X25519MLKEM768": (1216, 1120),
    "SECP256R1MLKEM768": (1249, 1153),
    "SECP384R1MLKEM1024": (1665, 1665),
    "X448MLKEM1024": (1624, 1624),
    "ML-KEM-1024": (1568, 1568),
    "ML-KEM-768": (1184, 1088),
    "ML-KEM-512": (800, 768),
    "KYBER-DRAFT": (1216, 1120),
    "X25519": (32, 32),
    "ECDHE-P256": (65, 65),
    "ECDHE-P384": (97, 97),
    "DHE": (256, 256),
}
STARTTLS_PORT_PROTO = {
    25: "smtp",
    587: "smtp",
    143: "imap",
    110: "pop3",
    389: "ldap",
    5432: "postgres",
}


def find_openssl_binary() -> str:
    for cand in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("openssl") or "openssl"


def get_openssl_capabilities() -> Dict[str, Any]:
    bin_path = find_openssl_binary()
    ver_str = "unknown"
    supports_mlkem = False
    supports_mldsa = False
    try:
        r = subprocess.run([bin_path, "version"], capture_output=True, text=True, timeout=4)
        ver_str = (r.stdout or r.stderr).strip()
        r2 = subprocess.run([bin_path, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=4)
        supports_mlkem = ("MLKEM768" in r2.stdout) or ("X25519MLKEM768" in r2.stdout)
        r3 = subprocess.run([bin_path, "list", "-signature-algorithms"], capture_output=True, text=True, timeout=4)
        supports_mldsa = ("ML-DSA" in r3.stdout) or ("MLDSA65" in r3.stdout)
    except Exception as e:
        logger.debug(f"OpenSSL capability probe failed: {e}")
    return {
        "binary": bin_path,
        "version": ver_str,
        "supports_mlkem": supports_mlkem,
        "supports_mldsa": supports_mldsa,
    }


def parse_tls_target(raw: str, default_port: int = 443) -> Tuple[str, int]:
    """Parses 'example.com', 'https://example.com/path', 'ssh://host:22', or 'mail.example.com:587' -> (host, port)."""
    s = str(raw or "").strip()
    if not s:
        raise ValueError("Empty target")
    if "://" in s:
        u = urlparse(s)
        host = (u.hostname or "").strip().lower()
        port = int(u.port or (22 if u.scheme == "ssh" else default_port))
    else:
        s = s.split("/", 1)[0].strip()
        if s.startswith("[") and "]" in s:
            host_part, rest = s[1:].split("]", 1)
            host = host_part.strip().lower()
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        elif ":" in s:
            host_part, port_part = s.rsplit(":", 1)
            host = host_part.strip().lower()
            if not port_part.isdigit():
                raise ValueError(f"Invalid port in target: {raw}")
            port = int(port_part)
        else:
            host = s.lower()
            port = default_port

    if not host or not re.match(r"^[a-z0-9.\-:]+$", host):
        raise ValueError(f"Invalid hostname: {raw}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range (1-65535): {port}")
    return host, port


def parse_target_list(raw_targets: Any, default_port: int = 443) -> List[Tuple[str, int]]:
    items: List[str] = []
    if isinstance(raw_targets, list):
        for x in raw_targets:
            items.extend(re.split(r"[\s,;]+", str(x or "").strip()))
    else:
        items = re.split(r"[\s,;]+", str(raw_targets or "").strip())

    parsed: List[Tuple[str, int]] = []
    seen = set()
    for it in items:
        if not it:
            continue
        hp = parse_tls_target(it, default_port=default_port)
        if hp not in seen:
            seen.add(hp)
            parsed.append(hp)
    return parsed


ALLOWED_ANONYMOUS_TLS_PORTS = {443, 8443, 25, 587, 465, 993, 995, 143, 110, 636, 389, 5432}

_EXTRA_BLOCKED_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),      # RFC 6598 CGNAT / Tailscale / Alibaba Cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),     # NAT64 local-use prefix
)


def _is_blocked_ip(ip_obj: Any) -> bool:
    """Strict SSRF check: requires globally routable IP and unwraps IPv6-mapped / 6to4 / Teredo IPv4."""
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    for net in _EXTRA_BLOCKED_NETS:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    if isinstance(ip_obj, ipaddress.IPv6Address):
        for inner in (ip_obj.ipv4_mapped, ip_obj.sixtofour, ip_obj.teredo[1] if ip_obj.teredo else None):
            if inner is not None and _is_blocked_ip(inner):
                return True
    return False


def get_blocked_domains() -> List[str]:
    """Reads PQC_BLOCKED_DOMAINS env var (comma/space/semicolon separated) for domain owner opt-outs."""
    raw = os.getenv("PQC_BLOCKED_DOMAINS", "").strip()
    if not raw:
        return []
    out: List[str] = []
    for part in re.split(r"[\s,;]+", raw):
        d = part.strip().lower().lstrip("*.").rstrip(".")
        if d:
            out.append(d)
    return out


def is_domain_opted_out(host: str) -> bool:
    """Returns True if `host` matches or is a subdomain of any domain in PQC_BLOCKED_DOMAINS."""
    norm = str(host or "").strip().lower().rstrip(".")
    if not norm:
        return False
    for blocked in get_blocked_domains():
        if norm == blocked or norm.endswith("." + blocked):
            return True
    return False


def check_ssrf_safe(host: str, port: int, allow_local: bool = False) -> Tuple[bool, str, List[str]]:
    """
    Enforces domain-owner opt-out blocklist (PQC_BLOCKED_DOMAINS), then resolves DNS
    and blocks non-global, loopback, RFC1918 private, CGNAT/Tailscale, link-local,
    multicast, reserved, and IPv6-tunneled internal IPs unless `allow_local=True`.
    """
    if is_domain_opted_out(host):
        return (
            False,
            f"Opt-Out Guard: {host} has opted out of automated scanning on QuantumAudit.",
            [],
        )
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        return False, f"DNS resolution failed for {host}: {e}", []

    resolved_ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
    if not resolved_ips:
        return False, f"No IP addresses resolved for {host}", []

    if not allow_local:
        for ip_s in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_s)
                if _is_blocked_ip(ip_obj):
                    return (
                        False,
                        f"SSRF Guard Blocked: {host} resolves to non-public/internal IP {ip_s}.",
                        resolved_ips,
                    )
            except ValueError:
                return False, f"Invalid resolved IP address: {ip_s}", resolved_ips

    return True, "OK", resolved_ips


def _format_connect_addr(host_or_ip: str, port: int) -> str:
    if ":" in host_or_ip and not host_or_ip.startswith("["):
        return f"[{host_or_ip}]:{port}"
    return f"{host_or_ip}:{port}"


def _run_openssl_s_client(
    openssl_bin: str,
    host: str,
    port: int,
    extra_args: List[str],
    timeout_sec: float = 8.0,
    connect_ip: Optional[str] = None,
) -> Tuple[int, str, str]:
    starttls_proto = STARTTLS_PORT_PROTO.get(int(port))
    st_args = ["-starttls", starttls_proto] if starttls_proto else []
    target_addr = _format_connect_addr(connect_ip or host, port)
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        target_addr,
        "-servername",
        host,
        *st_args,
        *extra_args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="Q\n",
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"TLS handshake timed out after {timeout_sec}s"
    except Exception as e:
        return -1, "", str(e)


def _extract_handshake_fields(output: str) -> Dict[str, Any]:
    """Parses OpenSSL 3.x / 4.x s_client text output into structured handshake telemetry."""
    protocol = ""
    cipher = ""
    negotiated_group = ""
    server_temp_key = ""
    peer_sig_type = ""
    verify_result = ""

    for line in output.splitlines():
        s = line.strip()
        if s.startswith("Protocol") and ":" in s:
            protocol = s.split(":", 1)[1].strip()
        elif s.startswith("Cipher") and ":" in s and not s.startswith("Cipher is"):
            cipher = s.split(":", 1)[1].strip()
        elif "New, TLSv" in s and "Cipher is" in s:
            m = re.search(r"New,\s*([^,]+),\s*Cipher is\s+(\S+)", s)
            if m:
                if not protocol:
                    protocol = m.group(1).strip()
                if not cipher:
                    cipher = m.group(2).strip()
        elif s.startswith("Negotiated TLS1.3 group:"):
            negotiated_group = s.split(":", 1)[1].strip()
        elif s.startswith(("Server Temp Key:", "Peer Temp Key:")):
            server_temp_key = s.split(":", 1)[1].strip()
        elif s.startswith("Peer signature type:"):
            peer_sig_type = s.split(":", 1)[1].strip()
        elif s.startswith("Verify return code:"):
            verify_result = s.split(":", 1)[1].strip()

    # Fallback: OpenSSL sometimes prints group inside Server Temp Key (e.g. "X25519MLKEM768, 1216 bits" or "X25519, 253 bits")
    if not negotiated_group and server_temp_key:
        negotiated_group = server_temp_key.split(",")[0].strip()

    chain_pems = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", output, flags=re.S
    )
    leaf_pem = chain_pems[0] if chain_pems else ""

    return {
        "protocol": protocol,
        "cipher": cipher,
        "negotiated_group": negotiated_group,
        "server_temp_key": server_temp_key,
        "peer_sig_type": peer_sig_type,
        "verify_result": verify_result,
        "leaf_pem": leaf_pem,
        "chain_pems": chain_pems,
    }


def inspect_x509_pem(pem_text: str, openssl_bin: Optional[str] = None) -> Dict[str, Any]:
    """Parses an X.509 PEM certificate via OpenSSL x509 -text without ever handling private keys."""
    if not pem_text or "BEGIN CERTIFICATE" not in pem_text:
        return {}
    bin_path = openssl_bin or find_openssl_binary()
    try:
        r = subprocess.run(
            [bin_path, "x509", "-noout", "-text", "-subject", "-issuer", "-dates"],
            input=pem_text,
            capture_output=True,
            text=True,
            timeout=5,
        )
        txt = r.stdout or ""
    except Exception:
        return {}

    subject = ""
    issuer = ""
    pub_algo = ""
    key_bits = 0
    curve = ""
    sig_algo = ""
    not_after = ""
    days_remaining: Optional[int] = None

    m_subj = re.search(r"Subject:\s*(.+)", txt)
    if m_subj:
        subject = m_subj.group(1).strip()
    m_iss = re.search(r"Issuer:\s*(.+)", txt)
    if m_iss:
        issuer = m_iss.group(1).strip()
    m_pka = re.search(r"Public Key Algorithm:\s*(.+)", txt)
    if m_pka:
        pub_algo = m_pka.group(1).strip()
    m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", txt)
    if m_bits:
        key_bits = int(m_bits.group(1))
    m_curve = re.search(r"ASN1 OID:\s*(\S+)", txt)
    if m_curve:
        curve = m_curve.group(1).strip()
    m_sig = re.search(r"Signature Algorithm:\s*(.+)", txt)
    if m_sig:
        sig_algo = m_sig.group(1).strip()
    m_na = re.search(r"notAfter=(.+)", txt)
    if m_na:
        not_after = m_na.group(1).strip()
        try:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        except Exception:
            pass

    # Normalize human-friendly algorithm label
    pa_u = pub_algo.upper()
    if "ML-DSA" in pa_u or "MLDSA" in pa_u:
        normalized_key = pa_u.replace("MLDSA", "ML-DSA-")
    elif "SLH-DSA" in pa_u:
        normalized_key = "SLH-DSA"
    elif "RSA" in pa_u:
        normalized_key = f"RSA-{key_bits}" if key_bits else "RSA"
    elif "EC" in pa_u or "ID-ECPUBLICKEY" in pa_u:
        normalized_key = f"ECDSA-{curve}" if curve else (f"ECDSA-{key_bits}" if key_bits else "ECDSA")
    elif "ED25519" in pa_u:
        normalized_key = "ED25519"
    else:
        normalized_key = pub_algo or "UNKNOWN"

    return {
        "subject": subject,
        "issuer": issuer,
        "public_key_algo": pub_algo,
        "normalized_key_algo": normalized_key,
        "key_bits": key_bits,
        "curve": curve,
        "signature_algo": sig_algo,
        "not_after": not_after,
        "days_remaining": days_remaining,
    }


def _classify_kex_group(group_raw: str) -> Tuple[str, str, str, int]:
    """Returns (canonical_algo, severity, quantum_status, nist_level) for a negotiated TLS key exchange group."""
    g = str(group_raw or "").strip()
    gu = g.upper().replace("_", "").replace("-", "")
    if not gu:
        return "UNKNOWN", "HIGH", "UNKNOWN", 0
    if "KYBER" in gu:
        # IETF RFC 10024 obsoleted pre-standard Kyber drafts (e.g. X25519Kyber768Draft00 / 0x6399)
        return "KYBER-DRAFT", "MEDIUM", "TRANSITIONAL", 0
    if "MLKEM1024" in gu:
        canon = "SecP384r1MLKEM1024" if "384" in gu else ("X448MLKEM1024" if "448" in gu else "ML-KEM-1024")
        return canon, "SAFE", "QUANTUM_SAFE", 5
    if "MLKEM768" in gu:
        canon = "X25519MLKEM768" if "25519" in gu else ("SecP256r1MLKEM768" if "256" in gu else "ML-KEM-768")
        return canon, "SAFE", "QUANTUM_SAFE", 3
    if "MLKEM512" in gu:
        return "ML-KEM-512", "MEDIUM", "TRANSITIONAL", 1
    # Consult live-synced IANA PQC groups dynamically registered in ALGO_CATALOG
    dyn = ALGO_CATALOG.get(g.upper()) or ALGO_CATALOG.get(gu)
    if dyn and dyn.get("quantum_status") == "QUANTUM_SAFE":
        return g, "SAFE", "QUANTUM_SAFE", int(dyn.get("nist_level") or 3)
    if "X25519" in gu:
        return "X25519", "CRITICAL", "QUANTUM_VULNERABLE", 0
    if "P256" in gu or "SECP256" in gu or "PRIME256" in gu or "ECDH" in gu:
        return "ECDHE-P256", "CRITICAL", "QUANTUM_VULNERABLE", 0
    if "P384" in gu or "SECP384" in gu:
        return "ECDHE-P384", "CRITICAL", "QUANTUM_VULNERABLE", 0
    if "DH" in gu:
        return "DHE", "CRITICAL", "QUANTUM_VULNERABLE", 0
    return g, "HIGH", "QUANTUM_VULNERABLE", 0


def _pem_chain_der_bytes(chain_pems: List[str]) -> int:
    """Computes exact wire DER byte size of an X.509 PEM certificate chain."""
    total = 0
    for pem in chain_pems or []:
        lines = [ln.strip() for ln in str(pem).splitlines() if ln.strip() and not ln.strip().startswith("-----")]
        if not lines:
            continue
        try:
            total += len(base64.b64decode("".join(lines)))
        except Exception:
            total += int(len("".join(lines)) * 0.75)
    return total


def compute_pqc_perf_profile(
    negotiated_group: str,
    pqc_kex_active: bool,
    chain_pems: List[str],
    primary_hs_ms: Optional[float],
    classical_hs_ms: Optional[float],
) -> Dict[str, Any]:
    """
    Calculates real TLS PQC handshake performance & packet-fragmentation telemetry:
      - Classical vs. Hybrid-PQC handshake latency (ms) and delta
      - Exact X.509 DER certificate chain wire bytes
      - RFC 10024 client/server key-share wire bytes
      - 1400-byte MTU TCP/QUIC packet counts & fragmentation warning
      - Plain-English optimization rating & tuning advice
    """
    kex_canon, _, _, _ = _classify_kex_group(negotiated_group)
    ck_bytes, sk_bytes = KEX_WIRE_BYTES.get(kex_canon.upper(), (65, 65))
    cert_bytes = _pem_chain_der_bytes(chain_pems)
    # Approximate TLS 1.3 handshake framing overhead (record headers + extensions + Finished)
    client_hello_bytes = ck_bytes + 320
    server_flight_bytes = sk_bytes + cert_bytes + 320
    # Conservative MSS payload per packet (1400B MTU minus TCP/IP/TLS framing -> 1360B effective)
    mss = 1360
    client_packets = max(1, math.ceil(client_hello_bytes / mss))
    server_packets = max(1, math.ceil(server_flight_bytes / mss))
    mtu_client_split = client_packets > 1
    mtu_server_heavy = server_packets > 4

    delta_ms: Optional[float] = None
    if pqc_kex_active and primary_hs_ms is not None and classical_hs_ms is not None:
        delta_ms = round(primary_hs_ms - classical_hs_ms, 1)

    tips: List[str] = []
    if pqc_kex_active:
        if cert_bytes > 4500:
            tips.append(
                f"Certificate chain is {cert_bytes:,} B ({len(chain_pems)} certs). Trim unnecessary cross-signed intermediates or enable TLS Certificate Compression (RFC 8879) to save 1–2 TCP packets."
            )
        if mtu_client_split:
            tips.append(
                f"Hybrid ClientHello (~{client_hello_bytes:,} B) spans {client_packets} packets (>1400B MTU) — verify legacy firewalls/middleboxes do not drop fragmented TLS ClientHellos."
            )
        if delta_ms is not None and delta_ms > 60.0:
            tips.append(
                f"Hybrid PQC handshake added +{delta_ms:.0f} ms vs. classical baseline — confirm OpenSSL/BoringSSL AVX2/NEON acceleration and TLS 1.3 session resumption are enabled."
            )
        if not tips:
            rating = "OPTIMAL"
            badge = "Fast & Clean PQC Fit"
            summary = (
                f"Optimal PQC handshake ({primary_hs_ms:.0f} ms, {server_flight_bytes:,} B server flight across {server_packets} packets)."
                if primary_hs_ms is not None
                else f"Optimal PQC packet fit ({server_flight_bytes:,} B server flight across {server_packets} packets)."
            )
        else:
            rating = "TUNE_RECOMMENDED"
            badge = "PQC Active · Tuning Tip"
            summary = tips[0]
    else:
        rating = "CLASSICAL_BASELINE"
        badge = "Classical Baseline"
        proj_server_bytes = 1120 + cert_bytes + 320
        proj_packets = max(1, math.ceil(proj_server_bytes / mss))
        summary = (
            f"Classical handshake ({primary_hs_ms:.0f} ms, {cert_bytes:,} B cert chain). "
            f"Enabling X25519MLKEM768 adds ~1.1 KB (~{proj_packets} server packets)."
            if primary_hs_ms is not None
            else f"Cert chain is {cert_bytes:,} B; enabling X25519MLKEM768 adds ~1.1 KB (~{proj_packets} server packets)."
        )
        if cert_bytes > 4500:
            tips.append(
                f"Trim your {cert_bytes:,} B certificate chain before enabling ML-KEM so your upgraded handshake stays compact."
            )

    return {
        "rating": rating,
        "badge": badge,
        "summary": summary,
        "hybrid_handshake_ms": round(primary_hs_ms, 1) if (pqc_kex_active and primary_hs_ms is not None) else None,
        "classical_handshake_ms": round(classical_hs_ms, 1) if classical_hs_ms is not None else (round(primary_hs_ms, 1) if (not pqc_kex_active and primary_hs_ms is not None) else None),
        "overhead_delta_ms": delta_ms,
        "cert_chain_bytes": cert_bytes,
        "cert_count": len(chain_pems),
        "client_key_share_bytes": ck_bytes,
        "server_key_share_bytes": sk_bytes,
        "estimated_client_hello_bytes": client_hello_bytes,
        "estimated_server_flight_bytes": server_flight_bytes,
        "mtu_1400_client_packets": client_packets,
        "mtu_1400_server_packets": server_packets,
        "mtu_client_fragmented": mtu_client_split,
        "mtu_server_heavy": mtu_server_heavy,
        "tips": tips,
    }


def compute_client_compat_matrix(
    protocol: str,
    pqc_kex_active: bool,
    cnsa_level5_supported: bool,
    tls12_accepted: bool,
    pqc_perf: Dict[str, Any],
) -> Dict[str, Dict[str, str]]:
    """
    Translates live TLS probes & MTU telemetry into an actionable 4-profile Client Rollout
    Compatibility Matrix so engineering teams know exactly who works and who breaks before
    changing production TLS settings.
    """
    has_13 = "1.3" in str(protocol or "")
    mtu_split = bool(pqc_perf.get("mtu_client_fragmented"))
    server_pkts = int(pqc_perf.get("mtu_1400_server_packets") or 1)

    return {
        "modern_browsers": {
            "label": "Modern Browsers (Chrome / Safari / Firefox)",
            "status": "PQC_PROTECTED" if pqc_kex_active else ("CLASSICAL_ONLY" if has_13 else "LEGACY_TLS"),
            "detail": (
                "Negotiates quantum-safe hybrid ML-KEM over TLS 1.3 seamlessly."
                if pqc_kex_active
                else "Connects cleanly, but session traffic remains exposed to Harvest-Now-Decrypt-Later."
            ),
        },
        "legacy_clients": {
            "label": "Legacy TLS 1.2 / Older Mobile SDKs & B2B Bots",
            "status": "SUPPORTED" if tls12_accepted else "BLOCKED",
            "detail": (
                "TLS 1.2 fallback is still open (zero legacy breakage, but classical downgrade remains possible)."
                if tls12_accepted
                else "Strict TLS 1.3 enforced — verify no legacy TLS 1.2 webhooks or old mobile SDKs depend on this host."
            ),
        },
        "strict_middleboxes": {
            "label": "Strict Corporate Firewalls / >1400B MTU Middleboxes",
            "status": "TEST_RECOMMENDED" if (pqc_kex_active and (mtu_split or server_pkts > 4)) else "SAFE",
            "detail": (
                f"Hybrid handshake crosses 1400B MTU ({server_pkts} server pkts) — smoke-test behind strict enterprise proxies."
                if (pqc_kex_active and (mtu_split or server_pkts > 4))
                else "Fits cleanly within standard packet boundaries."
            ),
        },
        "cnsa_gov_clients": {
            "label": "NSA CNSA 2.0 Strict (Jan 2027 Gov / Defense)",
            "status": "COMPLIANT" if cnsa_level5_supported else "UPGRADE_NEEDED",
            "detail": (
                "Level-5 ML-KEM-1024 negotiated — ready for CNSA 2.0 new acquisitions."
                if cnsa_level5_supported
                else "Enable SecP384r1MLKEM1024 to satisfy CNSA 2.0 Level-5 clients."
            ),
        },
    }


def _run_timed_openssl_s_client(
    openssl_bin: str,
    host: str,
    port: int,
    extra_args: List[str],
    timeout_sec: float = 8.0,
    connect_ip: Optional[str] = None,
) -> Tuple[int, str, str, float]:
    t_s = time.perf_counter()
    rc, out, err = _run_openssl_s_client(
        openssl_bin, host, port, extra_args, timeout_sec=timeout_sec, connect_ip=connect_ip
    )
    return rc, out, err, round((time.perf_counter() - t_s) * 1000.0, 1)


def probe_single_tls_endpoint(
    host: str,
    port: int = 443,
    allow_local: bool = False,
    timeout_sec: float = 8.0,
) -> Dict[str, Any]:
    """
    Probes a single TLS host:port with OpenSSL 4.x native ML-KEM groups and returns
    structured endpoint telemetry + normalized CBOM findings.
    """
    t0 = time.perf_counter()
    target_label = f"{host}:{port}"
    openssl_bin = find_openssl_binary()

    safe, reason, resolved_ips = check_ssrf_safe(host, port, allow_local=allow_local)
    if not safe:
        return {
            "target": target_label,
            "host": host,
            "port": port,
            "reachable": False,
            "error": reason,
            "resolved_ips": resolved_ips,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "findings": [
                {
                    "surface": "TLS",
                    "target": target_label,
                    "location": target_label,
                    "rule_id": "TLS-PROBE-BLOCKED",
                    "title": f"Endpoint Probe Blocked / Unreachable ({target_label})",
                    "algorithm": "UNREACHABLE",
                    "hndl_category": "PROTOCOL_HYGIENE",
                    "severity": "MEDIUM",
                    "quantum_status": "UNKNOWN",
                    "nist_level": 0,
                    "evidence": reason,
                    "remediation": "Verify DNS/firewall reachability or enable local allowlist for internal services.",
                    "fix_snippet": None,
                }
            ],
        }

    # Pin connection to the first SSRF-validated IP to prevent DNS-rebinding TOCTOU
    pinned_ip = resolved_ips[0] if resolved_ips else None

    # 0. Guard: verify local OpenSSL supports ML-KEM before claiming an endpoint is classical-only
    caps = get_openssl_capabilities()
    mlkem_capable = bool(caps.get("supports_mlkem"))
    if not mlkem_capable:
        logger.warning(f"Local OpenSSL ({caps.get('version')}) lacks ML-KEM support; TLS PQC probing on {target_label} may report false classical-only results.")

    # 1. Primary TLS 1.3 Hybrid PQC Handshake (with -showcerts for full chain inspection)
    primary_args = (
        ["-tls1_3", "-groups", PQC_GROUP_PREFERENCE, "-showcerts"]
        if mlkem_capable
        else ["-tls1_3", "-showcerts"]
    )
    rc, out, err, primary_hs_ms = _run_timed_openssl_s_client(
        openssl_bin,
        host,
        port,
        primary_args,
        timeout_sec=timeout_sec,
        connect_ip=pinned_ip,
    )
    hs = _extract_handshake_fields(out + "\n" + err)

    # Fallback if server does NOT support TLS 1.3 at all -> try default handshake (TLS 1.2 / 1.1)
    if not hs["protocol"] or not hs["cipher"] or hs["cipher"] == "(NONE)":
        rc2, out2, err2, primary_hs_ms = _run_timed_openssl_s_client(
            openssl_bin, host, port, ["-showcerts"], timeout_sec=timeout_sec, connect_ip=pinned_ip
        )
        hs2 = _extract_handshake_fields(out2 + "\n" + err2)
        if hs2["protocol"] and hs2["cipher"] and hs2["cipher"] != "(NONE)":
            hs = hs2
            rc = rc2
        else:
            err_msg = (err or err2 or "TLS handshake failed").strip().splitlines()[-1] if (err or err2).strip() else "TLS handshake failed"
            return {
                "target": target_label,
                "host": host,
                "port": port,
                "reachable": False,
                "error": err_msg[:220],
                "resolved_ips": resolved_ips,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "findings": [
                    {
                        "surface": "TLS",
                        "target": target_label,
                        "location": target_label,
                        "rule_id": "TLS-CONNECT-ERROR",
                        "title": f"TLS Handshake Failed on {target_label}",
                        "algorithm": "UNREACHABLE",
                        "hndl_category": "PROTOCOL_HYGIENE",
                        "severity": "HIGH",
                        "quantum_status": "UNKNOWN",
                        "nist_level": 0,
                        "evidence": err_msg[:220],
                        "remediation": "Confirm the port speaks TLS (or supported STARTTLS: 25/587/143/110/389/5432) and is reachable.",
                        "fix_snippet": None,
                    }
                ],
            }

    # 2 & 3. Run Level-5 CNSA 2.0 probe, TLS 1.2 downgrade probe & Classical Latency Baseline CONCURRENTLY
    cnsa_l5_group = ""
    tls12_accepted = False
    classical_hs_ms: Optional[float] = None
    if "1.3" in hs["protocol"]:
        sub_timeout = min(5.0, timeout_sec)
        _, _, primary_qs, _ = _classify_kex_group(hs["negotiated_group"])
        need_classical_bench = (primary_qs == "QUANTUM_SAFE")
        with ThreadPoolExecutor(max_workers=3) as sub_ex:
            fut_l5 = (
                sub_ex.submit(
                    _run_openssl_s_client,
                    openssl_bin,
                    host,
                    port,
                    ["-tls1_3", "-groups", CNSA_LEVEL5_GROUPS],
                    sub_timeout,
                    pinned_ip,
                )
                if mlkem_capable
                else None
            )
            fut_12 = sub_ex.submit(
                _run_openssl_s_client,
                openssl_bin,
                host,
                port,
                ["-tls1_2"],
                sub_timeout,
                pinned_ip,
            )
            fut_cls = (
                sub_ex.submit(
                    _run_timed_openssl_s_client,
                    openssl_bin,
                    host,
                    port,
                    ["-tls1_3", "-groups", CLASSICAL_BASELINE_GROUPS],
                    sub_timeout,
                    pinned_ip,
                )
                if need_classical_bench
                else None
            )
            _, out_l5, err_l5 = fut_l5.result() if fut_l5 is not None else (0, "", "")
            _, out12, err12 = fut_12.result()
            if fut_cls is not None:
                _, out_cls, err_cls, cls_ms = fut_cls.result()
                hs_cls = _extract_handshake_fields(out_cls + "\n" + err_cls)
                if hs_cls["cipher"] and hs_cls["cipher"] != "(NONE)":
                    classical_hs_ms = cls_ms
        hs_l5 = _extract_handshake_fields(out_l5 + "\n" + err_l5)
        if hs_l5["cipher"] and hs_l5["cipher"] != "(NONE)" and "MLKEM1024" in hs_l5["negotiated_group"].upper():
            cnsa_l5_group = hs_l5["negotiated_group"]
        hs12 = _extract_handshake_fields(out12 + "\n" + err12)
        tls12_accepted = bool(hs12["cipher"] and hs12["cipher"] != "(NONE)" and "1.2" in hs12["protocol"])
    elif "1.2" in hs["protocol"]:
        tls12_accepted = True

    # 4. Parse Leaf + Intermediate X.509 Certificate Chain
    chain_pems = hs.get("chain_pems") or ([hs["leaf_pem"]] if hs.get("leaf_pem") else [])
    cert_chain = [inspect_x509_pem(p, openssl_bin=openssl_bin) for p in chain_pems[:5]]
    cert_chain = [c for c in cert_chain if c]
    cert_info = cert_chain[0] if cert_chain else {}

    findings, pqc_kex_active = _build_tls_findings(
        target_label=target_label,
        hs=hs,
        cnsa_l5_group=cnsa_l5_group,
        tls12_accepted=tls12_accepted,
        cert_chain=cert_chain,
        mlkem_capable=mlkem_capable,
    )

    # 5. Compute PQC Performance & Packet-Size (MTU) Optimization Telemetry + Client Rollout Matrix
    pqc_perf = compute_pqc_perf_profile(
        negotiated_group=hs["negotiated_group"],
        pqc_kex_active=pqc_kex_active,
        chain_pems=chain_pems,
        primary_hs_ms=primary_hs_ms,
        classical_hs_ms=classical_hs_ms,
    )
    client_compat = compute_client_compat_matrix(
        protocol=hs["protocol"],
        pqc_kex_active=pqc_kex_active,
        cnsa_level5_supported=bool(cnsa_l5_group),
        tls12_accepted=tls12_accepted,
        pqc_perf=pqc_perf,
    )

    return {
        "target": target_label,
        "host": host,
        "port": port,
        "reachable": True,
        "error": None,
        "resolved_ips": resolved_ips,
        "protocol": hs["protocol"],
        "cipher": hs["cipher"],
        "negotiated_group": hs["negotiated_group"],
        "pqc_kex_active": pqc_kex_active,
        "mlkem_probe_capable": mlkem_capable,
        "cnsa_level5_supported": bool(cnsa_l5_group),
        "cnsa_level5_group": cnsa_l5_group,
        "tls12_accepted": tls12_accepted,
        "starttls_protocol": STARTTLS_PORT_PROTO.get(int(port)),
        "certificate": cert_info,
        "certificate_chain": cert_chain,
        "pqc_perf": pqc_perf,
        "client_compat": client_compat,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "findings": findings,
    }


def _build_cert_chain_findings(target_label: str, cert_chain: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Audits leaf and intermediate X.509 certificates for weak keys, classical signatures, and imminent expiry."""
    out: List[Dict[str, Any]] = []
    if not cert_chain:
        return out
    cert_info = cert_chain[0]
    ck = cert_info.get("normalized_key_algo", "UNKNOWN")
    ck_u = ck.upper()
    bits = int(cert_info.get("key_bits") or 0)
    sig_a = str(cert_info.get("signature_algo") or "")
    sig_l = sig_a.lower()
    leaf_days = cert_info.get("days_remaining")
    if "sha1" in sig_l or "md5" in sig_l:
        cert_sev, cert_qs, cert_lvl = "CRITICAL", "BROKEN_CLASSICAL", 0
        cert_title = f"Classically Broken Leaf Certificate Signature ({sig_a})"
        cert_rem = "Leaf certificate uses broken SHA-1/MD5 signature algorithm. Re-issue immediately with SHA-256/SHA-384+ and plan ML-DSA transition."
        cert_fix = REMEDIATION_SNIPPETS["cert_pqc_transition"]
    elif "ML-DSA" in ck_u or "SLH-DSA" in ck_u:
        cert_sev, cert_qs, cert_lvl = "SAFE", "QUANTUM_SAFE", 5 if "87" in ck_u else 3
        cert_title = f"Post-Quantum Certificate Active ({ck})"
        cert_rem = "Certificate uses NIST standardized post-quantum signature algorithm."
        cert_fix = None
    elif "RSA" in ck_u and bits > 0 and bits < 2048:
        cert_sev, cert_qs, cert_lvl = "CRITICAL", "BROKEN_CLASSICAL", 0
        cert_title = f"Classically Broken Leaf Certificate ({ck})"
        cert_rem = "RSA < 2048-bit is broken today. Rotate immediately."
        cert_fix = REMEDIATION_SNIPPETS["cert_pqc_transition"]
    else:
        cert_sev, cert_qs, cert_lvl = "HIGH", "QUANTUM_VULNERABLE", 0
        cert_title = f"Quantum-Vulnerable Leaf Certificate ({ck})"
        cert_rem = (
            f"Leaf certificate uses classical {ck} signed with {sig_a or 'classical signature'}. "
            "Signatures are lower HNDL urgency than key exchange, but must transition to FIPS 204 ML-DSA as CAs roll out PQC chains."
        )
        cert_fix = REMEDIATION_SNIPPETS["cert_pqc_transition"]

    out.append(
        {
            "surface": "TLS",
            "target": target_label,
            "location": f"{target_label} (X.509 Certificate)",
            "rule_id": "TLS-LEAF-CERT",
            "title": cert_title,
            "algorithm": "SHA-1" if "sha1" in sig_l else ("MD5" if "md5" in sig_l else ck),
            "hndl_category": "SIGNATURE",
            "severity": cert_sev,
            "quantum_status": cert_qs,
            "nist_level": cert_lvl,
            "evidence": f"Subject={cert_info.get('subject', '')[:80]} | Issuer={cert_info.get('issuer', '')[:60]} | Sig={sig_a} | Expires in {leaf_days if leaf_days is not None else '?'}d",
            "remediation": cert_rem,
            "fix_snippet": cert_fix,
            "crypto_asset_type": "certificate",
            "certificate_meta": cert_info,
        }
    )

    if leaf_days is not None and int(leaf_days) < 0:
        out.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (X.509 Leaf Expiry)",
                "rule_id": "TLS-LEAF-EXPIRED",
                "title": f"Leaf X.509 Certificate Expired ({abs(int(leaf_days))}d ago)",
                "algorithm": ck,
                "hndl_category": "PROTOCOL_HYGIENE",
                "severity": "CRITICAL",
                "quantum_status": "BROKEN_CLASSICAL",
                "nist_level": 0,
                "evidence": f"Subject={cert_info.get('subject', '')[:80]} | notAfter={cert_info.get('not_after', '')}",
                "remediation": "Renew expired leaf TLS certificate immediately and enable automated ACME rotation.",
                "fix_snippet": REMEDIATION_SNIPPETS["cert_pqc_transition"],
                "crypto_asset_type": "certificate",
                "certificate_meta": cert_info,
            }
        )
    elif leaf_days is not None and int(leaf_days) <= 21:
        out.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (X.509 Leaf Expiry)",
                "rule_id": "TLS-LEAF-EXPIRING",
                "title": f"Leaf X.509 Certificate Expiring Soon ({int(leaf_days)}d remaining)",
                "algorithm": ck,
                "hndl_category": "PROTOCOL_HYGIENE",
                "severity": "HIGH",
                "quantum_status": "TRANSITIONAL",
                "nist_level": 0,
                "evidence": f"Subject={cert_info.get('subject', '')[:80]} | notAfter={cert_info.get('not_after', '')}",
                "remediation": "Renew leaf TLS certificate before expiry and enable automated short-lived ACME rotation for PQC agility.",
                "fix_snippet": REMEDIATION_SNIPPETS["cert_pqc_transition"],
                "crypto_asset_type": "certificate",
                "certificate_meta": cert_info,
            }
        )

    for idx, icert in enumerate(cert_chain[1:], start=1):
        isig = str(icert.get("signature_algo") or "").lower()
        ibits = int(icert.get("key_bits") or 0)
        ialgo = str(icert.get("normalized_key_algo") or "UNKNOWN")
        idays = icert.get("days_remaining")
        if "sha1" in isig or ("rsa" in ialgo.lower() and 0 < ibits < 2048):
            out.append(
                {
                    "surface": "TLS",
                    "target": target_label,
                    "location": f"{target_label} (Chain Cert #{idx})",
                    "rule_id": "TLS-WEAK-CHAIN-CERT",
                    "title": f"Weak Intermediate/Root Certificate in Chain ({ialgo} / {icert.get('signature_algo', '')})",
                    "algorithm": "SHA-1" if "sha1" in isig else ialgo,
                    "hndl_category": "SIGNATURE",
                    "severity": "CRITICAL",
                    "quantum_status": "BROKEN_CLASSICAL",
                    "nist_level": 0,
                    "evidence": f"Subject={icert.get('subject', '')[:80]} | Sig={icert.get('signature_algo', '')}",
                    "remediation": "Re-issue certificate chain from a modern CA using SHA-256/SHA-384+ and >=2048-bit / ECDSA / ML-DSA keys.",
                    "fix_snippet": REMEDIATION_SNIPPETS["cert_pqc_transition"],
                    "crypto_asset_type": "certificate",
                    "certificate_meta": icert,
                }
            )
        elif idays is not None and idays <= 21:
            out.append(
                {
                    "surface": "TLS",
                    "target": target_label,
                    "location": f"{target_label} (Chain Cert #{idx})",
                    "rule_id": "TLS-CHAIN-EXPIRING",
                    "title": f"Intermediate Certificate Expiring Soon ({idays}d)",
                    "algorithm": ialgo,
                    "hndl_category": "PROTOCOL_HYGIENE",
                    "severity": "HIGH",
                    "quantum_status": "TRANSITIONAL",
                    "nist_level": 0,
                    "evidence": f"Subject={icert.get('subject', '')[:80]} | Expires in {idays}d",
                    "remediation": "Rotate expiring intermediate certificate bundle immediately.",
                    "fix_snippet": None,
                    "crypto_asset_type": "certificate",
                    "certificate_meta": icert,
                }
            )
    return out


def _build_tls_findings(
    target_label: str,
    hs: Dict[str, Any],
    cnsa_l5_group: str,
    tls12_accepted: bool,
    cert_chain: List[Dict[str, Any]],
    mlkem_capable: bool = True,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Classifies TLS handshake, cipher suite, full certificate chain, and protocol hygiene into CBOM findings."""
    findings: List[Dict[str, Any]] = []
    ciph_u = str(hs.get("cipher") or "").upper()

    # --- Finding A: Key Exchange (Highest HNDL Weight!) ---
    raw_group = hs.get("negotiated_group") or ""
    if not raw_group and "1.3" not in str(hs.get("protocol") or "") and ciph_u and "ECDHE" not in ciph_u and "DHE" not in ciph_u:
        # TLS <= 1.2 static RSA key transport (no PFS, no Server Temp Key)
        kex_canon, kex_sev, kex_qstatus, kex_lvl = "RSA-KEY-EXCHANGE", "CRITICAL", "QUANTUM_VULNERABLE", 0
    else:
        kex_canon, kex_sev, kex_qstatus, kex_lvl = _classify_kex_group(raw_group)

    if not mlkem_capable and "1.3" in str(hs.get("protocol") or "") and kex_qstatus != "QUANTUM_SAFE":
        kex_sev = "MEDIUM"
        kex_qstatus = "UNKNOWN"
        kex_title = f"ML-KEM Unverified — Scanner OpenSSL Lacks ML-KEM ({kex_canon} negotiated)"
        kex_rem = (
            "The scanning host's OpenSSL build (< 3.5) cannot offer ML-KEM groups, so PQC support on this endpoint "
            "could not be verified. Run with OpenSSL 3.5+ / 4.x (e.g. QuantumAudit Docker image)."
        )
        kex_fix = REMEDIATION_SNIPPETS["deps_upgrade_pqc"]
    elif kex_qstatus == "QUANTUM_SAFE":
        kex_title = f"Post-Quantum Hybrid Key Exchange Active ({kex_canon})"
        kex_rem = (
            f"Server negotiated NIST FIPS 203 {kex_canon} (Level {kex_lvl})."
            + (f" Also supports CNSA 2.0 Level-5 ({cnsa_l5_group})." if cnsa_l5_group else " Consider adding SecP384r1MLKEM1024 for strict CNSA 2.0.")
        )
        kex_fix = None if cnsa_l5_group else REMEDIATION_SNIPPETS["tls_cnsa_level5"]
    elif kex_canon == "RSA-KEY-EXCHANGE":
        kex_title = "Static RSA Key Transport (No Forward Secrecy) — Immediate HNDL Risk"
        kex_rem = (
            f"Negotiated static RSA key exchange ({hs.get('cipher')}) on {hs.get('protocol')} with zero forward secrecy. "
            "Enable TLS 1.3 with hybrid X25519MLKEM768 immediately."
        )
        kex_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]
    else:
        kex_title = f"Classical-Only TLS Key Exchange ({kex_canon}) — Immediate HNDL Risk"
        kex_rem = (
            f"Negotiated {raw_group or 'classical KEX'} on {hs['protocol']}. "
            "Recorded traffic today can be decrypted once cryptographically relevant quantum computers arrive. "
            "Enable hybrid X25519MLKEM768 on your TLS terminator / CDN immediately."
        )
        kex_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]

    findings.append(
        {
            "surface": "TLS",
            "target": target_label,
            "location": f"{target_label} (Key Exchange)",
            "rule_id": "TLS-PQC-KEX",
            "title": kex_title,
            "algorithm": kex_canon,
            "hndl_category": "KEY_EXCHANGE",
            "severity": kex_sev,
            "quantum_status": kex_qstatus,
            "nist_level": 5 if cnsa_l5_group else kex_lvl,
            "cnsa_level5_supported": bool(cnsa_l5_group),
            "cnsa_level5_group": cnsa_l5_group,
            "evidence": f"Protocol={hs['protocol']} | Negotiated Group={raw_group or 'Static RSA / N/A'} | Level-5={cnsa_l5_group or 'No'}",
            "remediation": kex_rem,
            "fix_snippet": kex_fix,
            "crypto_asset_type": "algorithm",
        }
    )

    # --- Finding B: Symmetric Cipher Suite (Grover & AEAD Resilience) ---
    is_broken_mac_or_cipher = bool(
        re.search(r"(?:^|[-_])(RC4|3DES|DES|NULL|EXPORT|MD5)(?:$|[-_])", ciph_u)
        or (re.search(r"[-_]SHA$", ciph_u) is not None)
    )
    is_aead_gcm_ccm = ("GCM" in ciph_u) or ("CCM" in ciph_u)
    if is_broken_mac_or_cipher:
        c_algo = "SHA-1" if re.search(r"[-_]SHA$", ciph_u) else ("3DES" if "DES" in ciph_u else (hs["cipher"] or "UNKNOWN"))
        c_sev, c_qs, c_lvl = "CRITICAL", "BROKEN_CLASSICAL", 0
        c_rem = f"Broken legacy cipher/MAC ({hs['cipher']}) uses deprecated SHA-1/MD5/3DES/RC4 or CBC. Upgrade immediately to TLS 1.3 with AES-256-GCM."
        c_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]
    elif ("AES_256" in ciph_u or "AES256" in ciph_u) and is_aead_gcm_ccm:
        c_algo, c_sev, c_qs, c_lvl = "AES-256-GCM", "SAFE", "QUANTUM_SAFE", 5
        c_rem = "256-bit AEAD cipher provides 128-bit post-quantum security against Grover's algorithm (NIST & CNSA 2.0 compliant)."
        c_fix = None
    elif "AES_256" in ciph_u or "AES256" in ciph_u:
        c_algo, c_sev, c_qs, c_lvl = "AES-256-CBC", "MEDIUM", "TRANSITIONAL", 3
        c_rem = "Non-AEAD AES-256-CBC cipher negotiated. Upgrade to TLS 1.3 with authenticated AES-256-GCM (TLS_AES_256_GCM_SHA384)."
        c_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]
    elif "CHACHA20" in ciph_u:
        c_algo, c_sev, c_qs, c_lvl = "CHACHA20-POLY1305", "SAFE", "QUANTUM_SAFE", 5
        c_rem = "256-bit ChaCha20-Poly1305 is NIST post-quantum safe (note: NSA CNSA 2.0 mandates AES-256-GCM-SHA384)."
        c_fix = None
    elif ("AES_128" in ciph_u or "AES128" in ciph_u) and is_aead_gcm_ccm:
        c_algo, c_sev, c_qs, c_lvl = "AES-128-GCM", "LOW", "TRANSITIONAL", 1
        c_rem = "AES-128 effective strength degrades toward 64-bit under Grover's algorithm. Prefer TLS_AES_256_GCM_SHA384."
        c_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]
    elif "AES_128" in ciph_u or "AES128" in ciph_u:
        c_algo, c_sev, c_qs, c_lvl = "AES-128-CBC", "MEDIUM", "TRANSITIONAL", 1
        c_rem = "Non-AEAD AES-128-CBC cipher negotiated. Upgrade immediately to TLS 1.3 with AES-256-GCM."
        c_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]
    else:
        c_algo, c_sev, c_qs, c_lvl = hs["cipher"] or "UNKNOWN", "HIGH", "BROKEN_CLASSICAL", 0
        c_rem = "Legacy or non-AEAD cipher suite detected. Upgrade to TLS 1.3 with AES-256-GCM."
        c_fix = REMEDIATION_SNIPPETS["tls_enable_mlkem_nginx"]

    findings.append(
        {
            "surface": "TLS",
            "target": target_label,
            "location": f"{target_label} (Cipher Suite)",
            "rule_id": "TLS-CIPHER-SUITE",
            "title": f"TLS Symmetric Cipher: {hs['cipher']}",
            "algorithm": c_algo,
            "hndl_category": "SYMMETRIC_HASH",
            "severity": c_sev,
            "quantum_status": c_qs,
            "nist_level": c_lvl,
            "evidence": f"Negotiated Cipher={hs['cipher']} on {hs['protocol']}",
            "remediation": c_rem,
            "fix_snippet": c_fix,
            "crypto_asset_type": "algorithm",
        }
    )

    # Track TLS handshake PRF hash (SHA-256 vs SHA-384) for CNSA 2.0 compliance accuracy
    if "SHA256" in ciph_u and not is_broken_mac_or_cipher:
        findings.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (Cipher Hash/PRF)",
                "rule_id": "TLS-CIPHER-HASH",
                "title": f"TLS Handshake Hash / PRF: SHA-256 ({hs['cipher']})",
                "algorithm": "SHA-256",
                "hndl_category": "SYMMETRIC_HASH",
                "severity": "SAFE",
                "quantum_status": "QUANTUM_SAFE",
                "nist_level": 3,
                "evidence": f"Cipher {hs['cipher']} uses SHA-256 PRF (NIST safe; CNSA 2.0 mandates SHA-384+)",
                "remediation": "SHA-256 is NIST quantum-safe. Prioritize TLS_AES_256_GCM_SHA384 for NSA CNSA 2.0 compliance.",
                "fix_snippet": None,
                "crypto_asset_type": "algorithm",
            }
        )

    # --- Finding C: Leaf & Intermediate Certificate Chain ---
    findings.extend(_build_cert_chain_findings(target_label, cert_chain))

    # --- Finding D: Protocol Hygiene (TLS 1.3 vs TLS 1.2 downgrade) ---
    if "1.3" not in hs["protocol"]:
        findings.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (Protocol Version)",
                "rule_id": "TLS-NO-13",
                "title": f"TLS 1.3 Not Supported (Max Protocol: {hs['protocol']})",
                "algorithm": hs["protocol"] or "TLSv1.2",
                "hndl_category": "PROTOCOL_HYGIENE",
                "severity": "CRITICAL",
                "quantum_status": "QUANTUM_VULNERABLE",
                "nist_level": 0,
                "evidence": f"TLS 1.3 handshake failed; fell back to {hs['protocol']}. Hybrid ML-KEM requires TLS 1.3.",
                "remediation": "Enable TLS 1.3 immediately — FIPS 203 ML-KEM hybrid key exchange is only specified for TLS 1.3.",
                "fix_snippet": REMEDIATION_SNIPPETS["tls_disable_12"],
                "crypto_asset_type": "protocol",
            }
        )
    elif tls12_accepted:
        findings.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (Protocol Downgrade)",
                "rule_id": "TLS-12-FALLBACK",
                "title": "Legacy TLS 1.2 Fallback Still Accepted",
                "algorithm": "TLSv1.2",
                "hndl_category": "PROTOCOL_HYGIENE",
                "severity": "MEDIUM",
                "quantum_status": "TRANSITIONAL",
                "nist_level": 0,
                "evidence": "Server accepts TLS 1.2 connections alongside TLS 1.3; TLS 1.2 cannot negotiate ML-KEM.",
                "remediation": "Disable TLS 1.2 on modern APIs and internal endpoints to prevent classical-only downgrade attacks.",
                "fix_snippet": REMEDIATION_SNIPPETS["tls_disable_12"],
                "crypto_asset_type": "protocol",
            }
        )
    else:
        findings.append(
            {
                "surface": "TLS",
                "target": target_label,
                "location": f"{target_label} (Protocol Hygiene)",
                "rule_id": "TLS-13-ONLY",
                "title": "Strict TLS 1.3 Enforced (TLS 1.2 Disabled)",
                "algorithm": "TLSv1.3",
                "hndl_category": "PROTOCOL_HYGIENE",
                "severity": "SAFE",
                "quantum_status": "QUANTUM_SAFE",
                "nist_level": 3,
                "evidence": "TLS 1.3 active and TLS 1.2 fallback rejected.",
                "remediation": "Excellent protocol hygiene.",
                "fix_snippet": None,
                "crypto_asset_type": "protocol",
            }
        )

    return findings, (kex_qstatus == "QUANTUM_SAFE")


def probe_tls_batch(
    raw_targets: Any,
    allow_local: bool = False,
    max_workers: int = 6,
    timeout_sec: float = 8.0,
) -> Dict[str, Any]:
    targets = parse_target_list(raw_targets)
    if not targets:
        return {"endpoints": [], "findings": []}

    results_by_key: Dict[Tuple[str, int], Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as ex:
        fmap = {
            ex.submit(probe_single_tls_endpoint, h, p, allow_local, timeout_sec): (h, p)
            for (h, p) in targets
        }
        for fut in as_completed(fmap):
            key = fmap[fut]
            try:
                results_by_key[key] = fut.result()
            except Exception as e:
                results_by_key[key] = {
                    "target": f"{key[0]}:{key[1]}",
                    "host": key[0],
                    "port": key[1],
                    "reachable": False,
                    "error": str(e),
                    "findings": [],
                }

    endpoints = [results_by_key[k] for k in targets]
    all_findings: List[Dict[str, Any]] = []
    for ep in endpoints:
        all_findings.extend(ep.get("findings", []))
    return {"endpoints": endpoints, "findings": all_findings}


# ==============================================================================
# Live SSH Server PQC Key-Exchange Prober (Pure Stdlib SSH_MSG_KEXINIT Parser)
# ==============================================================================
def _parse_ssh_kexinit(payload: bytes) -> Dict[str, List[str]]:
    """Parses RFC 4253 SSH_MSG_KEXINIT (opcode 20) name-lists."""
    if len(payload) < 17 or payload[0] != 20:
        return {}
    pos = 17  # skip opcode (1B) + random cookie (16B)
    fields = ("kex_algorithms", "server_host_key_algorithms", "encryption_c2s", "encryption_s2c")
    out: Dict[str, List[str]] = {}
    for name in fields:
        if pos + 4 > len(payload):
            break
        slen = struct.unpack("!I", payload[pos : pos + 4])[0]
        pos += 4
        if pos + slen > len(payload):
            break
        raw = payload[pos : pos + slen].decode("ascii", errors="ignore")
        pos += slen
        out[name] = [x.strip() for x in raw.split(",") if x.strip()]
    return out


def probe_ssh_endpoint(
    host: str,
    port: int = 22,
    allow_local: bool = False,
    timeout_sec: float = 6.0,
) -> Dict[str, Any]:
    """Connects to a live SSH server, reads SSH-2.0 banner + SSH_MSG_KEXINIT, and checks hybrid ML-KEM/sntrup KEX."""
    t0 = time.perf_counter()
    target_label = f"ssh://{host}:{port}"
    safe, reason, resolved_ips = check_ssrf_safe(host, port, allow_local=allow_local)
    if not safe:
        return {
            "target": target_label,
            "host": host,
            "port": port,
            "reachable": False,
            "error": reason,
            "findings": [],
        }

    pinned_ip = resolved_ips[0] if resolved_ips else host
    banner = ""
    kex_info: Dict[str, List[str]] = {}
    try:
        af = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
        with socket.socket(af, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_sec)
            s.connect((pinned_ip, int(port)))
            buf = b""
            banner = ""
            rest = b""
            # RFC 4253 Section 4.2 allows optional pre-banner text lines before `SSH-2.0-...`
            for _ in range(16):
                while b"\n" not in buf and len(buf) < 4096:
                    chunk = s.recv(512)
                    if not chunk:
                        break
                    buf += chunk
                if b"\n" not in buf:
                    line = buf
                    buf = b""
                else:
                    line, buf = buf.split(b"\n", 1)
                cand = line.decode("ascii", errors="ignore").strip()
                if cand.startswith("SSH-"):
                    banner = cand
                    rest = buf
                    break
                if not buf and not cand:
                    break
            if not banner.startswith("SSH-"):
                raise RuntimeError(f"Non-SSH banner: {banner[:60]}")
            s.sendall(b"SSH-2.0-QuantumAudit_PQC_1.0\r\n")

            # Read binary SSH packet: uint32 packet_length | byte padding_length | payload | padding
            pkt_buf = rest
            while len(pkt_buf) < 5:
                chunk = s.recv(4096)
                if not chunk:
                    break
                pkt_buf += chunk
            if len(pkt_buf) < 5:
                raise RuntimeError("SSH server closed before KEXINIT")
            pkt_len = struct.unpack("!I", pkt_buf[:4])[0]
            if pkt_len < 2 or pkt_len > 65536:
                raise RuntimeError(f"Unexpected SSH packet size: {pkt_len}")
            total_needed = 4 + pkt_len
            while len(pkt_buf) < total_needed:
                chunk = s.recv(4096)
                if not chunk:
                    break
                pkt_buf += chunk
            pad_len = pkt_buf[4]
            payload = pkt_buf[5 : 4 + pkt_len - pad_len]
            kex_info = _parse_ssh_kexinit(payload)
    except Exception as e:
        return {
            "target": target_label,
            "host": host,
            "port": port,
            "reachable": False,
            "error": str(e)[:220],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "findings": [
                {
                    "surface": "SSH",
                    "target": target_label,
                    "location": target_label,
                    "rule_id": "SSH-CONNECT-ERROR",
                    "title": f"SSH Probe Failed on {target_label}",
                    "algorithm": "UNREACHABLE",
                    "hndl_category": "PROTOCOL_HYGIENE",
                    "severity": "MEDIUM",
                    "quantum_status": "UNKNOWN",
                    "nist_level": 0,
                    "evidence": str(e)[:200],
                    "remediation": "Verify SSH port reachability or firewall allowlist.",
                    "fix_snippet": None,
                }
            ],
        }

    kex_list = kex_info.get("kex_algorithms") or []
    host_keys = kex_info.get("server_host_key_algorithms") or []
    ciphers_c2s = kex_info.get("encryption_c2s") or []
    pqc_kexs = [k for k in kex_list if ("mlkem" in k.lower() or "sntrup761" in k.lower())]
    has_mlkem = any("mlkem" in k.lower() for k in pqc_kexs)
    pqc_active = bool(pqc_kexs)

    if has_mlkem:
        ssh_title = f"Post-Quantum Hybrid SSH KEX Active ({next(k for k in pqc_kexs if 'mlkem' in k.lower())})"
        ssh_algo, ssh_sev, ssh_qs, ssh_lvl = "X25519MLKEM768", "SAFE", "QUANTUM_SAFE", 3
        ssh_rem = "OpenSSH NIST FIPS 203 hybrid ML-KEM key exchange is advertised live."
        ssh_fix = None
    elif pqc_active:
        ssh_title = f"Non-NIST Hybrid SSH KEX Active ({pqc_kexs[0]}) — Upgrade to FIPS 203 ML-KEM"
        ssh_algo, ssh_sev, ssh_qs, ssh_lvl = "SNTRUP761X25519", "LOW", "TRANSITIONAL", 0
        ssh_rem = "sntrup761x25519 provides pre-FIPS hybrid protection, but is not NIST FIPS 203 standardized. Upgrade to OpenSSH >= 9.9 with mlkem768x25519-sha256."
        ssh_fix = REMEDIATION_SNIPPETS["ssh_pqc_kex"]
    else:
        ssh_title = "Classical-Only Live SSH Key Exchange (HNDL Risk)"
        ssh_algo, ssh_sev, ssh_qs, ssh_lvl = "X25519", "CRITICAL", "QUANTUM_VULNERABLE", 0
        ssh_rem = "Upgrade to OpenSSH >= 9.9 and enable mlkem768x25519-sha256 in /etc/ssh/sshd_config."
        ssh_fix = REMEDIATION_SNIPPETS["ssh_pqc_kex"]

    findings: List[Dict[str, Any]] = [
        {
            "surface": "SSH",
            "target": target_label,
            "location": f"{target_label} (SSH KEX)",
            "rule_id": "SSH-PQC-KEX",
            "title": ssh_title,
            "algorithm": ssh_algo,
            "hndl_category": "KEY_EXCHANGE",
            "severity": ssh_sev,
            "quantum_status": ssh_qs,
            "nist_level": ssh_lvl,
            "evidence": f"Banner={banner[:60]} | KEX={', '.join(kex_list[:5])}",
            "remediation": ssh_rem,
            "fix_snippet": ssh_fix,
            "crypto_asset_type": "protocol",
        }
    ]
    # Audit SSH host key algorithms for broken legacy SHA-1 / DSA keys
    weak_hk = [hk for hk in host_keys if hk in ("ssh-dss", "ssh-rsa")]
    if weak_hk:
        findings.append(
            {
                "surface": "SSH",
                "target": target_label,
                "location": f"{target_label} (SSH Host Keys)",
                "rule_id": "SSH-WEAK-HOST-KEY",
                "title": f"Deprecated SHA-1 / Legacy SSH Host Key Advertised ({', '.join(weak_hk)})",
                "algorithm": "SHA-1" if "ssh-rsa" in weak_hk else "DSA-1024",
                "hndl_category": "SIGNATURE",
                "severity": "CRITICAL" if "ssh-dss" in weak_hk else "HIGH",
                "quantum_status": "BROKEN_CLASSICAL",
                "nist_level": 0,
                "evidence": f"HostKeyAlgorithms={', '.join(host_keys[:6])}",
                "remediation": "Disable legacy ssh-dss and ssh-rsa (SHA-1) in sshd_config; prefer ssh-ed25519 or rsa-sha2-512 while tracking PQC SSH host key standards.",
                "fix_snippet": REMEDIATION_SNIPPETS["ssh_pqc_kex"],
                "crypto_asset_type": "algorithm",
            }
        )
    # Audit SSH symmetric ciphers for broken 3DES / RC4 or absence of 256-bit AEAD
    broken_ssh_c = [c for c in ciphers_c2s if any(w in c.lower() for w in ("3des", "arcfour", "blowfish", "cast128", "-cbc"))]
    if broken_ssh_c:
        findings.append(
            {
                "surface": "SSH",
                "target": target_label,
                "location": f"{target_label} (SSH Ciphers)",
                "rule_id": "SSH-WEAK-CIPHER",
                "title": f"Legacy / Weak SSH Ciphers Advertised ({', '.join(broken_ssh_c[:4])})",
                "algorithm": "3DES" if any("3des" in c.lower() for c in broken_ssh_c) else "AES-128-CBC",
                "hndl_category": "SYMMETRIC_HASH",
                "severity": "CRITICAL" if any(("3des" in c.lower() or "arcfour" in c.lower()) for c in broken_ssh_c) else "MEDIUM",
                "quantum_status": "BROKEN_CLASSICAL" if any(("3des" in c.lower() or "arcfour" in c.lower()) for c in broken_ssh_c) else "TRANSITIONAL",
                "nist_level": 0,
                "evidence": f"Ciphers={', '.join(ciphers_c2s[:6])}",
                "remediation": "Restrict sshd_config Ciphers to aes256-gcm@openssh.com and chacha20-poly1305@openssh.com.",
                "fix_snippet": REMEDIATION_SNIPPETS["ssh_pqc_kex"],
                "crypto_asset_type": "algorithm",
            }
        )
    return {
        "target": target_label,
        "host": host,
        "port": port,
        "reachable": True,
        "banner": banner,
        "pqc_kex_active": pqc_active,
        "pqc_kex_algorithms": pqc_kexs,
        "kex_algorithms": kex_list,
        "host_key_algorithms": kex_info.get("server_host_key_algorithms") or [],
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "findings": findings,
    }


def probe_ssh_batch(raw_targets: Any, allow_local: bool = False, timeout_sec: float = 6.0) -> Dict[str, Any]:
    parsed = parse_target_list(raw_targets, default_port=22)
    if not parsed:
        return {"endpoints": [], "findings": []}

    endpoints: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(6, len(parsed))) as ex:
        for res in ex.map(lambda hp: probe_ssh_endpoint(hp[0], hp[1], allow_local, timeout_sec), parsed):
            endpoints.append(res)
            findings.extend(res.get("findings") or [])
    return {"endpoints": endpoints, "findings": findings}


# ==============================================================================
# Certificate Transparency Subdomain Auto-Discovery (crt.sh)
# ==============================================================================
def discover_subdomains(root_domain: str, limit: int = 25, timeout_sec: float = 10.0) -> Dict[str, Any]:
    """Queries public Certificate Transparency logs (crt.sh) to discover active subdomains for perimeter PQC scanning."""
    host, _ = parse_tls_target(root_domain)
    if host.startswith("www."):
        host = host[4:]
    if "." not in host or len(host) > 180:
        raise ValueError("Provide a valid root domain such as example.com.")
    if is_domain_opted_out(host):
        raise ValueError(f"Opt-Out Guard: {host} has opted out of automated scanning on QuantumAudit.")

    q = urllib.parse.quote(f"%.{host}")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "QuantumAudit-PQC/1.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            rows = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8", errors="ignore") or "[]")
    except Exception as e:
        raise RuntimeError(f"Certificate Transparency lookup failed for {host}: {e}")

    found = {host}
    for row in rows if isinstance(rows, list) else []:
        for cand in str(row.get("name_value") or "").splitlines():
            c = cand.strip().lower().lstrip("*.")
            if c.endswith("." + host) and re.match(r"^[a-z0-9.-]+$", c) and ".." not in c:
                found.add(c)
            if len(found) >= max(5, int(limit)) * 3:
                break
    ordered = [host] + sorted(x for x in found if x != host)[: max(1, int(limit) - 1)]
    return {"root_domain": host, "count": len(ordered), "subdomains": ordered}
