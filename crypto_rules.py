"""
Post-Quantum Cryptography (PQC) Ruleset, Versioned Policy-as-Code Rulepacks,
HNDL-Aware Readiness Scoring, Compliance Profiles (NIST FIPS, NSA CNSA 2.0,
EU BSI/ANSSI, PCI-DSS 4.0, HIPAA HNDL + custom JSON overrides), and Scan Diff Engine.
"""
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RULEPACK_PATH = Path(__file__).resolve().parent / "rulepacks" / "v2026.12.json"

_FALLBACK_PROFILES: Dict[str, Dict[str, Any]] = {
    "NIST_FIPS": {
        "key": "NIST_FIPS",
        "label": "NIST FIPS 203-206 Standard",
        "description": "Balanced commercial PQC baseline (NIST Level 3+ hybrid ML-KEM-768 / ML-DSA-65, AES-256/128, SHA-256+).",
        "require_level_5": False,
        "require_hybrid_kex": False,
        "disallow_tls12_fallback": False,
        "hndl_score_cap": 69.0,
        "weights": {"KEY_EXCHANGE": 0.45, "SIGNATURE": 0.25, "SYMMETRIC_HASH": 0.20, "PROTOCOL_HYGIENE": 0.10},
        "algo_severity_overrides": {},
        "rule_severity_overrides": {},
    },
}


def _load_rulepack() -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
    if RULEPACK_PATH.is_file():
        try:
            raw = json.loads(RULEPACK_PATH.read_text(encoding="utf-8"))
            profs = raw.get("profiles") or {}
            if isinstance(profs, dict) and "NIST_FIPS" in profs:
                return raw, profs
        except Exception:
            pass
    return {"schema": "quantumaudit.policy-rulepack/v1", "version": "v2026.12", "profiles": _FALLBACK_PROFILES}, dict(_FALLBACK_PROFILES)


RULEPACK_DATA, PROFILES = _load_rulepack()
RULEPACK_VERSION: str = str(RULEPACK_DATA.get("version") or "v2026.12")

SEVERITY_RANK = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def merge_custom_policy(base_profile: Dict[str, Any], custom_policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Safely merges a user-supplied Policy-as-Code JSON override onto a base compliance profile."""
    merged = json.loads(json.dumps(base_profile))
    if not isinstance(custom_policy, dict) or not custom_policy:
        return merged

    if custom_policy.get("label"):
        merged["label"] = str(custom_policy["label"])[:120]
    if custom_policy.get("key"):
        merged["key"] = str(custom_policy["key"]).upper()[:48]
    if custom_policy.get("hndl_score_cap") is not None:
        try:
            merged["hndl_score_cap"] = max(20.0, min(100.0, float(custom_policy["hndl_score_cap"])))
        except (TypeError, ValueError):
            pass
    for flag in ("require_level_5", "require_hybrid_kex", "disallow_tls12_fallback"):
        if flag in custom_policy:
            merged[flag] = bool(custom_policy[flag])

    if isinstance(custom_policy.get("weights"), dict):
        w_in = custom_policy["weights"]
        w_new = dict(merged.get("weights") or {"KEY_EXCHANGE": 0.45, "SIGNATURE": 0.25, "SYMMETRIC_HASH": 0.20, "PROTOCOL_HYGIENE": 0.10})
        for k in list(w_new.keys()):
            if k in w_in:
                try:
                    w_new[k] = max(0.0, float(w_in[k]))
                except (TypeError, ValueError):
                    pass
        w_sum = sum(w_new.values())
        if w_sum > 0:
            merged["weights"] = {k: v / w_sum for k, v in w_new.items()}

    for map_key in ("algo_severity_overrides", "rule_severity_overrides"):
        if isinstance(custom_policy.get(map_key), dict):
            dst = dict(merged.get(map_key) or {})
            for mk, mv in custom_policy[map_key].items():
                if isinstance(mv, dict) and str(mv.get("severity", "")).upper() in SEVERITY_RANK:
                    dst[str(mk).upper()] = {
                        "severity": str(mv["severity"]).upper(),
                        "note": str(mv.get("note") or f"Custom policy override ({merged['label']}).")[:220],
                    }
                elif isinstance(mv, str) and mv.upper() in SEVERITY_RANK:
                    dst[str(mk).upper()] = {
                        "severity": mv.upper(),
                        "note": f"Custom policy override ({merged['label']}).",
                    }
            merged[map_key] = dst

    merged["custom_policy_applied"] = True
    return merged


def load_custom_policy_file(path: str) -> Dict[str, Any]:
    """Loads and parses a user-authored Policy-as-Code JSON file for CLI or API evaluation."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Custom policy JSON must be a top-level object.")
    return raw


# Canonical PQC algorithm catalog aligned with NIST FIPS 203/204/205/206, NIST IR 8547,
# NIST SP 800-208 (LMS/XMSS), IETF RFC 10024 (TLS 1.3 PQ/T Hybrid Groups), and NSA CNSA 2.0.
ALGO_CATALOG: Dict[str, Dict[str, Any]] = {
    "X25519MLKEM768": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.4.2",
        "iana_codepoint": "0x11EC",
        "standard_ref": "NIST FIPS 203 / IETF RFC 10024",
        "remediation": "Hybrid X25519+ML-KEM-768 active (NIST FIPS 203 & IETF RFC 10024 Recommended). For strict CNSA 2.0 (Jan 2027 mandate), also enable SecP384r1MLKEM1024.",
    },
    "SECP256R1MLKEM768": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.4.2",
        "iana_codepoint": "0x11EB",
        "standard_ref": "NIST FIPS 203 / IETF RFC 10024",
        "remediation": "Hybrid P-256+ML-KEM-768 active (NIST FIPS 203 & IETF RFC 10024). For strict CNSA 2.0, add SecP384r1MLKEM1024 (0x11ED).",
    },
    "SECP384R1MLKEM1024": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.4.3",
        "iana_codepoint": "0x11ED",
        "standard_ref": "NIST FIPS 203 / IETF RFC 10024 / NSA CNSA 2.0",
        "remediation": "Full Category-5 hybrid P-384+ML-KEM-1024 active — satisfies NIST FIPS 203, IETF RFC 10024, and NSA CNSA 2.0.",
    },
    "X448MLKEM1024": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.4.3",
        "standard_ref": "NIST FIPS 203",
        "remediation": "Category-5 hybrid X448+ML-KEM-1024 active — quantum-safe.",
    },
    "ML-KEM-1024": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.4.3",
        "standard_ref": "NIST FIPS 203 / NSA CNSA 2.0",
        "remediation": "FIPS 203 ML-KEM-1024 active — satisfies both NIST and NSA CNSA 2.0 Category 5.",
    },
    "ML-KEM-768": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.4.2",
        "standard_ref": "NIST FIPS 203",
        "remediation": "FIPS 203 ML-KEM-768 active (NIST Category 3).",
    },
    "ML-KEM-512": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 1,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.4.1",
        "standard_ref": "NIST FIPS 203",
        "remediation": "Upgrade ML-KEM-512 to ML-KEM-768 (NIST recommended) or ML-KEM-1024 (CNSA 2.0).",
    },
    "HQC": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "",
        "standard_ref": "NIST Code-Based Backup KEM (HQC)",
        "remediation": "NIST-selected code-based backup KEM (HQC) detected — provides mathematical diversity alongside ML-KEM.",
    },
    "KYBER-DRAFT": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "",
        "standard_ref": "Obsoleted Pre-Standard Draft (Replaced by FIPS 203 & RFC 10024)",
        "remediation": "Pre-standard Kyber / X25519Kyber768Draft00 (0x6399) is obsoleted by RFC 10024 and FIPS 203. Upgrade to finalized ML-KEM (X25519MLKEM768 / SecP384r1MLKEM1024).",
    },
    "ML-DSA-87": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.3.19",
        "standard_ref": "NIST FIPS 204 / NSA CNSA 2.0",
        "remediation": "FIPS 204 ML-DSA-87 active — satisfies both NIST and NSA CNSA 2.0 Category 5.",
    },
    "ML-DSA-65": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.3.18",
        "standard_ref": "NIST FIPS 204",
        "remediation": "FIPS 204 ML-DSA-65 active (NIST Category 3).",
    },
    "ML-DSA-44": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 2,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.3.17",
        "standard_ref": "NIST FIPS 204",
        "remediation": "FIPS 204 ML-DSA-44 active (NIST Category 2). Prefer ML-DSA-65/87 for long-lived PKI & CNSA 2.0.",
    },
    "SLH-DSA": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.3.20",
        "standard_ref": "NIST FIPS 205",
        "remediation": "FIPS 205 stateless hash-based SLH-DSA active (NIST backup signature standard; CNSA 2.0 specifies ML-DSA-87 or LMS/XMSS).",
    },
    "FN-DSA": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "",
        "standard_ref": "NIST FIPS 206 (FN-DSA / Falcon)",
        "remediation": "Compact lattice signature (FN-DSA / FIPS 206) detected for bandwidth-constrained environments.",
    },
    "LMS-XMSS": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "1.2.840.113549.1.9.16.3.17",
        "standard_ref": "NIST SP 800-208 / NSA CNSA 2.0 (Software & Firmware Signing)",
        "remediation": "Stateful hash-based signature (LMS/XMSS, SP 800-208) active — CNSA 2.0 approved for software & firmware roots of trust.",
    },
    "DILITHIUM-DRAFT": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "",
        "standard_ref": "Obsoleted Pre-Standard Draft (Replaced by FIPS 204 ML-DSA)",
        "remediation": "Pre-standard Dilithium draft is wire-incompatible with finalized FIPS 204 ML-DSA. Upgrade to ML-DSA-65 or ML-DSA-87.",
    },
    "X25519": {
        "primitive": "key-agree",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.3.101.110",
        "remediation": "Classical-only X25519 key exchange is vulnerable to Shor's algorithm (Harvest Now, Decrypt Later). Enable hybrid X25519MLKEM768.",
    },
    "ECDHE-P256": {
        "primitive": "key-agree",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.10045.3.1.7",
        "remediation": "Classical-only ECDHE key exchange exposes recorded TLS traffic to future quantum decryption. Enable X25519MLKEM768 or SecP256r1MLKEM768.",
    },
    "RSA-KEY-EXCHANGE": {
        "primitive": "pke",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.1.1.1",
        "remediation": "CRITICAL: Non-PFS RSA key transport lacks forward secrecy and is broken by Shor's algorithm. Enable TLS 1.3 with hybrid X25519MLKEM768 immediately.",
    },
    "SNTRUP761X25519": {
        "primitive": "kem",
        "hndl_category": "KEY_EXCHANGE",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "",
        "standard_ref": "OpenSSH Pre-FIPS Hybrid KEX (sntrup761x25519-sha512)",
        "remediation": "Non-NIST hybrid sntrup761x25519 is active; upgrade to OpenSSH >= 9.9 with NIST FIPS 203 mlkem768x25519-sha256 for standards compliance.",
    },
    "AES-256-CBC": {
        "primitive": "block-cipher",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.1.42",
        "remediation": "CBC mode lacks authenticated encryption (AEAD) and is exposed to padding-oracle flaws. Upgrade to AES-256-GCM.",
    },
    "AES-128-CBC": {
        "primitive": "block-cipher",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 1,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.1.2",
        "remediation": "AES-128-CBC is non-AEAD and weakens under Grover's algorithm. Upgrade to AES-256-GCM.",
    },
    "RSA-2048": {
        "primitive": "pke",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.1.1.1",
        "remediation": "RSA-2048 is broken by Shor's algorithm. Plan migration to ML-DSA-65/87 (signatures) and ML-KEM-768/1024 (key transport).",
    },
    "RSA-1024": {
        "primitive": "pke",
        "hndl_category": "SIGNATURE",
        "quantum_status": "BROKEN_CLASSICAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.1.1.1",
        "remediation": "CRITICAL: RSA-1024 is already classically weak and completely quantum-broken. Rotate immediately.",
    },
    "ECDSA": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.10045.2.1",
        "remediation": "ECDSA is vulnerable to Shor's algorithm. Track in CBOM and plan hybrid Ed25519/ECDSA + ML-DSA-65/87 transition.",
    },
    "ED25519": {
        "primitive": "signature",
        "hndl_category": "SIGNATURE",
        "quantum_status": "QUANTUM_VULNERABLE",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.3.101.112",
        "remediation": "Ed25519 is strong classically but vulnerable to Shor's algorithm. Adopt hybrid ML-DSA-65/87 for long-lived roots & artifacts.",
    },
    "AES-256-GCM": {
        "primitive": "ae",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.1.46",
        "remediation": "AES-256-GCM retains 128-bit effective security against Grover's algorithm — fully CNSA 2.0 & NIST compliant.",
    },
    "CHACHA20-POLY1305": {
        "primitive": "ae",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.1.9.16.3.18",
        "remediation": "256-bit ChaCha20-Poly1305 is quantum-resilient under Grover's algorithm (NIST safe; CNSA 2.0 mandates AES-256).",
    },
    "AES-128-GCM": {
        "primitive": "ae",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "TRANSITIONAL",
        "nist_level": 1,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.1.6",
        "remediation": "AES-128 effective strength drops toward 64-bit under Grover's algorithm. Prefer AES-256-GCM for long-term data & CNSA 2.0.",
    },
    "SHA-384": {
        "primitive": "hash",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 5,
        "cnsa_compliant": True,
        "oid": "2.16.840.1.101.3.4.2.2",
        "remediation": "SHA-384/SHA-512 meets both NIST and NSA CNSA 2.0 post-quantum collision resistance.",
    },
    "SHA-256": {
        "primitive": "hash",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "QUANTUM_SAFE",
        "nist_level": 3,
        "cnsa_compliant": False,
        "oid": "2.16.840.1.101.3.4.2.1",
        "remediation": "SHA-256 is NIST quantum-safe; upgrade to SHA-384/SHA-512 if targeting strict NSA CNSA 2.0.",
    },
    "SHA-1": {
        "primitive": "hash",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "BROKEN_CLASSICAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.3.14.3.2.26",
        "remediation": "CRITICAL: SHA-1 is classically broken (SHAttered). Replace immediately with SHA-384 or SHA-256.",
    },
    "MD5": {
        "primitive": "hash",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "BROKEN_CLASSICAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.2.5",
        "remediation": "CRITICAL: MD5 is completely broken. Replace immediately with SHA-384 or SHA-256 (or Argon2id for passwords).",
    },
    "3DES": {
        "primitive": "block-cipher",
        "hndl_category": "SYMMETRIC_HASH",
        "quantum_status": "BROKEN_CLASSICAL",
        "nist_level": 0,
        "cnsa_compliant": False,
        "oid": "1.2.840.113549.3.7",
        "remediation": "CRITICAL: 3DES/DES/RC4 are deprecated and broken (Sweet32). Migrate immediately to AES-256-GCM.",
    },
}


# Copy-paste actionable remediation snippets attached to findings by fix_key
REMEDIATION_SNIPPETS: Dict[str, Dict[str, str]] = {
    "tls_enable_mlkem_nginx": {
        "title": "Enable Hybrid ML-KEM-768 in Nginx (OpenSSL 3.5+ / 4.x) or Cloudflare",
        "code": (
            "# Nginx (with OpenSSL 3.5+ / 4.x):\n"
            "# Use TLSv1.3 only for strict internal/API services, or 'TLSv1.2 TLSv1.3' if legacy public clients require TLS 1.2:\n"
            "ssl_protocols TLSv1.3;\n"
            "ssl_conf_command Groups X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;\n"
            "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\n\n"
            "# Cloudflare Dashboard:\n"
            "# SSL/TLS -> Edge Certificates -> Post-Quantum Cryptography -> ON (X25519MLKEM768)"
        ),
    },
    "tls_cnsa_level5": {
        "title": "Upgrade TLS Key Exchange to CNSA 2.0 Level-5 (ML-KEM-1024)",
        "code": (
            "# OpenSSL 3.5+ / 4.x / Nginx CNSA 2.0 Strict Groups (TLS 1.3 only, AES-256-GCM-SHA384):\n"
            "# For strict NSS/CNSA 2.0 endpoints (note: append ':X25519MLKEM768:X25519' if public commercial clients also connect):\n"
            "ssl_protocols TLSv1.3;\n"
            "ssl_conf_command Groups SecP384r1MLKEM1024:MLKEM1024;\n"
            "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;"
        ),
    },
    "tls_disable_12": {
        "title": "Disable Legacy TLS 1.2 Downgrade (Enforce TLS 1.3 Only)",
        "code": (
            "# Nginx:\n"
            "ssl_protocols TLSv1.3;\n"
            "# Caddy:\n"
            "tls { protocols tls1.3 }\n"
            "# AWS ALB: Select Security Policy ELBSecurityPolicy-TLS13-1-3-2021-06 or newer"
        ),
    },
    "cert_pqc_transition": {
        "title": "Prepare Certificate Chain for FIPS 204 ML-DSA / Crypto-Agility",
        "code": (
            "# Generate an OpenSSL 4.x ML-DSA-65 / ML-DSA-87 key & CSR (for internal PKI / ACME PQC pilots):\n"
            "openssl genpkey -algorithm ML-DSA-65 -out server_mldsa65.key\n"
            "openssl req -new -key server_mldsa65.key -out server_mldsa65.csr -subj '/CN=app.example.com'\n"
            "# Short-term public web: automate 47-90d ACME cert rotation so CA ML-DSA rollout is zero-touch."
        ),
    },
    "code_rsa_ecdsa_migrate": {
        "title": "Migrate Asymmetric Key Exchange / Signatures to Hybrid ML-KEM / ML-DSA",
        "code": (
            "# Python (liboqs-python / OpenSSL 3.5+ provider):\n"
            "import oqs\n"
            "with oqs.KeyEncapsulation('ML-KEM-768') as kem:\n"
            "    pub = kem.generate_keypair()\n"
            "    ct, shared_secret = kem.encap_secret(pub)\n"
            "# Signatures (FIPS 204):\n"
            "with oqs.Signature('ML-DSA-65') as sig:\n"
            "    pub = sig.generate_keypair()\n"
            "    signature = sig.sign(b'payload')"
        ),
    },
    "code_jwt_pqc": {
        "title": "Harden JWT Signing & Prepare for PQC (Short TTLs + ML-DSA Roadmap)",
        "code": (
            "# For multi-service / third-party verifiers: KEEP asymmetric signing behind a centralized JWKS service\n"
            "# with short token TTLs (<=15m) and migrate to FIPS 204 ML-DSA JOSE/COSE as libraries adopt it.\n"
            "# ONLY when issuer and verifier share the exact same trust boundary (single internal service),\n"
            "# symmetric HMAC-SHA384/SHA512 provides immediate quantum safety:\n"
            "jwt.decode(token, shared_secret_48b, algorithms=['HS384'])  # Never accept 'none' or unvalidated headers"
        ),
    },
    "code_weak_hash": {
        "title": "Replace Broken MD5 / SHA-1 Immediately with SHA-384 or SHA-256",
        "code": (
            "# Python:\n"
            "import hashlib\n"
            "digest = hashlib.sha384(data).hexdigest()  # CNSA 2.0 + NIST quantum-safe\n\n"
            "# Node.js:\n"
            "const digest = crypto.createHash('sha384').update(data).digest('hex');"
        ),
    },
    "code_symmetric_256": {
        "title": "Upgrade Symmetric Encryption to AES-256-GCM (Quantum-Safe)",
        "code": (
            "# Python (cryptography):\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "key = AESGCM.generate_key(bit_length=256)\n"
            "ct = AESGCM(key).encrypt(nonce, plaintext, associated_data)\n\n"
            "# Node.js:\n"
            "crypto.createCipheriv('aes-256-gcm', key32Bytes, iv12Bytes);"
        ),
    },
    "ssh_pqc_kex": {
        "title": "Enable OpenSSH Post-Quantum Hybrid Key Exchange (mlkem768x25519)",
        "code": (
            "# /etc/ssh/sshd_config (OpenSSH 9.9+):\n"
            "# Warning: append ',curve25519-sha256' if OpenSSH < 9.0 clients connect to avoid locking out legacy admins!\n"
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"
            "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n"
            "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n"
            "# Rotate legacy ssh-rsa / ssh-dss keys immediately:\n"
            "ssh-keygen -t ed25519 -a 100 -f ~/.ssh/id_ed25519"
        ),
    },
    "deps_upgrade_pqc": {
        "title": "Upgrade Cryptographic Dependencies to PQC-Capable Releases",
        "code": (
            "# Ensure base images ship OpenSSL 3.5+ / 4.x (Ubuntu 25.04+, Debian 13+, Alpine 3.22+):\n"
            "FROM python:3.13-slim\n"
            "# Python: cryptography>=44.0, pyopenssl>=25.0, or liboqs-python\n"
            "# Node.js: Node 22.12+ / 24+ (OpenSSL 3.5 ML-KEM/ML-DSA support)\n"
            "# Go: Go 1.24+ (crypto/mlkem built into standard library!)"
        ),
    },
}


def score_to_grade(score: float) -> str:
    s = float(score)
    if s >= 95:
        return "A+"
    if s >= 88:
        return "A"
    if s >= 80:
        return "A-"
    if s >= 72:
        return "B+"
    if s >= 65:
        return "B"
    if s >= 55:
        return "C"
    if s >= 40:
        return "D"
    return "F"


def compute_readiness_score(
    findings: List[Dict[str, Any]],
    profile_key: str = "NIST_FIPS",
    custom_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    HNDL-Aware Weighted Readiness Scoring Engine driven by versioned Policy-as-Code rulepacks
    (rulepacks/v2026.12.json) + optional user-supplied custom policy JSON overrides.
    """
    base_prof = PROFILES.get(str(profile_key or "NIST_FIPS").upper(), PROFILES["NIST_FIPS"])
    prof = merge_custom_policy(base_prof, custom_policy)

    cat_scores: Dict[str, float] = {
        "KEY_EXCHANGE": 100.0,
        "SIGNATURE": 100.0,
        "SYMMETRIC_HASH": 100.0,
        "PROTOCOL_HYGIENE": 100.0,
    }
    raw_weights = prof.get("weights") or {}
    cat_weights = {
        "KEY_EXCHANGE": float(raw_weights.get("KEY_EXCHANGE", 0.45)),
        "SIGNATURE": float(raw_weights.get("SIGNATURE", 0.25)),
        "SYMMETRIC_HASH": float(raw_weights.get("SYMMETRIC_HASH", 0.20)),
        "PROTOCOL_HYGIENE": float(raw_weights.get("PROTOCOL_HYGIENE", 0.10)),
    }
    algo_overrides = {str(k).upper(): v for k, v in (prof.get("algo_severity_overrides") or {}).items()}
    rule_overrides = {str(k).upper(): v for k, v in (prof.get("rule_severity_overrides") or {}).items()}
    hndl_cap = float(prof.get("hndl_score_cap", 69.0))
    req_level_5 = bool(prof.get("require_level_5", False))
    req_hybrid_kex = bool(prof.get("require_hybrid_kex", False))
    disallow_tls12 = bool(prof.get("disallow_tls12_fallback", False))

    cat_counts: Dict[str, Dict[str, int]] = {
        k: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
        for k in cat_scores
    }

    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
    seen_penalties: Dict[Tuple[str, str], int] = {}
    hndl_immediate_count = 0
    pqc_adopted_count = 0
    _standalone_kems = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "MLKEM512", "MLKEM768", "MLKEM1024", "HQC"}

    for f in findings:
        cat = str(f.get("hndl_category", "PROTOCOL_HYGIENE")).upper()
        if cat not in cat_scores:
            cat = "PROTOCOL_HYGIENE"

        sev = str(f.get("severity", "LOW")).upper()
        algo = str(f.get("algorithm", "")).upper()
        rule_id = str(f.get("rule_id", "")).upper()
        has_l5_backup = bool(f.get("cnsa_level5_supported", False))

        # Apply declarative policy overrides (rule-level and algorithm-level)
        # Skip Level-3 KEX downgrade when endpoint was ALSO verified to support CNSA 2.0 Level-5!
        ov = rule_overrides.get(rule_id) or (
            None
            if (has_l5_backup and cat == "KEY_EXCHANGE" and req_level_5 and algo in ("X25519MLKEM768", "SECP256R1MLKEM768"))
            else algo_overrides.get(algo)
        )
        if isinstance(ov, dict):
            ov_sev = str(ov.get("severity", "")).upper()
            if ov_sev in SEVERITY_RANK and (
                SEVERITY_RANK[ov_sev] > SEVERITY_RANK.get(sev, 0) or prof.get("custom_policy_applied")
            ):
                sev = ov_sev
                f["severity"] = ov_sev
                note = str(ov.get("note") or f"Adjusted by policy {prof['label']}.")
                f["policy_note"] = note
                f["cnsa_note"] = note

        # Enforce declarative boolean policy flags (so custom & built-in flags always take effect)
        if rule_id == "TLS-12-FALLBACK" and rule_id not in rule_overrides:
            if disallow_tls12 and SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK["MEDIUM"]:
                sev = "MEDIUM"
                f["severity"] = "MEDIUM"
                f["policy_note"] = f"TLS 1.2 fallback disallowed under {prof['label']}."
            elif not disallow_tls12 and not prof.get("custom_policy_applied") and sev == "MEDIUM":
                sev = "LOW"
                f["severity"] = "LOW"
                f["policy_note"] = f"Commercial compatibility advisory: TLS 1.2 fallback allowed under {prof['label']} while planning TLS 1.3-only migration."

        if req_hybrid_kex and cat == "KEY_EXCHANGE" and algo in _standalone_kems:
            if SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK["MEDIUM"]:
                sev = "MEDIUM"
                f["severity"] = "MEDIUM"
                f["policy_note"] = f"{prof['label']} requires PQ/Traditional hybrid key exchange (e.g. X25519MLKEM768) rather than standalone {algo}."

        if (
            req_level_5
            and not has_l5_backup
            and f.get("quantum_status") == "QUANTUM_SAFE"
            and int(f.get("nist_level") or 0) < 5
            and cat in ("KEY_EXCHANGE", "SIGNATURE", "SYMMETRIC_HASH")
            and algo not in algo_overrides
        ):
            if SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK["MEDIUM"]:
                sev = "MEDIUM"
                f["severity"] = "MEDIUM"
                f["policy_note"] = f"{prof['label']} requires NIST Level 5 parameters (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)."
                f["cnsa_note"] = f["policy_note"]

        if sev not in severity_totals:
            sev = "LOW"
        severity_totals[sev] += 1
        cat_counts[cat][sev] += 1

        if f.get("quantum_status") == "QUANTUM_SAFE":
            pqc_adopted_count += 1
        if cat == "KEY_EXCHANGE" and sev in ("CRITICAL", "HIGH"):
            hndl_immediate_count += 1

        # Diminishing penalty per (category, rule_id/algorithm) so breadth AND depth both matter
        dedupe_key = (cat, str(f.get("rule_id") or algo or f.get("title", "")))
        occ = seen_penalties.get(dedupe_key, 0)
        seen_penalties[dedupe_key] = occ + 1
        decay = 1.0 / (1.0 + occ * 0.65)

        base_pen = {
            "CRITICAL": 36.0 if cat == "KEY_EXCHANGE" else 28.0,
            "HIGH": 20.0 if cat == "KEY_EXCHANGE" else 14.0,
            "MEDIUM": 8.0,
            "LOW": 3.0,
            "SAFE": 0.0,
        }[sev]

        cat_scores[cat] = max(0.0, cat_scores[cat] - base_pen * decay)

    # Small bonus (+4 max) inside Key Exchange ONLY if all KEX findings are SAFE (never mask Level-3/hybrid policy penalties)
    if (
        cat_counts["KEY_EXCHANGE"]["SAFE"] > 0
        and cat_counts["KEY_EXCHANGE"]["CRITICAL"] == 0
        and cat_counts["KEY_EXCHANGE"]["HIGH"] == 0
        and cat_counts["KEY_EXCHANGE"]["MEDIUM"] == 0
    ):
        cat_scores["KEY_EXCHANGE"] = min(100.0, cat_scores["KEY_EXCHANGE"] + 4.0)

    overall = sum(cat_scores[k] * cat_weights[k] for k in cat_scores)
    overall = round(max(0.0, min(100.0, overall)), 1)

    # Guard: if ALL findings are UNREACHABLE / UNKNOWN (no real crypto assets verified), NEVER award a fake A+!
    verified_assets = [f for f in findings if str(f.get("algorithm", "")).upper() not in ("", "UNREACHABLE", "UNKNOWN")]
    if findings and not verified_assets:
        return {
            "profile": prof["key"],
            "profile_label": prof["label"],
            "rulepack_version": RULEPACK_VERSION,
            "custom_policy_applied": bool(prof.get("custom_policy_applied", False)),
            "score": 0.0,
            "grade": "N/A",
            "hndl_risk_level": "UNVERIFIED (Endpoint Unreachable / Blocked)",
            "hndl_immediate_count": 0,
            "pqc_adopted_count": 0,
            "severity_counts": severity_totals,
            "category_scores": {k: 0.0 for k in cat_scores},
            "category_counts": cat_counts,
            "weights": {k: round(v, 4) for k, v in cat_weights.items()},
        }

    # Hard cap: if any CRITICAL/HIGH Key Exchange (immediate HNDL) exists, score cannot exceed policy cap
    if hndl_immediate_count > 0 and overall > hndl_cap:
        overall = hndl_cap

    grade = score_to_grade(overall)

    if hndl_immediate_count > 0:
        hndl_risk_level = "HIGH (Immediate Harvest-Now-Decrypt-Later Exposure)"
    elif severity_totals["CRITICAL"] > 0:
        hndl_risk_level = "ELEVATED (Broken Classical Primitives Present)"
    elif severity_totals["HIGH"] > 0:
        hndl_risk_level = "MODERATE (Transition Classical Signatures to ML-DSA)"
    else:
        hndl_risk_level = "LOW (Post-Quantum Ready)"

    return {
        "profile": prof["key"],
        "profile_label": prof["label"],
        "rulepack_version": RULEPACK_VERSION,
        "custom_policy_applied": bool(prof.get("custom_policy_applied", False)),
        "score": overall,
        "grade": grade,
        "hndl_risk_level": hndl_risk_level,
        "hndl_immediate_count": hndl_immediate_count,
        "pqc_adopted_count": pqc_adopted_count,
        "severity_counts": severity_totals,
        "category_scores": {k: round(v, 1) for k, v in cat_scores.items()},
        "category_counts": cat_counts,
        "weights": {k: round(v, 4) for k, v in cat_weights.items()},
    }


def _finding_fingerprint(f: Dict[str, Any]) -> str:
    return "|".join(
        [
            str(f.get("surface", "")),
            str(f.get("target", "")),
            str(f.get("location", "")),
            str(f.get("rule_id", "")),
            str(f.get("algorithm", "")),
        ]
    )


def diff_scans(baseline_scan: Dict[str, Any], current_scan: Dict[str, Any]) -> Dict[str, Any]:
    """Computes a crisp side-by-side PQC readiness diff between two historical scans."""
    base_findings = baseline_scan.get("findings", [])
    curr_findings = current_scan.get("findings", [])

    # Focus diff on actionable non-SAFE findings (and separately track newly adopted PQC SAFE assets!)
    base_vuln = {_finding_fingerprint(f): f for f in base_findings if f.get("severity") != "SAFE"}
    curr_vuln = {_finding_fingerprint(f): f for f in curr_findings if f.get("severity") != "SAFE"}

    base_safe = {_finding_fingerprint(f): f for f in base_findings if f.get("severity") == "SAFE"}
    curr_safe = {_finding_fingerprint(f): f for f in curr_findings if f.get("severity") == "SAFE"}

    resolved = [base_vuln[k] for k in base_vuln if k not in curr_vuln]
    regressions = [curr_vuln[k] for k in curr_vuln if k not in base_vuln]
    unchanged_vuln = [curr_vuln[k] for k in curr_vuln if k in base_vuln]
    newly_quantum_safe = [curr_safe[k] for k in curr_safe if k not in base_safe]

    base_score = float(baseline_scan.get("summary", {}).get("score", baseline_scan.get("score", 0.0)))
    curr_score = float(current_scan.get("summary", {}).get("score", current_scan.get("score", 0.0)))
    score_delta = round(curr_score - base_score, 1)

    return {
        "baseline_id": baseline_scan.get("id"),
        "current_id": current_scan.get("id"),
        "baseline_title": baseline_scan.get("title", ""),
        "current_title": current_scan.get("title", ""),
        "baseline_score": base_score,
        "current_score": curr_score,
        "baseline_grade": baseline_scan.get("summary", {}).get("grade", baseline_scan.get("grade", "?")),
        "current_grade": current_scan.get("summary", {}).get("grade", current_scan.get("grade", "?")),
        "score_delta": score_delta,
        "trend": "IMPROVED" if score_delta > 0.5 else ("REGRESSED" if score_delta < -0.5 else "STABLE"),
        "resolved_count": len(resolved),
        "regression_count": len(regressions),
        "unchanged_vuln_count": len(unchanged_vuln),
        "newly_safe_count": len(newly_quantum_safe),
        "resolved": resolved,
        "regressions": regressions,
        "newly_quantum_safe": newly_quantum_safe,
    }
