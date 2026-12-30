"""
Multi-Ecosystem Codebase, Config, Dependency & Cryptographic Artifact Scanner.

Supports three safe read-only ingestion modes:
  1. Local Directory Path
  2. Public GitHub Repository URL (shallow temp clone, auto-deleted)
  3. ZIP Archive Upload (with Zip-Slip traversal guard & size caps)

Security Guarantee:
  - Private key files (`BEGIN ... PRIVATE KEY`) are NEVER copied, logged, or returned;
    only key-type metadata and file location are recorded in the CBOM.
"""
import ast
import fnmatch
import io
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import tokenize
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from crypto_rules import REMEDIATION_SNIPPETS
from tls_prober import find_openssl_binary, inspect_x509_pem

logger = logging.getLogger("QuantumAudit.RepoScanner")

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".next",
    ".idea", ".vscode", "vendor", "Pods", ".qa_keys",
}

CODE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".go", ".java", ".kt", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".rb", ".php", ".cs", ".swift", ".sh",
}
CONFIG_EXTS = {".conf", ".cfg", ".ini", ".tf", ".hcl", ".yaml", ".yml", ".toml", ".env"}
CONFIG_NAMES = {"dockerfile", "caddyfile", "nginx.conf", "sshd_config", "ssh_config", "haproxy.cfg"}
CERT_EXTS = {".pem", ".crt", ".cer", ".pub", ".key"}
MANIFEST_NAMES = {"requirements.txt", "pyproject.toml", "package.json", "go.mod", "cargo.toml", "pom.xml"}

MAX_FILE_BYTES = 512 * 1024  # 512 KB per source/config file
MAX_SCAN_FILES = 1500
MAX_ZIP_UNCOMPRESSED_BYTES = 40 * 1024 * 1024  # 40 MB zip-bomb cap


# (rule_id, pattern, title, algorithm, hndl_category, severity, quantum_status, nist_level, fix_key, remediation)
CODE_RULES: List[Tuple[str, re.Pattern, str, str, str, str, str, int, Optional[str], str]] = [
    # --- Existing Post-Quantum Cryptography Adoption (SAFE / POSITIVE!) ---
    (
        "CODE-PQC-HYBRID-MLKEM-1024",
        re.compile(r"\b(SecP384r1MLKEM1024|X448MLKEM1024)\b", re.I),
        "Post-Quantum Category 5 Hybrid Key Encapsulation Detected (SecP384r1MLKEM1024 / CNSA 2.0)",
        "SecP384r1MLKEM1024",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "NIST FIPS 203, IETF RFC 10024, EU BSI/ANSSI & NSA CNSA 2.0 Category 5 hybrid ML-KEM-1024 adoption detected.",
    ),
    (
        "CODE-PQC-MLKEM-1024",
        re.compile(r"\b(?<!SecP384r1)(?<!X448)(ML[-_]?KEM[-_]?1024|MLKEM1024)\b", re.I),
        "Post-Quantum Category 5 Key Encapsulation Detected (ML-KEM-1024 / CNSA 2.0)",
        "ML-KEM-1024",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "NIST FIPS 203 & NSA CNSA 2.0 Category 5 ML-KEM-1024 adoption detected.",
    ),
    (
        "CODE-PQC-HYBRID-MLKEM-768",
        re.compile(r"\b(X25519MLKEM768|SecP256r1MLKEM768)\b", re.I),
        "Post-Quantum Hybrid Key Encapsulation Detected (RFC 10024 ML-KEM-768)",
        "X25519MLKEM768",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST FIPS 203 & IETF RFC 10024 PQ/Traditional hybrid ML-KEM-768 adoption detected (EU BSI/ANSSI compliant).",
    ),
    (
        "CODE-PQC-MLKEM-512",
        re.compile(r"\b(ML[-_]?KEM[-_]?512|MLKEM512)\b", re.I),
        "Transitional Level-1 Post-Quantum KEM Detected (ML-KEM-512)",
        "ML-KEM-512",
        "KEY_EXCHANGE",
        "LOW",
        "TRANSITIONAL",
        1,
        "tls_enable_mlkem_nginx",
        "ML-KEM-512 provides only NIST Level 1 security; prefer ML-KEM-768 (NIST recommended) or ML-KEM-1024 (CNSA 2.0).",
    ),
    (
        "CODE-PQC-MLKEM",
        re.compile(r"\b(ML[-_]?KEM[-_]?768|MLKEM768|crypto/mlkem|liboqs|KeyEncapsulation)\b", re.I),
        "Post-Quantum Key Encapsulation Detected (FIPS 203 ML-KEM-768)",
        "ML-KEM-768",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST FIPS 203 ML-KEM-768 adoption detected in codebase.",
    ),
    (
        "CODE-PQC-HQC",
        re.compile(r"\b(HQC[-_]?(128|192|256))\b", re.I),
        "Post-Quantum Code-Based Backup KEM Detected (NIST HQC)",
        "HQC",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST-selected code-based backup KEM (HQC) detected.",
    ),
    (
        "CODE-PQC-MLDSA-87",
        re.compile(r"\b(ML[-_]?DSA[-_]?87)\b", re.I),
        "Post-Quantum Category 5 Digital Signature Detected (ML-DSA-87 / CNSA 2.0)",
        "ML-DSA-87",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "NIST FIPS 204 & NSA CNSA 2.0 Category 5 ML-DSA-87 adoption detected.",
    ),
    (
        "CODE-PQC-MLDSA-44",
        re.compile(r"\b(ML[-_]?DSA[-_]?44)\b", re.I),
        "Post-Quantum Level-2 Digital Signature Detected (ML-DSA-44)",
        "ML-DSA-44",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        2,
        None,
        "NIST FIPS 204 ML-DSA-44 (Level 2) detected; prefer ML-DSA-65 or ML-DSA-87 for long-lived PKI & CNSA 2.0.",
    ),
    (
        "CODE-PQC-MLDSA",
        re.compile(r"\b(ML[-_]?DSA[-_]?65)\b", re.I),
        "Post-Quantum Digital Signature Detected (FIPS 204 ML-DSA-65)",
        "ML-DSA-65",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST FIPS 204 ML-DSA-65 post-quantum digital signature adoption detected.",
    ),
    (
        "CODE-PQC-SLH-DSA",
        re.compile(r"\b(SLH[-_]?DSA(?:[-_]?(?:SHA2|SHAKE)[-_]?\d+[sf])?)\b", re.I),
        "Post-Quantum Stateless Hash-Based Signature Detected (FIPS 205 SLH-DSA)",
        "SLH-DSA",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST FIPS 205 stateless hash-based SLH-DSA signature adoption detected.",
    ),
    (
        "CODE-PQC-FN-DSA",
        re.compile(r"\b(FN[-_]?DSA(?:[-_]?(?:512|1024))?)\b", re.I),
        "Post-Quantum Compact Lattice Signature Detected (FIPS 206 FN-DSA)",
        "FN-DSA",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "NIST FIPS 206 FN-DSA compact lattice signature adoption detected.",
    ),
    (
        "CODE-PQC-LMS-XMSS",
        re.compile(r"\b(LMS_SHA256|XMSS_SHA2|XMSSMT)\b", re.I),
        "Stateful Hash-Based Signature Detected (LMS / XMSS — CNSA 2.0 Firmware/Software)",
        "LMS-XMSS",
        "SIGNATURE",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "NIST SP 800-208 LMS/XMSS stateful hash-based signature detected (CNSA 2.0 approved for software/firmware signing).",
    ),
    (
        "CODE-PQC-OBSOLETE-DRAFT",
        re.compile(r"\b(X25519Kyber768Draft00|Kyber(512|768|1024))\b", re.I),
        "Obsoleted Pre-Standard PQC KEM Draft Detected (Kyber)",
        "KYBER-DRAFT",
        "KEY_EXCHANGE",
        "MEDIUM",
        "TRANSITIONAL",
        0,
        "tls_enable_mlkem_nginx",
        "Pre-standard Kyber drafts are obsoleted by FIPS 203 and IETF RFC 10024. Upgrade to finalized ML-KEM (X25519MLKEM768 / SecP384r1MLKEM1024).",
    ),
    (
        "CODE-PQC-OBSOLETE-DILITHIUM",
        re.compile(r"\b(Dilithium[235])\b", re.I),
        "Obsoleted Pre-Standard PQC Signature Draft Detected (Dilithium)",
        "DILITHIUM-DRAFT",
        "SIGNATURE",
        "MEDIUM",
        "TRANSITIONAL",
        0,
        "code_rsa_ecdsa_migrate",
        "Pre-standard Dilithium drafts are wire-incompatible with finalized FIPS 204 ML-DSA. Upgrade to ML-DSA-65 or ML-DSA-87.",
    ),
    # --- Classical Asymmetric Key Exchange / Public-Key Encryption (HNDL HIGH/CRITICAL) ---
    (
        "CODE-RSA-USAGE",
        re.compile(r"\b(rsa\.generate_private_key|RSA\.generate|generateKeyPairSync\s*\(\s*['\"]rsa['\"]|crypto/rsa|PKCS1v15|OAEP|RSACryptoServiceProvider|KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"])\b"),
        "Quantum-Vulnerable RSA Key Generation / Encryption",
        "RSA-2048",
        "KEY_EXCHANGE",
        "HIGH",
        "QUANTUM_VULNERABLE",
        0,
        "code_rsa_ecdsa_migrate",
        "RSA key exchange & encryption are broken by Shor's algorithm (HNDL risk for long-lived encrypted data). Migrate to hybrid ML-KEM-768/1024.",
    ),
    (
        "CODE-ECDH-USAGE",
        re.compile(r"\b(ec\.ECDH|createECDH|DiffieHellman|X25519PrivateKey|crypto/ecdh|KeyAgreement\.getInstance\s*\(\s*['\"]ECDH['\"])\b"),
        "Classical-Only Diffie-Hellman / ECDH Key Exchange",
        "ECDHE-P256",
        "KEY_EXCHANGE",
        "CRITICAL",
        "QUANTUM_VULNERABLE",
        0,
        "code_rsa_ecdsa_migrate",
        "Classical-only ECDH/DH key agreement is exposed to Harvest-Now-Decrypt-Later attacks. Pair with ML-KEM-768/1024 in hybrid mode.",
    ),
    (
        "CODE-ECDSA-ED25519",
        re.compile(r"\b(ec\.ECDSA|ecdsa\.SigningKey|Ed25519PrivateKey|ed25519\.GenerateKey|crypto/ecdsa|crypto/ed25519|generateKeyPairSync\s*\(\s*['\"](ec|ed25519)['\"])\b"),
        "Quantum-Vulnerable Classical Digital Signature (ECDSA / Ed25519)",
        "ECDSA",
        "SIGNATURE",
        "HIGH",
        "QUANTUM_VULNERABLE",
        0,
        "code_rsa_ecdsa_migrate",
        "Classical ECDSA/Ed25519 signatures will be forgeable by CRQCs. Track in CBOM and plan crypto-agile migration to FIPS 204 ML-DSA.",
    ),
    (
        "CODE-JWT-ASYMMETRIC",
        re.compile(r"['\"](RS256|RS384|RS512|PS256|PS384|PS512)['\"]"),
        "Asymmetric Quantum-Vulnerable RSA JWT Signing Algorithm",
        "RSA-2048",
        "SIGNATURE",
        "MEDIUM",
        "QUANTUM_VULNERABLE",
        0,
        "code_jwt_pqc",
        "Asymmetric RSA JWT algorithms (RS*/PS*) rely on RSA. Enforce short token TTLs and isolate signing behind JWKS for future ML-DSA migration.",
    ),
    (
        "CODE-JWT-ECDSA-EDDSA",
        re.compile(r"['\"](ES256|ES384|ES512|EdDSA)['\"]"),
        "Asymmetric Quantum-Vulnerable ECC/EdDSA JWT Signing Algorithm",
        "ECDSA",
        "SIGNATURE",
        "MEDIUM",
        "QUANTUM_VULNERABLE",
        0,
        "code_jwt_pqc",
        "Asymmetric ECC/EdDSA JWT algorithms (ES*/EdDSA) are vulnerable to Shor's algorithm. Enforce short token TTLs and prepare JWKS for ML-DSA migration.",
    ),
    # --- Classically Broken Primitives (CRITICAL!) ---
    (
        "CODE-WEAK-MD5",
        re.compile(r"\b(hashlib\.md5|createHash\s*\(\s*['\"]md5['\"]|crypto/md5|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|MD5\.new)\b", re.I),
        "Broken Cryptographic Hash: MD5",
        "MD5",
        "SYMMETRIC_HASH",
        "CRITICAL",
        "BROKEN_CLASSICAL",
        0,
        "code_weak_hash",
        "MD5 is completely broken classically and quantumly. Replace immediately with SHA-384 or SHA-256.",
    ),
    (
        "CODE-WEAK-SHA1",
        re.compile(r"\b(hashlib\.sha1|createHash\s*\(\s*['\"]sha1['\"]|crypto/sha1|MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]|SHA1\.new)\b", re.I),
        "Broken Cryptographic Hash: SHA-1",
        "SHA-1",
        "SYMMETRIC_HASH",
        "CRITICAL",
        "BROKEN_CLASSICAL",
        0,
        "code_weak_hash",
        "SHA-1 is broken (collision attacks practical). Replace immediately with SHA-384 or SHA-256.",
    ),
    (
        "CODE-WEAK-3DES-RC4",
        re.compile(r"(?<![!])\b(DES3|TripleDES|3DES|RC4|ARC4|des-ede3|Cipher\.DES)\b", re.I),
        "Deprecated Weak Cipher (3DES / DES / RC4)",
        "3DES",
        "SYMMETRIC_HASH",
        "CRITICAL",
        "BROKEN_CLASSICAL",
        0,
        "code_symmetric_256",
        "3DES/DES/RC4 are broken. Replace immediately with AES-256-GCM.",
    ),
    # --- Symmetric Encryption (AES-128 Transitional vs AES-256 Safe) ---
    (
        "CODE-AES-128",
        re.compile(r"\b(aes-128-(gcm|cbc|ctr)|AES_128|AES128)\b", re.I),
        "Transitional Symmetric Cipher: AES-128",
        "AES-128-GCM",
        "SYMMETRIC_HASH",
        "LOW",
        "TRANSITIONAL",
        1,
        "code_symmetric_256",
        "AES-128 drops toward 64-bit effective strength under Grover's algorithm. Upgrade to AES-256-GCM for long-term & CNSA 2.0 compliance.",
    ),
    (
        "CODE-AES-256-NON-AEAD",
        re.compile(r"\b(aes-256-(cbc|ctr)|AES_256_CBC)\b", re.I),
        "Non-AEAD 256-bit Symmetric Cipher (CBC / CTR)",
        "AES-256-CBC",
        "SYMMETRIC_HASH",
        "LOW",
        "TRANSITIONAL",
        3,
        "code_symmetric_256",
        "256-bit key is Grover-resistant, but CBC/CTR lacks built-in authentication (AEAD). Prefer AES-256-GCM.",
    ),
    (
        "CODE-AES-256-SAFE",
        re.compile(r"\b(aes-256-gcm|AESGCM|AES_256_GCM|ChaCha20Poly1305|chacha20-poly1305)\b", re.I),
        "Quantum-Resilient 256-bit AEAD Symmetric Cipher",
        "AES-256-GCM",
        "SYMMETRIC_HASH",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "256-bit AEAD encryption (AES-256-GCM / ChaCha20-Poly1305) is quantum-safe under Grover's algorithm.",
    ),
    (
        "CODE-SHA-256",
        re.compile(r"\b(hashlib\.(sha256|sha3_256)|createHash\s*\(\s*['\"]sha256['\"]|createHmac\s*\(\s*['\"]sha256['\"]|crypto/sha256)\b", re.I),
        "Standard 256-bit Cryptographic Hash (SHA-256 / SHA3-256)",
        "SHA-256",
        "SYMMETRIC_HASH",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "SHA-256 is NIST quantum-safe; upgrade to SHA-384/SHA-512 when targeting strict NSA CNSA 2.0.",
    ),
    (
        "CODE-HMAC-SHA256-512",
        re.compile(r"\b(hashlib\.(sha384|sha512|sha3_384|sha3_512)|createHmac\s*\(\s*['\"]sha(384|512)['\"])\b", re.I),
        "Quantum-Safe High-Strength Hash / HMAC (SHA-384 / SHA-512 / SHA3)",
        "SHA-384",
        "SYMMETRIC_HASH",
        "SAFE",
        "QUANTUM_SAFE",
        5,
        None,
        "SHA-384 / SHA-512 / SHA-3 meets both NIST and NSA CNSA 2.0 quantum security targets.",
    ),
]

CONFIG_RULES: List[Tuple[str, re.Pattern, str, str, str, str, str, int, Optional[str], str]] = [
    (
        "CFG-TLS-LEGACY",
        re.compile(r"\b(TLSv1(?:\.[012])?(?!\.3)|SSLv3|PROTOCOL_TLSv1|min_version\s*=\s*['\"]?1\.2)\b"),
        "Legacy TLS Version Enabled in Config (Cannot Negotiate ML-KEM)",
        "TLSv1.2",
        "PROTOCOL_HYGIENE",
        "MEDIUM",
        "TRANSITIONAL",
        0,
        "tls_disable_12",
        "Config enables TLS <= 1.2. Enforce TLSv1.3 to support FIPS 203 ML-KEM hybrid key exchange.",
    ),
    (
        "CFG-NGINX-NO-PQC-GROUP",
        re.compile(r"\b(?:ssl_ecdh_curve|ssl_conf_command\s+Groups)\s+(?!.*MLKEM)", re.I),
        "Classical-Only TLS Key Exchange Curves Configured (Nginx)",
        "ECDHE-P256",
        "KEY_EXCHANGE",
        "CRITICAL",
        "QUANTUM_VULNERABLE",
        0,
        "tls_enable_mlkem_nginx",
        "Nginx TLS key-exchange groups omit X25519MLKEM768 / SecP256r1MLKEM768. Add hybrid ML-KEM groups immediately.",
    ),
    (
        "CFG-SSH-PQC",
        re.compile(r"\b(mlkem768x25519-sha256|sntrup761x25519-sha512)\b", re.I),
        "Post-Quantum Hybrid SSH Key Exchange Configured",
        "X25519MLKEM768",
        "KEY_EXCHANGE",
        "SAFE",
        "QUANTUM_SAFE",
        3,
        None,
        "OpenSSH post-quantum hybrid KEX is active.",
    ),
    (
        "CFG-SSH-LEGACY-KEX",
        re.compile(r"\bKexAlgorithms\s+(?!.*(mlkem|sntrup))", re.I),
        "Classical-Only SSH Key Exchange Configured",
        "X25519",
        "KEY_EXCHANGE",
        "HIGH",
        "QUANTUM_VULNERABLE",
        0,
        "ssh_pqc_kex",
        "SSH KexAlgorithms lacks mlkem768x25519-sha256 or sntrup761x25519-sha512.",
    ),
    # --- Cloud IaC (Terraform / AWS KMS / CloudFront / GCP / Azure) & Kubernetes / Envoy ---
    (
        "CFG-TF-KMS-CLASSICAL",
        re.compile(r"\b(RSA_(2048|3072|4096)|ECC_NIST_P(256|384|521)|RSA_SIGN_PKCS1|EC_SIGN_P256)\b"),
        "Cloud KMS Asymmetric Key Configured (Classical RSA / ECC)",
        "RSA-2048",
        "SIGNATURE",
        "HIGH",
        "QUANTUM_VULNERABLE",
        0,
        "code_rsa_ecdsa_migrate",
        "Terraform/Cloud KMS asymmetric key uses classical RSA or ECC. Track in CBOM and plan crypto-agile rotation to ML-DSA / ML-KEM.",
    ),
    (
        "CFG-TF-CLOUDFRONT-LEGACY-TLS",
        re.compile(r"minimum_protocol_version\s*=\s*['\"]?(TLSv1(\.1|\.2)?_20\d\d|SSLv3)['\"]?"),
        "CloudFront / CDN Distribution Allows Legacy TLS 1.2 Policy",
        "TLSv1.2",
        "PROTOCOL_HYGIENE",
        "MEDIUM",
        "TRANSITIONAL",
        0,
        "tls_disable_12",
        "Update CloudFront/CDN minimum_protocol_version to TLSv1.3 where client compatibility permits to enable hybrid ML-KEM.",
    ),
    (
        "CFG-K8S-INGRESS-LEGACY-TLS",
        re.compile(r"(ssl-protocols|tls_minimum_protocol_version|minVersion)\s*[:=]\s*['\"]?(TLSv1\.[012]|VersionTLS1[012])", re.I),
        "Kubernetes Ingress / Proxy Permits Legacy TLS <= 1.2",
        "TLSv1.2",
        "PROTOCOL_HYGIENE",
        "MEDIUM",
        "TRANSITIONAL",
        0,
        "tls_disable_12",
        "Enforce TLS 1.3 minimum on Kubernetes Ingress / Envoy / Traefik controllers and enable ML-KEM hybrid groups.",
    ),
    (
        "CFG-JWKS-ASYMMETRIC",
        re.compile(r'"kty"\s*:\s*"(RSA|EC|OKP)"'),
        "JWKS / JWK Classical Asymmetric Key Set Detected",
        "RSA-2048",
        "SIGNATURE",
        "MEDIUM",
        "QUANTUM_VULNERABLE",
        0,
        "code_jwt_pqc",
        "JWKS advertises classical RSA/EC/OKP keys. Keep access token TTLs short and isolate signing keys for future ML-DSA rotation.",
    ),
]

CRYPTO_DEPENDENCIES: Dict[str, Dict[str, Any]] = {
    "oqs": {"algo": "ML-KEM-768", "sev": "SAFE", "qs": "QUANTUM_SAFE", "lvl": 3, "note": "Open Quantum Safe (liboqs) PQC library present."},
    "liboqs-python": {"algo": "ML-KEM-768", "sev": "SAFE", "qs": "QUANTUM_SAFE", "lvl": 3, "note": "Open Quantum Safe (liboqs) PQC library present."},
    "pqcrypto": {"algo": "ML-KEM-768", "sev": "SAFE", "qs": "QUANTUM_SAFE", "lvl": 3, "note": "Post-quantum cryptography package present."},
    "circl": {"algo": "ML-KEM-768", "sev": "SAFE", "qs": "QUANTUM_SAFE", "lvl": 3, "note": "Cloudflare CIRCL (supports ML-KEM / ML-DSA) present."},
    "cryptography": {"algo": "RSA-2048", "sev": "LOW", "qs": "TRANSITIONAL", "lvl": 0, "note": "Python `cryptography` detected — track version >=44.0 + OpenSSL 3.5+ for PQC agility."},
    "pycryptodome": {"algo": "RSA-2048", "sev": "MEDIUM", "qs": "QUANTUM_VULNERABLE", "lvl": 0, "note": "PyCryptodome is classical-only; plan hybrid liboqs / OpenSSL 3.5+ wrapper for asymmetric crypto."},
    "pyjwt": {"algo": "RSA-2048", "sev": "LOW", "qs": "TRANSITIONAL", "lvl": 0, "note": "PyJWT detected — ensure short token TTLs and prepare JWKS service for ML-DSA migration."},
    "jsonwebtoken": {"algo": "RSA-2048", "sev": "LOW", "qs": "TRANSITIONAL", "lvl": 0, "note": "Node jsonwebtoken detected — audit RS256/ES256 usage and plan crypto-agile rotation."},
    "node-forge": {"algo": "RSA-2048", "sev": "HIGH", "qs": "QUANTUM_VULNERABLE", "lvl": 0, "note": "node-forge is classical pure-JS RSA/PKI (no PQC support). Migrate to Node 22+/24+ native crypto."},
    "openssl": {"algo": "TLSv1.3", "sev": "LOW", "qs": "TRANSITIONAL", "lvl": 0, "note": "OpenSSL dependency detected — verify runtime uses OpenSSL 3.5+ / 4.x for native ML-KEM & ML-DSA."},
    "bouncycastle": {"algo": "ML-KEM-768", "sev": "LOW", "qs": "TRANSITIONAL", "lvl": 3, "note": "BouncyCastle detected — upgrade to >=1.79 for full FIPS 203/204 ML-KEM & ML-DSA support."},
}


def _scan_cert_or_key_file(fpath: Path, rel_path: str, target_label: str, openssl_bin: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    # SECURITY GUARANTEE: Read ONLY the first 128-byte PEM header first so private key bodies
    # are strictly NEVER read into memory, parsed, echoed, or persisted!
    try:
        with open(fpath, "rb") as fh:
            head_bytes = fh.read(128)
    except OSError:
        return findings

    head_text = head_bytes.decode("utf-8", errors="ignore")
    if "PRIVATE KEY-----" in head_text:
        key_type = "RSA" if "RSA PRIVATE KEY" in head_text else ("ECDSA" if "EC PRIVATE KEY" in head_text else "ASYMMETRIC-KEY")
        findings.append(
            {
                "surface": "CERT",
                "target": target_label,
                "location": rel_path,
                "rule_id": "ARTIFACT-PRIVATE-KEY",
                "title": f"Private Key File Detected on Disk ({key_type} — Content Redacted)",
                "algorithm": "RSA-2048" if key_type == "RSA" else "ECDSA",
                "hndl_category": "SIGNATURE",
                "severity": "HIGH",
                "quantum_status": "QUANTUM_VULNERABLE",
                "nist_level": 0,
                "evidence": f"Private key header detected in first 128 bytes of {rel_path} (key body strictly never read or stored).",
                "remediation": "Remove private keys from repositories, store in a secrets vault, and plan rotation to ML-DSA / ML-KEM.",
                "fix_snippet": REMEDIATION_SNIPPETS["cert_pqc_transition"],
                "crypto_asset_type": "related-crypto-material",
            }
        )
        return findings

    try:
        with open(fpath, "rb") as fh:
            raw = fh.read(65536).decode("utf-8", errors="ignore")
    except OSError:
        return findings

    # Secondary safety check in case a private key block appears after a leading comment or cert
    if "PRIVATE KEY-----" in raw:
        key_type = "RSA" if "RSA PRIVATE KEY" in raw else ("ECDSA" if "EC PRIVATE KEY" in raw else "ASYMMETRIC-KEY")
        raw = ""
        findings.append(
            {
                "surface": "CERT",
                "target": target_label,
                "location": rel_path,
                "rule_id": "ARTIFACT-PRIVATE-KEY",
                "title": f"Private Key File Detected on Disk ({key_type} — Content Redacted)",
                "algorithm": "RSA-2048" if key_type == "RSA" else "ECDSA",
                "hndl_category": "SIGNATURE",
                "severity": "HIGH",
                "quantum_status": "QUANTUM_VULNERABLE",
                "nist_level": 0,
                "evidence": f"Private key header detected in {rel_path} (key material redacted and never persisted).",
                "remediation": "Remove private keys from repositories, store in a secrets vault, and plan rotation to ML-DSA / ML-KEM.",
                "fix_snippet": REMEDIATION_SNIPPETS["cert_pqc_transition"],
                "crypto_asset_type": "related-crypto-material",
            }
        )
        return findings

    if "BEGIN CERTIFICATE-----" in raw:
        info = inspect_x509_pem(raw, openssl_bin=openssl_bin)
        if info:
            ck = info.get("normalized_key_algo", "UNKNOWN")
            ck_u = ck.upper()
            bits = int(info.get("key_bits") or 0)
            sig_l = str(info.get("signature_algo") or "").lower()
            is_pqc = ("ML-DSA" in ck_u) or ("SLH-DSA" in ck_u)
            is_broken = ("sha1" in sig_l) or ("md5" in sig_l) or ("RSA" in ck_u and 0 < bits < 2048)
            findings.append(
                {
                    "surface": "CERT",
                    "target": target_label,
                    "location": rel_path,
                    "rule_id": "ARTIFACT-X509-CERT",
                    "title": f"X.509 Certificate Artifact ({ck})",
                    "algorithm": "SHA-1" if "sha1" in sig_l else ("MD5" if "md5" in sig_l else ck),
                    "hndl_category": "SIGNATURE",
                    "severity": "SAFE" if (is_pqc and not is_broken) else ("CRITICAL" if is_broken else "HIGH"),
                    "quantum_status": "QUANTUM_SAFE" if (is_pqc and not is_broken) else ("BROKEN_CLASSICAL" if is_broken else "QUANTUM_VULNERABLE"),
                    "nist_level": (5 if "87" in ck_u else 3) if (is_pqc and not is_broken) else 0,
                    "evidence": f"Subject={info.get('subject', '')[:70]} | Sig={info.get('signature_algo', '')} | Expires={info.get('not_after', '')}",
                    "remediation": (
                        "Post-quantum certificate ready."
                        if (is_pqc and not is_broken)
                        else ("CRITICAL: Certificate uses broken RSA < 2048-bit or SHA-1/MD5 signature. Rotate immediately." if is_broken else "Classical X.509 certificate; schedule PQC ML-DSA migration.")
                    ),
                    "fix_snippet": None if (is_pqc and not is_broken) else REMEDIATION_SNIPPETS["cert_pqc_transition"],
                    "crypto_asset_type": "certificate",
                    "certificate_meta": info,
                }
            )
        return findings

    # SSH Public Key (.pub)
    first_line = raw.strip().splitlines()[0] if raw.strip() else ""
    if first_line.startswith(("ssh-rsa ", "ssh-dss ", "ecdsa-sha2-", "ssh-ed25519 ", "sk-ssh-ed25519")):
        tok = first_line.split()[0]
        if tok == "ssh-dss":
            algo, sev, qs = "DSA-1024", "CRITICAL", "BROKEN_CLASSICAL"
        elif tok == "ssh-rsa":
            algo, sev, qs = "RSA-2048", "HIGH", "QUANTUM_VULNERABLE"
        elif tok.startswith("ecdsa-"):
            algo, sev, qs = "ECDSA", "HIGH", "QUANTUM_VULNERABLE"
        else:
            algo, sev, qs = "ED25519", "MEDIUM", "QUANTUM_VULNERABLE"
        findings.append(
            {
                "surface": "CERT",
                "target": target_label,
                "location": rel_path,
                "rule_id": "ARTIFACT-SSH-PUBKEY",
                "title": f"SSH Public Key ({tok})",
                "algorithm": algo,
                "hndl_category": "SIGNATURE",
                "severity": sev,
                "quantum_status": qs,
                "nist_level": 0,
                "evidence": f"SSH public key prefix: {tok}",
                "remediation": "Ensure OpenSSH 9.9+ with mlkem768x25519-sha256 KEX and rotate legacy ssh-rsa/ssh-dss keys.",
                "fix_snippet": REMEDIATION_SNIPPETS["ssh_pqc_kex"],
                "crypto_asset_type": "related-crypto-material",
            }
        )
    return findings


def _scan_dependency_manifest(fpath: Path, rel_path: str, target_label: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return findings

    for dep_name, meta in CRYPTO_DEPENDENCIES.items():
        if re.search(rf"(?<![a-z0-9_-]){re.escape(dep_name)}(?![a-z0-9_-])", text):
            findings.append(
                {
                    "surface": "DEPENDENCY",
                    "target": target_label,
                    "location": rel_path,
                    "rule_id": f"DEP-{dep_name.upper()}",
                    "title": f"Cryptographic Dependency: {dep_name}",
                    "algorithm": meta["algo"],
                    "hndl_category": "PROTOCOL_HYGIENE" if meta["sev"] != "SAFE" else "KEY_EXCHANGE",
                    "severity": meta["sev"],
                    "quantum_status": meta["qs"],
                    "nist_level": meta["lvl"],
                    "evidence": f"Declared in {rel_path}",
                    "remediation": meta["note"],
                    "fix_snippet": None if meta["sev"] == "SAFE" else REMEDIATION_SNIPPETS["deps_upgrade_pqc"],
                    "crypto_asset_type": "library",
                }
            )
    return findings


def _load_pqcignore(root_path: Path) -> List[str]:
    ignore_file = root_path / ".pqcignore"
    if not ignore_file.is_file():
        return []
    patterns: List[str] = []
    try:
        for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    except OSError:
        pass
    return patterns


def _is_pqcignored(rel_path: str, fname: str, patterns: List[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(fname, pat):
            return True
    return False


C_STYLE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".scala",
    ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".php", ".swift",
}
_C_COMMENT_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|/\*[\s\S]*?\*/|//[^\n]*)',
    re.MULTILINE,
)
_TEST_DIR_PARTS = {"tests", "test", "__tests__", "spec", "specs", "fixtures", "mocks", "examples", "testdata"}
_SEV_DOWNGRADE = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW", "SAFE": "SAFE"}


def _is_test_or_fixture_path(rel_path: str) -> bool:
    """Identifies test, spec, mock, fixture, or example files so findings are downgraded to LOW confidence."""
    norm = str(rel_path or "").replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    if any(p in _TEST_DIR_PARTS for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return (
        fname.startswith("test_")
        or fname.endswith(("_test.py", "_test.go", ".spec.js", ".spec.ts", ".test.js", ".test.ts", ".spec.tsx", ".test.tsx"))
    )


def _strip_comments_and_docstrings(text: str, ext: str) -> List[str]:
    """
    Removes source comments and Python docstrings while preserving exact 1-based line numbers
    so static crypto rules never fire false positives on comments or documentation blocks.
    """
    raw_lines = text.splitlines()
    ext_l = ext.lower()
    if ext_l == ".py":
        lines = list(raw_lines)
        # 1. Blank module / class / function docstrings via stdlib AST
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    body = getattr(node, "body", None) or []
                    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
                        s_ln = max(1, int(body[0].lineno))
                        e_ln = min(len(lines), int(getattr(body[0], "end_lineno", s_ln)))
                        for ln in range(s_ln, e_ln + 1):
                            lines[ln - 1] = ""
        except SyntaxError:
            pass
        # 2. Blank inline & full-line `#` comments via stdlib tokenize
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if tok.type == tokenize.COMMENT:
                    ln_idx = tok.start[0] - 1
                    col = tok.start[1]
                    if 0 <= ln_idx < len(lines) and lines[ln_idx]:
                        lines[ln_idx] = lines[ln_idx][:col]
        except Exception:
            pass
        return lines

    if ext_l in C_STYLE_EXTS:
        def _repl(m: re.Match) -> str:
            s = m.group(0)
            if s.startswith("//"):
                return ""
            if s.startswith("/*"):
                return "\n" * s.count("\n")
            return s  # keep string literals intact
        cleaned = _C_COMMENT_OR_STR_RE.sub(_repl, text)
        return cleaned.splitlines()

    return raw_lines


def scan_directory(root_dir: str, target_label: Optional[str] = None) -> Dict[str, Any]:
    """Walks a directory safely and returns structured repo metadata + CBOM findings."""
    t0 = time.perf_counter()
    root = Path(root_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Directory does not exist: {root_dir}")

    label = target_label or root.name
    openssl_bin = find_openssl_binary()
    ignore_patterns = _load_pqcignore(root)
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    files_skipped = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fname in sorted(filenames):
            if files_scanned >= MAX_SCAN_FILES:
                files_skipped += 1
                continue
            fpath = Path(dirpath) / fname
            try:
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                size = fpath.stat().st_size
                if size == 0 or size > MAX_FILE_BYTES:
                    files_skipped += 1
                    continue
            except OSError:
                continue

            rel_path = str(fpath.relative_to(root)).replace("\\", "/")
            if ignore_patterns and _is_pqcignored(rel_path, fname, ignore_patterns):
                files_skipped += 1
                continue
            ext = fpath.suffix.lower()
            lname = fname.lower()

            # 1. Certificates & SSH Keys
            if ext in CERT_EXTS or lname in ("id_rsa", "id_ecdsa", "id_ed25519", "id_rsa.pub", "id_ed25519.pub"):
                files_scanned += 1
                findings.extend(_scan_cert_or_key_file(fpath, rel_path, label, openssl_bin))
                continue

            # 2. Dependency Manifests
            if lname in MANIFEST_NAMES:
                files_scanned += 1
                findings.extend(_scan_dependency_manifest(fpath, rel_path, label))

            # 3. Source Code, Infra Configs & JWKS JSON
            is_code = ext in CODE_EXTS
            is_jwks = ext == ".json" and ("jwk" in lname or "tls" in lname or "crypto" in lname)
            is_cfg = (ext in CONFIG_EXTS) or (lname in CONFIG_NAMES) or lname.startswith("dockerfile") or is_jwks
            if not (is_code or is_cfg):
                continue

            # Skip scanning .env values (never inspect secrets in .env files!)
            if lname == ".env" or lname.startswith(".env."):
                continue

            files_scanned += 1
            try:
                raw_text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            raw_lines = raw_text.splitlines()
            clean_lines = _strip_comments_and_docstrings(raw_text, ext) if is_code else raw_lines
            in_test = _is_test_or_fixture_path(rel_path)

            rules = (CODE_RULES + CONFIG_RULES) if is_cfg else CODE_RULES
            matched_rules_in_file = set()
            for lineno, line in enumerate(clean_lines, start=1):
                raw_line = raw_lines[lineno - 1] if lineno <= len(raw_lines) else line
                if len(line) > 500 or "pqc-ignore" in raw_line:
                    continue
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for rule_id, pat, title, algo, hndl_cat, sev, qs, lvl, fix_key, rem in rules:
                    if rule_id in matched_rules_in_file:
                        continue
                    if pat.search(line):
                        matched_rules_in_file.add(rule_id)
                        eff_sev = _SEV_DOWNGRADE[sev] if (in_test and sev != "SAFE") else sev
                        eff_conf = "LOW" if (in_test and sev != "SAFE") else "HIGH"
                        eff_rem = (
                            f"{rem} [Test/Fixture file: downgraded to {eff_sev} / LOW confidence — verify whether production code uses this primitive.]"
                            if (in_test and sev != "SAFE")
                            else rem
                        )
                        findings.append(
                            {
                                "surface": "CONFIG" if rule_id.startswith("CFG-") else "CODE",
                                "target": label,
                                "location": f"{rel_path}:{lineno}",
                                "file_path": rel_path,
                                "line_number": lineno,
                                "rule_id": rule_id,
                                "title": title,
                                "algorithm": algo,
                                "hndl_category": hndl_cat,
                                "severity": eff_sev,
                                "confidence": eff_conf,
                                "in_test_file": in_test,
                                "quantum_status": qs,
                                "nist_level": lvl,
                                "evidence": stripped[:160],
                                "remediation": eff_rem,
                                "fix_snippet": REMEDIATION_SNIPPETS.get(fix_key) if fix_key else None,
                                "crypto_asset_type": "algorithm",
                            }
                        )

    return {
        "source_type": "LOCAL_DIR",
        "target": label,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "scan_time_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "findings": findings,
    }


def scan_github_repo(repo_url: str, timeout_sec: float = 35.0, github_token: Optional[str] = None) -> Dict[str, Any]:
    """
    Performs a read-only shallow clone (--depth 1) of a public or private GitHub repo into a temp dir,
    scans it, and deletes it. Ephemeral github_token (if supplied) is passed via temp GIT_ASKPASS and never stored/logged.
    """
    url = str(repo_url or "").strip()
    m = re.match(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", url)
    if not m:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com/owner/repo")
    slug = m.group(1)
    clean_url = f"https://github.com/{slug}.git"

    with tempfile.TemporaryDirectory(prefix="pqc_gh_") as tmpdir:
        dest = os.path.join(tmpdir, "repo")
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        tok = str(github_token or "").strip()
        if tok:
            askpass = os.path.join(tmpdir, "askpass.sh")
            with open(askpass, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\ncase \"$1\" in\n*Username*) echo \"x-access-token\" ;;\n*) echo \"$QA_GH_TOKEN\" ;;\nesac\n")
            os.chmod(askpass, 0o700)
            env["GIT_ASKPASS"] = askpass
            env["QA_GH_TOKEN"] = tok
        proc = subprocess.run(
            [
                "git",
                "-c", "core.symlinks=false",
                "-c", "core.hooksPath=/dev/null",
                "-c", "filter.lfs.smudge=",
                "-c", "filter.lfs.process=",
                "clone",
                "--depth", "1",
                "--single-branch",
                "--no-tags",
                "--filter=blob:limit=2m",
                clean_url,
                dest,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "git clone failed").strip()
            if tok:
                err = err.replace(tok, "***")
            raise RuntimeError(f"Unable to clone GitHub repo '{slug}': {err[:220]}")
        res = scan_directory(dest, target_label=f"github:{slug}")
        res["source_type"] = "GITHUB_URL"
        res["repo_url"] = f"https://github.com/{slug}"
        return res


def scan_zip_bytes(zip_bytes: bytes, filename: str = "upload.zip") -> Dict[str, Any]:
    """Safely extracts a ZIP archive (blocking Zip-Slip traversal, symlinks, and true-byte zip bombs) and scans it."""
    if not zip_bytes:
        raise ValueError("Empty ZIP payload")
    with tempfile.TemporaryDirectory(prefix="pqc_zip_") as tmpdir:
        dest_root = Path(tmpdir).resolve()
        total_uncompressed = 0
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > 4000:
                raise ValueError("ZIP contains too many entries (max 4,000).")
            for info in infos:
                if info.is_dir():
                    continue
                # Skip POSIX symlinks inside ZIP archives (mode 0o120000)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    continue
                if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError("ZIP entry exceeds 40 MB uncompressed safety limit.")
                target_path = (dest_root / info.filename).resolve()
                if not target_path.is_relative_to(dest_root):
                    raise ValueError(f"Blocked unsafe Zip-Slip path: {info.filename}")
                target_path.parent.mkdir(parents=True, exist_ok=True)
                # Count ACTUAL decompressed bytes while streaming (immune to spoofed central-directory file_size!)
                with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_uncompressed += len(chunk)
                        if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                            raise ValueError("ZIP exceeds 40 MB actual uncompressed safety limit.")
                        dst.write(chunk)
        res = scan_directory(str(dest_root), target_label=f"zip:{Path(filename).name}")
        res["source_type"] = "ZIP_UPLOAD"
        return res
