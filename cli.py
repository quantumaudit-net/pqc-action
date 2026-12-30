#!/usr/bin/env python3
"""
QuantumAudit Drop-In CI/CD CLI Gate (GitHub Actions / GitLab CI / Local Dev).

Examples:
  python3 cli.py --repo . --profile EU_BSI_ANSSI --sarif pqc.sarif --fail-under-score 75
  python3 cli.py --domains api.example.com --ssh bastion.example.com:22 --cbom cbom.cdx.json --fail-under-grade B
  python3 cli.py --repo . --policy custom-policy.json --upload-url https://quantumaudit.net/api/ci/upload --api-key $QA_API_KEY
"""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from crypto_rules import PROFILES, RULEPACK_VERSION, compute_readiness_score, load_custom_policy_file
from exporters import export_cyclonedx_cbom, export_sarif
from pqc_security import MLDSAAttestationSigner
from repo_scanner import scan_directory, scan_github_repo
from tls_prober import get_openssl_capabilities, probe_ssh_batch, probe_tls_batch

GRADE_ORDER = {"A+": 9, "A": 8, "A-": 7, "B+": 6, "B": 5, "C": 4, "D": 3, "F": 2, "N/A": 0}


def render_github_step_summary(scan_obj: Dict[str, Any], upload_info: Optional[Dict[str, Any]] = None) -> str:
    """Formats a crisp GitHub Actions Job Step Summary Markdown table."""
    s = scan_obj.get("summary") or {}
    sc = s.get("severity_counts") or {}
    lines = [
        f"## 🛡️ QuantumAudit PQC Readiness Report — Grade `{s.get('grade', '?')}` ({float(s.get('score', 0)):.1f}/100)",
        "",
        f"- **Profile:** `{s.get('profile_label', s.get('profile', 'NIST_FIPS'))}` (Rulepack `{s.get('rulepack_version', RULEPACK_VERSION)}`)",
        f"- **HNDL Risk:** {s.get('hndl_risk_level', '')}",
        f"- **Findings:** `CRITICAL={sc.get('CRITICAL', 0)}` · `HIGH={sc.get('HIGH', 0)}` · `MEDIUM={sc.get('MEDIUM', 0)}` · `LOW={sc.get('LOW', 0)}` · `SAFE={sc.get('SAFE', 0)}`",
    ]
    if upload_info and upload_info.get("share_url"):
        lines.append(f"- **30-Day Shareable Buyer Report:** {upload_info['share_url']}")
    eps = scan_obj.get("tls_endpoints") or []
    if eps:
        lines.extend(
            [
                "",
                "### 🌐 Live TLS PQC & Packet-Fit Telemetry",
                "| Endpoint | Negotiated Group | PQC Status | PQC Speed & MTU Fit |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for ep in eps[:15]:
            perf = ep.get("pqc_perf") or {}
            p_txt = (
                f"{perf.get('badge', '—')} ({perf.get('estimated_server_flight_bytes', 0):,}B · {perf.get('mtu_1400_server_packets', 1)} pkts)"
                if perf
                else "—"
            )
            lines.append(
                f"| `{ep.get('target', '')}` | `{ep.get('negotiated_group') or '—'}` | "
                f"{'✅ Active' if ep.get('pqc_kex_active') else '❌ Classical'} | {p_txt} |"
            )
    top_issues = [f for f in (scan_obj.get("findings") or []) if f.get("severity") in ("CRITICAL", "HIGH")][:10]
    if top_issues:
        lines.extend(
            [
                "",
                "### ⚠️ Top Priority PQC Remediations",
                "| Severity | Algorithm | Location | Guidance |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in top_issues:
            lines.append(
                f"| **{f.get('severity')}** | `{f.get('algorithm')}` | `{str(f.get('location', ''))[:60]}` | {str(f.get('remediation', ''))[:120]} |"
            )
    lines.append("")
    return "\n".join(lines)


def upload_ci_scan(upload_url: str, api_key: str, scan_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Pushes a CI scan result to QuantumAudit SaaS (`POST /api/ci/upload`) using a Bearer API key."""
    url = str(upload_url).strip()
    if not url.endswith("/api/ci/upload"):
        url = url.rstrip("/") + "/api/ci/upload"
    req = urllib.request.Request(
        url,
        data=json.dumps({"scan": scan_obj}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key.strip()}",
            "User-Agent": "QuantumAudit-CLI/2.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="QuantumAudit Post-Quantum Readiness & CBOM CI Gate")
    p.add_argument("--domains", default="", help="Comma/space-separated TLS domains (host or host:port)")
    p.add_argument("--ssh", default="", help="Comma/space-separated SSH targets (host or host:22)")
    p.add_argument("--repo", default="", help="Local repository directory path to scan")
    p.add_argument("--github", default="", help="GitHub repository URL to scan")
    p.add_argument("--github-token", default="", help="Optional ephemeral GitHub token for private repos")
    p.add_argument("--profile", default="NIST_FIPS", choices=list(PROFILES.keys()), help="Compliance profile")
    p.add_argument("--policy", default="", help="Path to optional custom Policy-as-Code JSON override file")
    p.add_argument("--allow-local", action="store_true", help="Allow scanning private/localhost IPs")
    p.add_argument("--cbom", default="", help="Write ML-DSA-87 signed CycloneDX 1.6 CBOM JSON to path")
    p.add_argument("--sarif", default="", help="Write SARIF 2.1.0 JSON to path (GitHub Code Scanning)")
    p.add_argument("--json-out", default="", help="Write raw audit JSON report to path")
    p.add_argument("--step-summary", default="", help="Write Markdown Job Summary (or uses $GITHUB_STEP_SUMMARY)")
    p.add_argument("--upload-url", default="", help="Optional QuantumAudit server URL to sync CI scan results")
    p.add_argument("--api-key", default="", help="QuantumAudit Bearer API key (or env QUANTUMAUDIT_API_KEY)")
    p.add_argument("--fail-under-score", type=float, default=None, help="Exit 2 if readiness score < threshold")
    p.add_argument("--fail-under-grade", default="", help="Exit 2 if grade < threshold (e.g., B, A-, A, A+)")
    args = p.parse_args(argv)

    custom_policy = None
    if args.policy.strip():
        custom_policy = load_custom_policy_file(args.policy.strip())

    findings = []
    tls_eps = []
    ssh_eps = []
    targets = []

    if args.domains.strip():
        caps = get_openssl_capabilities()
        if not caps.get("supports_mlkem"):
            print(
                f"Warning: OpenSSL '{caps.get('version')}' on this runner lacks ML-KEM support (requires OpenSSL 3.5+). "
                "Live TLS PQC detection requires a Debian 13+ / OpenSSL 3.5+ runner or QuantumAudit container.",
                file=sys.stderr,
            )
        res = probe_tls_batch(args.domains, allow_local=args.allow_local)
        tls_eps = res["endpoints"]
        findings.extend(res["findings"])
        targets.append(f"tls:{len(tls_eps)}")
    if args.ssh.strip():
        res = probe_ssh_batch(args.ssh, allow_local=args.allow_local)
        ssh_eps = res["endpoints"]
        findings.extend(res["findings"])
        targets.append(f"ssh:{len(ssh_eps)}")
    if args.repo.strip():
        res = scan_directory(args.repo)
        findings.extend(res["findings"])
        targets.append(f"dir:{res['target']}")
    if args.github.strip():
        res = scan_github_repo(args.github, github_token=(args.github_token or None))
        findings.extend(res["findings"])
        targets.append(res["target"])

    if not targets:
        print("Error: pass at least one of --domains, --ssh, --repo, or --github.", file=sys.stderr)
        return 1

    summary = compute_readiness_score(findings, profile_key=args.profile, custom_policy=custom_policy)
    scan_obj: Dict[str, Any] = {
        "title": f"CI Audit ({' + '.join(targets)})",
        "scan_type": "CLI_LOCAL",
        "target_summary": " + ".join(targets),
        "summary": summary,
        "tls_endpoints": tls_eps,
        "ssh_endpoints": ssh_eps,
        "findings": findings,
    }
    if custom_policy:
        scan_obj["custom_policy"] = custom_policy

    if args.cbom:
        signer = MLDSAAttestationSigner(key_dir=Path(__file__).resolve().parent / ".qa_keys")
        if not signer.available:
            print(
                "Warning: Local OpenSSL lacks ML-DSA-87 support (requires OpenSSL 3.5+); CBOM exported UNSIGNED.",
                file=sys.stderr,
            )
        Path(args.cbom).write_text(json.dumps(export_cyclonedx_cbom(scan_obj, signer=signer), indent=2), encoding="utf-8")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(export_sarif(scan_obj), indent=2), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(scan_obj, indent=2), encoding="utf-8")

    upload_info = None
    api_key = (args.api_key or os.environ.get("QUANTUMAUDIT_API_KEY", "")).strip()
    if args.upload_url.strip():
        if not api_key:
            print("Warning: --upload-url set without --api-key / QUANTUMAUDIT_API_KEY; skipping upload.", file=sys.stderr)
        else:
            upload_info = upload_ci_scan(args.upload_url.strip(), api_key, scan_obj)
            print(f"Uploaded CI scan #{upload_info.get('scan_id')} -> {upload_info.get('share_url', '')}")

    summary_path = args.step_summary.strip() or os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(render_github_step_summary(scan_obj, upload_info=upload_info) + "\n")

    # Emit GitHub Actions outputs if GITHUB_OUTPUT is set
    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as gf:
            gf.write(f"score={summary['score']}\n")
            gf.write(f"grade={summary['grade']}\n")
            gf.write(f"rulepack_version={summary.get('rulepack_version', RULEPACK_VERSION)}\n")
            if upload_info and upload_info.get("share_url"):
                gf.write(f"share_url={upload_info['share_url']}\n")

    score = float(summary["score"])
    grade = str(summary["grade"])
    sc = summary.get("severity_counts") or {}
    print(
        f"QuantumAudit [{args.profile} · {summary.get('rulepack_version', RULEPACK_VERSION)}] -> "
        f"Grade {grade} ({score:.1f}/100) | "
        f"CRITICAL={sc.get('CRITICAL', 0)} HIGH={sc.get('HIGH', 0)} MEDIUM={sc.get('MEDIUM', 0)} SAFE={sc.get('SAFE', 0)}"
    )

    if args.fail_under_score is not None and score < args.fail_under_score:
        print(f"FAIL: score {score:.1f} is below --fail-under-score {args.fail_under_score:.1f}", file=sys.stderr)
        return 2
    if args.fail_under_grade:
        req_g = args.fail_under_grade.strip().upper()
        if GRADE_ORDER.get(grade, 0) < GRADE_ORDER.get(req_g, 0):
            print(f"FAIL: grade {grade} is below --fail-under-grade {req_g}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
