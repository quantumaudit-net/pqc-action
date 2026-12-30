"""
Full Audit Kit Exporters for QuantumAudit:
  1. CycloneDX 1.6 CBOM JSON (`bomFormat: CycloneDX`, `specVersion: 1.6`, `cryptoProperties`)
  2. SARIF 2.1.0 JSON (GitHub Code Scanning / CI pipeline ready)
  3. Executive Print / PDF HTML Report (boardroom-ready compliance summary & copy-paste fixes)
"""
import html
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from crypto_rules import ALGO_CATALOG


def _iso_not_after(raw: str) -> str:
    """Converts OpenSSL notAfter ('Jan 15 00:00:00 2027 GMT') to CycloneDX 1.6 ISO-8601 date-time."""
    s = str(raw or "").strip()
    if not s:
        return ""
    try:
        dt = datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return s


def export_cyclonedx_cbom(scan: Dict[str, Any], signer: Any = None) -> Dict[str, Any]:
    """
    Produces a standards-compliant CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON.
    When an ML-DSA-87 signer is provided, attaches a real NIST FIPS 204 ML-DSA-87 signature!
    """
    summary = scan.get("summary") or {}
    findings = scan.get("findings") or []
    components: List[Dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        algo = str(f.get("algorithm") or "UNKNOWN")
        cat_meta = ALGO_CATALOG.get(algo.upper(), {})
        asset_type = str(f.get("crypto_asset_type") or "algorithm")
        surface_u = str(f.get("surface") or "").upper()

        crypto_props: Dict[str, Any] = {
            "assetType": asset_type if asset_type in ("algorithm", "certificate", "protocol", "related-crypto-material") else "algorithm",
        }
        if cat_meta.get("oid"):
            crypto_props["oid"] = cat_meta["oid"]

        if crypto_props["assetType"] == "algorithm":
            crypto_props["algorithmProperties"] = {
                "primitive": cat_meta.get("primitive", "other"),
                "nistQuantumSecurityLevel": int(f.get("nist_level", cat_meta.get("nist_level", 0))),
            }
        elif crypto_props["assetType"] == "certificate":
            cm = f.get("certificate_meta") or {}
            cert_props: Dict[str, Any] = {
                "subjectName": cm.get("subject", ""),
                "issuerName": cm.get("issuer", ""),
                "signatureAlgorithmRef": cm.get("signature_algo", ""),
            }
            iso_exp = _iso_not_after(cm.get("not_after", ""))
            if iso_exp:
                cert_props["notValidAfter"] = iso_exp
            crypto_props["certificateProperties"] = cert_props
        elif crypto_props["assetType"] == "protocol":
            proto_type = "ssh" if surface_u == "SSH" else "tls"
            ver_clean = algo
            if proto_type == "tls":
                if "1.3" in algo:
                    ver_clean = "1.3"
                elif "1.2" in algo:
                    ver_clean = "1.2"
                elif "1.1" in algo:
                    ver_clean = "1.1"
                elif "1.0" in algo:
                    ver_clean = "1.0"
            elif proto_type == "ssh":
                ver_clean = "2.0"
            crypto_props["protocolProperties"] = {
                "type": proto_type,
                "version": ver_clean,
            }

        comp: Dict[str, Any] = {
            "type": "library" if asset_type == "library" else "cryptographic-asset",
            "bom-ref": f"crypto-asset-{idx}-{f.get('rule_id', 'ITEM')}",
            "name": f"{algo} @ {f.get('location', f.get('target', 'unknown'))}",
            "description": f.get("title", ""),
            "cryptoProperties": crypto_props,
            "properties": [
                {"name": "quantumaudit:surface", "value": str(f.get("surface", ""))},
                {"name": "quantumaudit:severity", "value": str(f.get("severity", ""))},
                {"name": "quantumaudit:hndl_category", "value": str(f.get("hndl_category", ""))},
                {"name": "quantumaudit:quantum_status", "value": str(f.get("quantum_status", ""))},
                {"name": "quantumaudit:location", "value": str(f.get("location", ""))},
                {"name": "quantumaudit:standard_ref", "value": str(cat_meta.get("standard_ref", ""))},
                *(
                    [{"name": "quantumaudit:iana_tls_codepoint", "value": str(cat_meta["iana_codepoint"])}]
                    if cat_meta.get("iana_codepoint")
                    else []
                ),
                {"name": "quantumaudit:evidence", "value": str(f.get("evidence", ""))[:240]},
                {"name": "quantumaudit:remediation", "value": str(f.get("remediation", ""))[:240]},
            ],
        }
        components.append(comp)

    root_bom_ref = "quantumaudit-root-target"
    dep_refs = [c["bom-ref"] for c in components]

    is_ci_upload = str(scan.get("scan_type", "")).upper() == "CI_UPLOAD"
    provenance = "SELF_REPORTED_CI" if is_ci_upload else "QUANTUMAUDIT_LIVE"
    cbom: Dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": scan.get("created_at") or datetime.now(timezone.utc).isoformat(),
            "lifecycles": [{"phase": "operations"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "QuantumAudit PQC & CBOM Scanner",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": scan.get("title") or scan.get("target_summary") or "Audited Target",
            },
            "properties": [
                {"name": "quantumaudit:profile", "value": str(summary.get("profile", "NIST_FIPS"))},
                {"name": "quantumaudit:rulepack_version", "value": str(summary.get("rulepack_version", "v2026.12"))},
                {"name": "quantumaudit:readiness_score", "value": str(summary.get("score", 0))},
                {"name": "quantumaudit:readiness_grade", "value": str(summary.get("grade", "F"))},
                {"name": "quantumaudit:hndl_risk", "value": str(summary.get("hndl_risk_level", ""))},
                {"name": "quantumaudit:provenance", "value": provenance},
                {
                    "name": "quantumaudit:disclaimer",
                    "value": "Automated cryptographic telemetry for audit preparation only; not legal advice or official regulatory certification.",
                },
            ],
        },
        "components": components,
        "dependencies": [{"ref": root_bom_ref, "dependsOn": dep_refs}],
    }
    # SECURITY: Never sign unverified client-submitted CI_UPLOAD scans with QuantumAudit's official server key!
    if signer is not None and getattr(signer, "available", False) and not is_ci_upload:
        sig_block = signer.sign_json(cbom)
        cbom["signature"] = {
            "algorithm": sig_block["algorithm"],
            "standard": sig_block["standard"],
            "keyId": sig_block["key_fingerprint_sha384"],
            "value": sig_block["signature_b64"],
            "signedAt": sig_block["signed_at"],
            "publicKeyPem": sig_block["public_key_pem"],
        }
    return cbom


def export_sarif(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Produces a SARIF 2.1.0 report compatible with GitHub Code Scanning & CI gates."""
    findings = scan.get("findings") or []
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    sev_to_sarif = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "SAFE": "none",
    }

    for f in findings:
        if f.get("severity") == "SAFE":
            continue
        rid = str(f.get("rule_id") or "PQC-FINDING")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": f.get("title", rid)},
                "fullDescription": {"text": f.get("remediation", "")},
                "properties": {
                    "tags": ["post-quantum", "cryptography", str(f.get("hndl_category", "PQC")).lower()],
                    "security-severity": "9.0" if f.get("severity") == "CRITICAL" else ("7.5" if f.get("severity") == "HIGH" else "5.0"),
                },
            }

        uri = str(f.get("file_path") or f.get("location") or f.get("target") or "unknown")
        phys: Dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if f.get("line_number"):
            phys["region"] = {"startLine": max(1, int(f["line_number"]))}

        results.append(
            {
                "ruleId": rid,
                "level": sev_to_sarif.get(str(f.get("severity", "MEDIUM")).upper(), "warning"),
                "message": {
                    "text": f"{f.get('title', '')} [{f.get('algorithm', '')}] — {f.get('remediation', '')} (Evidence: {f.get('evidence', '')})"
                },
                "locations": [{"physicalLocation": phys}],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QuantumAudit",
                        "version": "1.0.0",
                        "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _resolve_brand(branding: Optional[Dict[str, Any]]) -> Dict[str, str]:
    b = branding or {}
    if b.get("enabled"):
        return {
            "name": str(b.get("company_name") or "Security Advisory").strip(),
            "subtitle": str(b.get("subtitle") or "Post-Quantum Cryptography & CBOM Assessment").strip(),
            "accent": str(b.get("accent_color") or "#0284c7").strip(),
            "contact": str(b.get("contact_email") or "").strip(),
            "footer": str(b.get("footer_text") or "").strip(),
            "logo": str(b.get("logo_data_uri") or "").strip(),
            "white_label": "true",
        }
    return {
        "name": "QuantumAudit",
        "subtitle": "Post-Quantum Cryptography & CBOM Audit Report",
        "accent": "#0284c7",
        "contact": "",
        "footer": "Generated by QuantumAudit PQC Readiness & CBOM Scanner",
        "logo": "",
        "white_label": "false",
    }


def render_executive_report_html(scan: Dict[str, Any], branding: Optional[Dict[str, Any]] = None) -> str:
    """Renders a clean, print-to-PDF ready Executive PQC Readiness & CBOM Audit Report (supports White-Label branding)."""
    s = scan.get("summary") or {}
    findings = scan.get("findings") or []
    endpoints = scan.get("tls_endpoints") or []
    br = _resolve_brand(branding)
    brand_name = html.escape(br["name"])
    brand_sub = html.escape(br["subtitle"])
    accent = html.escape(br["accent"])
    contact_line = f" · <strong>Contact:</strong> {html.escape(br['contact'])}" if br["contact"] else ""
    footer_txt = html.escape(br["footer"] or f"Prepared by {br['name']}")
    logo_html = (
        f"<img src='{html.escape(br['logo'])}' alt='{brand_name}' style='max-height:46px;max-width:190px;object-fit:contain;margin-bottom:8px;display:block;' />"
        if br["logo"]
        else ""
    )

    title = html.escape(str(scan.get("title") or scan.get("target_summary") or "PQC Audit Report"))
    created = html.escape(str(scan.get("created_at") or ""))
    score = float(s.get("score", 0.0))
    grade = html.escape(str(s.get("grade", "F")))
    profile_lbl = html.escape(str(s.get("profile_label", s.get("profile", "NIST FIPS 203-205"))))
    hndl_lbl = html.escape(str(s.get("hndl_risk_level", "")))
    cats = s.get("category_scores") or {}
    weights = s.get("weights") or {"KEY_EXCHANGE": 0.45, "SIGNATURE": 0.25, "SYMMETRIC_HASH": 0.20, "PROTOCOL_HYGIENE": 0.10}
    w_kex = round(float(weights.get("KEY_EXCHANGE", 0.45)) * 100)
    w_sig = round(float(weights.get("SIGNATURE", 0.25)) * 100)
    w_sym = round(float(weights.get("SYMMETRIC_HASH", 0.20)) * 100)
    w_hyg = round(float(weights.get("PROTOCOL_HYGIENE", 0.10)) * 100)

    ep_rows = []
    for ep in endpoints:
        cert = ep.get("certificate") or {}
        perf = ep.get("pqc_perf") or {}
        perf_cell = (
            f"{html.escape(str(perf.get('badge') or '—'))} "
            f"({int(perf.get('estimated_server_flight_bytes') or 0):,} B · {int(perf.get('mtu_1400_server_packets') or 1)} pkts)"
            if perf
            else "—"
        )
        compat = ep.get("client_compat") or {}
        compat_cell = (
            f"Browsers: {html.escape((compat.get('modern_browsers') or {}).get('status', '—'))} · "
            f"Legacy 1.2: {html.escape((compat.get('legacy_clients') or {}).get('status', '—'))} · "
            f"MTU: {html.escape((compat.get('strict_middleboxes') or {}).get('status', '—'))}"
            if compat
            else ("Yes" if ep.get("tls12_accepted") else "No")
        )
        ep_rows.append(
            f"<tr><td><strong>{html.escape(ep.get('target', ''))}</strong></td>"
            f"<td>{html.escape(ep.get('protocol') or 'Unreachable')}</td>"
            f"<td>{html.escape(ep.get('negotiated_group') or '—')}</td>"
            f"<td>{'✅ Active' if ep.get('pqc_kex_active') else '❌ Classical Only'}</td>"
            f"<td>{html.escape(cert.get('normalized_key_algo') or '—')}</td>"
            f"<td>{perf_cell}</td>"
            f"<td style='font-size:11px;'>{compat_cell}</td></tr>"
        )
    ep_section = (
        f"<h2>1. Live TLS / Hybrid ML-KEM Endpoint, Performance &amp; Client Compatibility</h2>"
        f"<table><thead><tr><th>Endpoint</th><th>Protocol</th><th>Negotiated KEX</th><th>PQC Status</th><th>Leaf Cert</th><th>PQC Speed &amp; Packet Fit</th><th>Client Rollout Matrix</th></tr></thead>"
        f"<tbody>{''.join(ep_rows)}</tbody></table>"
        if ep_rows
        else ""
    )

    finding_rows = []
    unique_fixes: Dict[str, Dict[str, str]] = {}
    _valid_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"}
    for f in findings:
        raw_sev = str(f.get("severity", "LOW")).strip().upper()
        sev = raw_sev if raw_sev in _valid_sevs else "LOW"
        finding_rows.append(
            f"<tr><td><span class='sev sev-{sev}'>{html.escape(sev)}</span></td>"
            f"<td>{html.escape(str(f.get('surface', '')))}</td>"
            f"<td><strong>{html.escape(str(f.get('algorithm', '')))}</strong></td>"
            f"<td>{html.escape(str(f.get('location', '')))}</td>"
            f"<td>{html.escape(str(f.get('title', '')))}<div class='ev'>{html.escape(str(f.get('evidence', '')))}</div></td></tr>"
        )
        fs = f.get("fix_snippet")
        if isinstance(fs, dict) and fs.get("title") and fs["title"] not in unique_fixes:
            unique_fixes[fs["title"]] = fs

    fix_blocks = "".join(
        f"<div class='fix'><h4>{html.escape(fx['title'])}</h4><pre>{html.escape(fx['code'])}</pre></div>"
        for fx in unique_fixes.values()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{brand_name} — {title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:28px; }}
  .page {{ max-width: 1080px; margin: 0 auto; background:#fff; border:1px solid #e2e8f0; border-radius:14px; padding:32px; box-shadow:0 8px 30px rgba(15,23,42,0.06); border-top:6px solid {accent}; }}
  .hdr {{ display:flex; justify-content:space-between; align-items:flex-start; border-bottom:2px solid #0f172a; padding-bottom:16px; margin-bottom:22px; gap:16px; }}
  .hdr h1 {{ margin:0 0 6px; font-size:1.5rem; }}
  .brand-kicker {{ font-size:0.78rem; font-weight:800; letter-spacing:0.06em; text-transform:uppercase; color:{accent}; margin-bottom:4px; }}
  .meta {{ color:#475569; font-size:0.86rem; line-height:1.45; }}
  .grade-box {{ text-align:center; background:#0f172a; color:#fff; padding:14px 22px; border-radius:12px; min-width:130px; }}
  .grade {{ font-size:2.2rem; font-weight:800; line-height:1; color:{accent}; }}
  .score {{ font-size:0.85rem; color:#cbd5e1; margin-top:4px; }}
  .kpis {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:12px; margin-bottom:22px; }}
  .kpi {{ border:1px solid #e2e8f0; border-radius:10px; padding:12px; background:#f8fafc; }}
  .kpi .lbl {{ font-size:0.72rem; text-transform:uppercase; color:#64748b; font-weight:700; }}
  .kpi .val {{ font-size:1.25rem; font-weight:800; margin-top:4px; }}
  h2 {{ font-size:1.1rem; margin:24px 0 10px; border-bottom:1px solid #e2e8f0; padding-bottom:6px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.82rem; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid #e2e8f0; text-align:left; vertical-align:top; }}
  th {{ background:#f1f5f9; font-size:0.72rem; text-transform:uppercase; color:#475569; }}
  .ev {{ font-family: ui-monospace, monospace; font-size:0.72rem; color:#64748b; margin-top:3px; word-break:break-all; }}
  .sev {{ display:inline-block; padding:2px 7px; border-radius:999px; font-weight:700; font-size:0.7rem; }}
  .sev-CRITICAL {{ background:#fee2e2; color:#991b1b; }}
  .sev-HIGH {{ background:#ffedd5; color:#9a3412; }}
  .sev-MEDIUM {{ background:#fef3c7; color:#92400e; }}
  .sev-LOW {{ background:#e0f2fe; color:#075985; }}
  .sev-SAFE {{ background:#dcfce7; color:#166534; }}
  .fix {{ background:#0f172a; color:#e2e8f0; border-radius:10px; padding:14px 16px; margin-bottom:12px; page-break-inside:avoid; }}
  .fix h4 {{ margin:0 0 8px; color:{accent}; font-size:0.88rem; }}
  pre {{ margin:0; font-size:0.76rem; white-space:pre-wrap; font-family: ui-monospace, monospace; }}
  .btn {{ display:inline-block; background:{accent}; color:#fff; padding:8px 14px; border-radius:8px; text-decoration:none; font-weight:600; font-size:0.82rem; margin-bottom:14px; }}
  .foot {{ margin-top:28px; padding-top:12px; border-top:1px solid #e2e8f0; font-size:0.78rem; color:#64748b; display:flex; justify-content:space-between; }}
  @media print {{ body {{ background:#fff; padding:0; }} .page {{ border:none; box-shadow:none; padding:0; }} .btn {{ display:none; }} }}
</style>
</head>
<body>
<div class="page">
  <a class="btn" href="javascript:window.print()">🖨️ Print / Save as PDF</a>
  <div class="hdr">
    <div>
      {logo_html}
      <div class="brand-kicker">{brand_name}</div>
      <h1>{brand_sub}</h1>
      <div class="meta">
        <strong>Target:</strong> {title}<br />
        <strong>Compliance Profile:</strong> {profile_lbl} · <strong>Timestamp:</strong> {created}{contact_line}<br />
        <strong>HNDL Risk Posture:</strong> {hndl_lbl}
      </div>
    </div>
    <div class="grade-box">
      <div class="grade">{grade}</div>
      <div class="score">{score:.1f} / 100</div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Key Exchange (HNDL {w_kex}%)</div><div class="val">{cats.get('KEY_EXCHANGE', 0):.0f}/100</div></div>
    <div class="kpi"><div class="lbl">Signatures &amp; Certs ({w_sig}%)</div><div class="val">{cats.get('SIGNATURE', 0):.0f}/100</div></div>
    <div class="kpi"><div class="lbl">Symmetric &amp; Hash ({w_sym}%)</div><div class="val">{cats.get('SYMMETRIC_HASH', 0):.0f}/100</div></div>
    <div class="kpi"><div class="lbl">Protocol Hygiene ({w_hyg}%)</div><div class="val">{cats.get('PROTOCOL_HYGIENE', 0):.0f}/100</div></div>
  </div>

  {ep_section}

  <h2>2. Cryptographic Bill of Materials (CBOM) Inventory ({len(findings)} Assets)</h2>
  <table>
    <thead><tr><th>Severity</th><th>Surface</th><th>Algorithm</th><th>Location</th><th>Finding &amp; Evidence</th></tr></thead>
    <tbody>{''.join(finding_rows) or '<tr><td colspan="5">No cryptographic assets detected.</td></tr>'}</tbody>
  </table>

  <h2>3. Prioritized Migration Playbook (Copy-Paste Fixes)</h2>
  {fix_blocks or ('<p>No CRITICAL, HIGH, or MEDIUM findings require remediation under the selected profile.</p>' if ((s.get('severity_counts') or {}).get('CRITICAL', 0) + (s.get('severity_counts') or {}).get('HIGH', 0) + (s.get('severity_counts') or {}).get('MEDIUM', 0)) == 0 else '<p>Review the CBOM inventory findings above; no additional copy-paste snippet was attached.</p>')}

  <div style="margin-top:18px;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;font-size:11px;color:#475569;line-height:1.45;">
    <strong>Notice &amp; Scope Disclaimer:</strong> This report contains automated cryptographic telemetry generated for engineering and audit-preparation purposes only. It does not constitute legal advice, a Qualified Security Assessor (QSA) attestation, NIST CMVP validation, or formal regulatory certification. Independently verify all findings prior to external submission.
  </div>

  <div class="foot">
    <span>{footer_txt}</span>
    <span>CycloneDX 1.6 CBOM &amp; NIST FIPS 203-205 Aligned</span>
  </div>
</div>
</body>
</html>"""


# ==============================================================================
# 1-Click SOC 2 / Vanta / Drata / SIG Lite Security Questionnaire Answer Pack
# ==============================================================================
def build_questionnaire_entries(scan: Dict[str, Any], branding: Optional[Dict[str, Any]] = None) -> List[Dict[str, str]]:
    """Builds 8 ready-to-paste enterprise security questionnaire Q&As backed by live scan telemetry."""
    s = scan.get("summary") or {}
    findings = scan.get("findings") or []
    endpoints = scan.get("tls_endpoints") or []
    br = _resolve_brand(branding)

    score = float(s.get("score", 0.0))
    grade = str(s.get("grade", "N/A"))
    profile = str(s.get("profile_label") or s.get("profile") or "NIST FIPS 203-205 Standard")
    ts = str(scan.get("created_at") or datetime.now(timezone.utc).isoformat())[:19].replace("T", " ") + " UTC"
    sev = s.get("severity_counts") or {}
    cats = s.get("category_scores") or {}
    weights = s.get("weights") or {"KEY_EXCHANGE": 0.45, "SIGNATURE": 0.25, "SYMMETRIC_HASH": 0.20, "PROTOCOL_HYGIENE": 0.10}
    w_kex = round(float(weights.get("KEY_EXCHANGE", 0.45)) * 100)
    w_sig = round(float(weights.get("SIGNATURE", 0.25)) * 100)
    w_sym = round(float(weights.get("SYMMETRIC_HASH", 0.20)) * 100)
    w_hyg = round(float(weights.get("PROTOCOL_HYGIENE", 0.10)) * 100)

    pqc_eps = [ep["target"] for ep in endpoints if ep.get("pqc_kex_active")]
    legacy_eps = [ep["target"] for ep in endpoints if ep.get("reachable") and not ep.get("pqc_kex_active")]
    algos = sorted({str(f.get("algorithm")) for f in findings if f.get("algorithm") and f.get("algorithm") not in ("UNREACHABLE", "UNKNOWN")})
    broken_cnt = sum(1 for f in findings if f.get("quantum_status") == "BROKEN_CLASSICAL")
    hndl_cnt = int(s.get("hndl_immediate_count") or 0)

    if pqc_eps and not legacy_eps:
        tls_ans = (
            f"Yes. Live TLS 1.3 verification conducted on {ts} confirmed active hybrid Post-Quantum key exchange "
            f"(NIST FIPS 203 ML-KEM) across 100% of audited public endpoints ({', '.join(pqc_eps)}), protecting "
            f"data-in-transit against Harvest-Now-Decrypt-Later (HNDL) threats."
        )
    elif pqc_eps and legacy_eps:
        tls_ans = (
            f"Partially deployed and actively migrating. As of {ts}, hybrid Post-Quantum TLS 1.3 (ML-KEM) is verified "
            f"active on {', '.join(pqc_eps)}. Remaining classical-only endpoint(s) ({', '.join(legacy_eps)}) are logged "
            f"in our CBOM as top HNDL remediation priorities with copy-paste TLS terminator upgrade plans assigned."
        )
    elif legacy_eps:
        tls_ans = (
            f"In active migration planning. Automated TLS probing on {ts} inventoried {len(legacy_eps)} endpoint(s) "
            f"({', '.join(legacy_eps)}) currently negotiating classical-only key exchange. Upgrading edge/TLS "
            f"termination to TLS 1.3 with X25519MLKEM768 is tracked as Priority #1 in our PQC roadmap."
        )
    else:
        tls_ans = (
            f"This audit focused on internal codebase and configuration assets ({len(findings)} cryptographic assets inventoried "
            f"on {ts}). External TLS endpoints are tracked separately via automated hybrid ML-KEM probing."
        )

    has_code_scan = bool(scan.get("repo_reports")) or any(str(f.get("surface", "")).upper() in ("CODE", "CONFIG", "DEPENDENCY") for f in findings)
    has_ssh_scan = bool(scan.get("ssh_endpoints")) or any(str(f.get("surface", "")).upper() == "SSH" for f in findings)
    is_watchlist = "[Watchlist]" in str(scan.get("title") or "")

    q4_scope = (
        "Automated static code, configuration, and TLS scanning flags deprecated primitives with CRITICAL severity (exportable to CI/CD via SARIF 2.1.0)."
        if has_code_scan
        else "Automated TLS endpoint scanning flags deprecated protocols and classical-only ciphers (optional CI/CD SARIF 2.1.0 static code scanning is available for repositories)."
    )
    q5_surfaces = ["live X.509 certificate chains (public key algorithm, bit length, signature algorithm, and days-to-expiry)"]
    if has_ssh_scan:
        q5_surfaces.append("SSH (:22) key-exchange and host-key algorithms")
    if has_code_scan:
        q5_surfaces.append("on-disk .pem/.crt/.pub artifacts and package manifests (requirements.txt, package.json, go.mod, Cargo.toml, pom.xml)")
    q6_monitor = (
        f"Our cryptographic posture is monitored via scheduled watchlists in {br['name']} with timestamped scan snapshots, side-by-side regression diffing, and automated drift alerts (last verified {ts})."
        if is_watchlist
        else f"Our cryptographic posture was baselined in {br['name']} with timestamped scan snapshots and side-by-side diff support (last verified {ts}); scheduled watchlists and CI/CD SARIF gates can be enabled for continuous regression detection."
    )

    return [
        {
            "category": "Cryptographic Inventory (CBOM)",
            "question": "Do you maintain an up-to-date Cryptographic Bill of Materials (CBOM) of algorithms, keys, and certificates?",
            "answer": (
                f"Yes. We maintain an automated, machine-readable CycloneDX 1.6 CBOM generated via {br['name']}. "
                f"Our latest audit ({ts}, target: {scan.get('target_summary', 'Production')}) inventoried {len(findings)} "
                f"cryptographic assets across algorithms ({', '.join(algos[:10]) or 'N/A'}), achieving a PQC Readiness "
                f"Grade of {grade} ({score:.1f}/100) under the {profile} framework."
            ),
        },
        {
            "category": "Harvest Now, Decrypt Later (HNDL) & TLS",
            "question": "Are your external websites and APIs protected against 'Harvest Now, Decrypt Later' quantum decryption?",
            "answer": tls_ans,
        },
        {
            "category": "NIST IR 8547, FIPS 203-206 & CNSA 2.0 Roadmap",
            "question": "What is your roadmap for transitioning to NIST Post-Quantum Cryptography standards (ML-KEM / ML-DSA)?",
            "answer": (
                f"We follow an HNDL-prioritized phased transition aligned with NIST IR 8547 (deprecating classical public-key "
                f"crypto after 2030, disallowing after 2035), NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), "
                f"IETF RFC 10024 (X25519MLKEM768 / SecP384r1MLKEM1024), and NSA CNSA 2.0 (Jan 1, 2027 new-acquisition mandate): "
                f"Phase 1 eliminates immediate confidentiality exposure (Key Exchange sub-score: "
                f"{cats.get('KEY_EXCHANGE', 0):.0f}/100; {hndl_cnt} open HNDL finding(s)); Phase 2 upgrades symmetric/hashing "
                f"to AES-256-GCM & SHA-384+ (sub-score: {cats.get('SYMMETRIC_HASH', 0):.0f}/100); Phase 3 transitions "
                f"certificates and digital signatures to ML-DSA (and LMS/XMSS SP 800-208 for firmware/software roots) as PKI "
                f"support matures (sub-score: {cats.get('SIGNATURE', 0):.0f}/100)."
            ),
        },
        {
            "category": "Deprecated & Weak Cryptography Hygiene",
            "question": "How do you prevent broken or weak cryptographic primitives (MD5, SHA-1, 3DES, RSA-1024) in production?",
            "answer": (
                f"{q4_scope} Our current scan recorded {broken_cnt} classically broken "
                f"primitive(s) and {sev.get('CRITICAL', 0)} total CRITICAL / {sev.get('HIGH', 0)} HIGH findings."
            ),
        },
        {
            "category": "Certificate & Key Lifecycle Agility",
            "question": "How do you track SSL/TLS certificates, SSH keys, and cryptographic dependencies for crypto-agility?",
            "answer": (
                f"This audit inspected {'; '.join(q5_surfaces)} to support planned certificate rotations and PQC library upgrades."
            ),
        },
        {
            "category": "Continuous Monitoring & Drift Detection",
            "question": "How do you ensure configurations do not regress to quantum-vulnerable cryptography after deployments?",
            "answer": q6_monitor,
        },
        {
            "category": "Secrets & Private Key Safety During Audits",
            "question": "Does your cryptographic scanning process access, copy, or store production private keys?",
            "answer": (
                "No. Repository and artifact scans operate read-only and check only the first 128-byte PEM header to detect "
                "private key files — private key bodies are never read into memory, logged, or persisted."
            ),
        },
        {
            "category": "Audit Evidence Artifacts Available",
            "question": "What verifiable compliance artifacts can you provide to our security team or SOC 2 auditors?",
            "answer": (
                f"Upon request we provide: (1) Executive PQC Readiness Report (Grade {grade}, {score:.1f}/100), "
                f"(2) machine-readable CycloneDX 1.6 CBOM JSON signed with NIST FIPS 204 ML-DSA-87 "
                f"(verifiable via the public /verify registry for live server scans), (3) SARIF 2.1.0 output, "
                f"and (4) a 30-day shareable buyer dossier link and embeddable PQC Readiness Badge. "
                f"(Note: Automated telemetry for audit preparation — verify independently prior to submission.)"
            ),
        },
    ]


def export_questionnaire_markdown(scan: Dict[str, Any], branding: Optional[Dict[str, Any]] = None) -> str:
    br = _resolve_brand(branding)
    s = scan.get("summary") or {}
    entries = build_questionnaire_entries(scan, branding=branding)
    lines = [
        f"# {br['name']} — SOC 2 / Vanta / Enterprise Security Questionnaire Answer Pack",
        "",
        f"- **Target:** {scan.get('title') or scan.get('target_summary')}",
        f"- **Readiness Grade:** {s.get('grade', 'N/A')} ({float(s.get('score', 0.0)):.1f}/100)",
        f"- **Profile:** {s.get('profile_label') or s.get('profile')}",
        f"- **Audit Timestamp:** {scan.get('created_at', '')}",
        "",
        "---",
        "",
    ]
    for i, item in enumerate(entries, start=1):
        lines.append(f"### {i}. [{item['category']}] {item['question']}")
        lines.append("")
        lines.append(item["answer"])
        lines.append("")
    return "\n".join(lines)


def render_questionnaire_html(scan: Dict[str, Any], branding: Optional[Dict[str, Any]] = None) -> str:
    """Interactive copy-ready Security Questionnaire Answer Pack for Vanta / Drata / SIG Lite."""
    br = _resolve_brand(branding)
    s = scan.get("summary") or {}
    entries = build_questionnaire_entries(scan, branding=branding)
    accent = html.escape(br["accent"])
    brand_name = html.escape(br["name"])
    title = html.escape(str(scan.get("title") or scan.get("target_summary") or "PQC Audit"))
    sid = int(scan.get("id") or 0)

    cards_html = []
    for idx, item in enumerate(entries, start=1):
        cards_html.append(
            f"<div class='qa'>"
            f"<div class='cat'>{idx}. {html.escape(item['category'])}</div>"
            f"<div class='q'>{html.escape(item['question'])}</div>"
            f"<div class='a' id='ans_{idx}'>{html.escape(item['answer'])}</div>"
            f"<button class='cp-btn' onclick='copyAns({idx}, this)'>Copy Answer</button>"
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{brand_name} — Security Questionnaire Answer Pack</title>
<style>
  body {{ font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:26px; }}
  .wrap {{ max-width:960px; margin:0 auto; background:#fff; border:1px solid #e2e8f0; border-top:6px solid {accent}; border-radius:14px; padding:28px 32px; }}
  .top {{ display:flex; justify-content:space-between; align-items:flex-start; gap:14px; flex-wrap:wrap; border-bottom:1px solid #e2e8f0; padding-bottom:14px; margin-bottom:20px; }}
  h1 {{ margin:0 0 6px; font-size:1.45rem; }}
  .sub {{ font-size:0.86rem; color:#475569; }}
  .btn {{ display:inline-block; background:{accent}; color:#fff; padding:8px 13px; border-radius:8px; text-decoration:none; font-weight:600; font-size:0.8rem; border:none; cursor:pointer; margin-right:6px; }}
  .btn-alt {{ background:#0f172a; }}
  .qa {{ border:1px solid #e2e8f0; border-radius:10px; padding:14px 16px; margin-bottom:12px; background:#f8fafc; page-break-inside:avoid; }}
  .cat {{ font-size:0.72rem; text-transform:uppercase; font-weight:800; color:{accent}; letter-spacing:0.05em; }}
  .q {{ font-weight:700; font-size:0.95rem; margin:4px 0 8px; color:#0f172a; }}
  .a {{ font-size:0.86rem; line-height:1.5; color:#334155; background:#fff; border:1px solid #e2e8f0; border-radius:8px; padding:10px 12px; }}
  .cp-btn {{ margin-top:8px; background:#fff; border:1px solid #cbd5e1; color:#0f172a; padding:5px 10px; border-radius:6px; font-size:0.74rem; font-weight:600; cursor:pointer; }}
  .cp-btn:hover {{ border-color:{accent}; color:{accent}; }}
  @media print {{ body {{ background:#fff; padding:0; }} .wrap {{ border:none; padding:0; }} .btn, .cp-btn {{ display:none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>{brand_name} — Security Questionnaire Answer Pack</h1>
      <div class="sub">Ready for SOC 2, Vanta, Drata, SafeBase &amp; SIG Lite · Target: <strong>{title}</strong> · Grade <strong>{html.escape(str(s.get('grade', 'N/A')))}</strong> ({float(s.get('score', 0.0)):.1f}/100)</div>
    </div>
    <div>
      <a class="btn btn-alt" href="/api/export/{sid}/questionnaire.md">Download Markdown</a>
      <button class="btn" onclick="window.print()">Print / PDF</button>
    </div>
  </div>
  {''.join(cards_html)}
</div>
<script>
  async function copyAns(i, btn) {{
    const txt = document.getElementById('ans_' + i).innerText;
    const done = () => {{
      btn.textContent = 'Copied';
      setTimeout(() => btn.textContent = 'Copy Answer', 1800);
    }};
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        await navigator.clipboard.writeText(txt);
        done();
        return;
      }}
    }} catch {{}}
    try {{
      const ta = document.createElement('textarea');
      ta.value = txt;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      done();
    }} catch {{}}
  }}
</script>
</body>
</html>"""


# ==============================================================================
# Live Embeddable SVG "Post-Quantum Verified" Trust Badge
# ==============================================================================
def render_trust_badge_svg(scan: Optional[Dict[str, Any]], branding: Optional[Dict[str, Any]] = None) -> str:
    """Generates a razor-sharp embeddable SVG trust badge for Trust Centers, GitHub READMEs & footers."""
    br = _resolve_brand(branding)
    left_txt = f"{br['name']} PQC"
    if not scan:
        right_txt = "Not Scanned Yet"
        right_bg = "#64748b"
    else:
        s = scan.get("summary") or {}
        grade = str(s.get("grade") or "N/A")
        score = float(s.get("score") or 0.0)
        endpoints = scan.get("tls_endpoints") or []
        pqc_live = any(ep.get("pqc_kex_active") for ep in endpoints)
        if grade == "N/A":
            right_txt = "Unverified"
            right_bg = "#64748b"
        elif score >= 80.0:
            right_txt = f"Grade {grade} ({score:.0f}) · {'ML-KEM Active' if pqc_live else 'PQC Ready'}"
            right_bg = "#059669"
        elif score >= 60.0:
            right_txt = f"Grade {grade} ({score:.0f}) · {'Hybrid Active' if pqc_live else 'Transitioning'}"
            right_bg = "#0284c7"
        elif score >= 45.0:
            right_txt = f"Grade {grade} ({score:.0f}) · Action Needed"
            right_bg = "#d97706"
        else:
            right_txt = f"Grade {grade} ({score:.0f}) · HNDL Exposed"
            right_bg = "#dc2626"

    # Approximate pixel width cleanly (7.0px per char + generous horizontal padding)
    lw = max(108, int(len(left_txt) * 7.2 + 24))
    rw = max(132, int(len(right_txt) * 6.8 + 24))
    tw = lw + rw
    lx = lw / 2.0
    rx = lw + rw / 2.0

    l_esc = html.escape(left_txt)
    r_esc = html.escape(right_txt)

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="28" role="img" aria-label="{l_esc}: {r_esc}">
  <title>{l_esc}: {r_esc}</title>
  <linearGradient id="g" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".14"/>
  </linearGradient>
  <clipPath id="r"><rect width="{tw}" height="28" rx="6" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="28" fill="#0f172a"/>
    <rect x="{lw}" width="{rw}" height="28" fill="{right_bg}"/>
    <rect width="{tw}" height="28" fill="url(#g)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="{lx:.1f}" y="18.5" fill="#010101" fill-opacity=".35">{l_esc}</text>
    <text x="{lx:.1f}" y="17.5">{l_esc}</text>
    <text x="{rx:.1f}" y="18.5" fill="#010101" fill-opacity=".35">{r_esc}</text>
    <text x="{rx:.1f}" y="17.5">{r_esc}</text>
  </g>
</svg>"""

