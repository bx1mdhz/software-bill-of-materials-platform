"""Software Bill of Materials Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'sbom-policy-off', 'title': 'No SBOM policy for products/releases', 'severity': 'high', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_policy_defined', 'values': ['false'], 'good': 'true', 'fix': 'Write an SBOM policy: format, scope, owner, freshness.'}, {'id': 'sbom-format-none', 'title': 'No standard SBOM format (SPDX/CycloneDX) is used', 'severity': 'high', 'category': 'format', 'kind': 'eq', 'key': 'sbom_format', 'values': ['none', 'custom', 'csv'], 'good': 'cyclonedx', 'fix': 'Use CycloneDX or SPDX so tools/customers can read it.'}, {'id': 'sbom-per-release-off', 'title': 'SBOM is not generated per release/build', 'severity': 'high', 'category': 'generation', 'kind': 'eq', 'key': 'sbom_generated_per_release', 'values': ['false'], 'good': 'true', 'fix': 'Generate an SBOM for every release artifact.'}, {'id': 'sbom-ci-off', 'title': 'SBOM generation is not automated in CI', 'severity': 'medium', 'category': 'generation', 'kind': 'eq', 'key': 'sbom_generation_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Generate SBOMs in CI, not by hand.'}, {'id': 'transitive-deps-off', 'title': 'Transitive dependencies are not included', 'severity': 'high', 'category': 'generation', 'kind': 'eq', 'key': 'transitive_dependencies_included', 'values': ['false'], 'good': 'true', 'fix': 'Include transitive deps; most risk hides there.'}, {'id': 'direct-deps-off', 'title': 'Direct dependencies are not fully listed', 'severity': 'high', 'category': 'generation', 'kind': 'eq', 'key': 'direct_dependencies_complete', 'values': ['false'], 'good': 'true', 'fix': 'List every direct dependency with version.'}, {'id': 'licenses-missing', 'title': 'Dependency licenses are not recorded', 'severity': 'medium', 'category': 'licenses', 'kind': 'eq', 'key': 'dependency_licenses_recorded', 'values': ['false'], 'good': 'true', 'fix': 'Record licenses for legal/compliance review.'}, {'id': 'copyleft-unreviewed', 'title': 'Copyleft/GPL dependencies are used without review', 'severity': 'medium', 'category': 'licenses', 'kind': 'eq', 'key': 'copyleft_dependencies_unreviewed', 'values': ['true'], 'good': 'false', 'fix': 'Review copyleft licenses before shipping.'}, {'id': 'vuln-matching-off', 'title': 'SBOM is not matched against vulnerability databases', 'severity': 'critical', 'category': 'vulnerabilities', 'kind': 'eq', 'key': 'sbom_vulnerability_matching_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Match SBOM components against NVD/OSV/GHSA.'}, {'id': 'vuln-scan-age', 'title': 'Vulnerability matching is over 7 days old', 'severity': 'medium', 'category': 'vulnerabilities', 'kind': 'gt', 'key': 'vulnerability_match_age_days', 'values': ['7'], 'good': '1', 'fix': 'Re-match SBOMs daily as new CVEs appear.'}, {'id': 'kev-check-off', 'title': 'CISA KEV (known exploited) check is not done', 'severity': 'high', 'category': 'vulnerabilities', 'kind': 'eq', 'key': 'kev_check_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Flag KEV-listed components for urgent patching.'}, {'id': 'epss-off', 'title': 'Exploit probability (EPSS) is not used for prioritisation', 'severity': 'low', 'category': 'vulnerabilities', 'kind': 'eq', 'key': 'epss_prioritisation_used', 'values': ['false'], 'good': 'true', 'fix': 'Use EPSS/KEV to prioritise, not CVSS alone.'}, {'id': 'eol-check-off', 'title': 'End-of-life components are not flagged', 'severity': 'medium', 'category': 'lifecycle', 'kind': 'eq', 'key': 'eol_components_flagged', 'values': ['false'], 'good': 'true', 'fix': 'Flag EOL runtimes/libraries in the SBOM.'}, {'id': 'purl-off', 'title': 'Package URLs (purl) are not included', 'severity': 'medium', 'category': 'format', 'kind': 'eq', 'key': 'purl_included', 'values': ['false'], 'good': 'true', 'fix': 'Include purl identifiers for accurate matching.'}, {'id': 'hashes-off', 'title': 'Component hashes/checksums are not included', 'severity': 'medium', 'category': 'format', 'kind': 'eq', 'key': 'component_hashes_included', 'values': ['false'], 'good': 'true', 'fix': 'Include hashes to verify exact artifacts.'}, {'id': 'supplier-off', 'title': 'Component supplier/author is not recorded', 'severity': 'low', 'category': 'format', 'kind': 'eq', 'key': 'component_supplier_recorded', 'values': ['false'], 'good': 'true', 'fix': 'Record supplier where known.'}, {'id': 'sbom-signed-off', 'title': 'SBOMs are not signed', 'severity': 'medium', 'category': 'integrity', 'kind': 'eq', 'key': 'sbom_signed', 'values': ['false'], 'good': 'true', 'fix': 'Sign SBOMs (Cosign) so customers can trust them.'}, {'id': 'provenance-off', 'title': 'Build provenance/attestation (SLSA) is missing', 'severity': 'medium', 'category': 'integrity', 'kind': 'eq', 'key': 'build_provenance_attested', 'values': ['false'], 'good': 'true', 'fix': 'Add SLSA provenance for release builds.'}, {'id': 'container-sbom-off', 'title': 'Container images have no SBOM', 'severity': 'high', 'category': 'coverage', 'kind': 'eq', 'key': 'container_image_sbom_generated', 'values': ['false'], 'good': 'true', 'fix': 'Generate SBOMs for container images too.'}, {'id': 'os-packages-off', 'title': 'OS/base-image packages are not in the SBOM', 'severity': 'medium', 'category': 'coverage', 'kind': 'eq', 'key': 'os_packages_included', 'values': ['false'], 'good': 'true', 'fix': 'Include OS packages, not only app libraries.'}, {'id': 'firmware-sbom-off', 'title': 'Firmware/embedded components have no SBOM (if shipped)', 'severity': 'medium', 'category': 'coverage', 'kind': 'eq', 'key': 'firmware_sbom_generated', 'values': ['false'], 'good': 'true', 'fix': 'Generate SBOMs for firmware you ship.'}, {'id': 'saas-sbom-off', 'title': 'SaaS/third-party services are not inventoried', 'severity': 'low', 'category': 'coverage', 'kind': 'eq', 'key': 'third_party_services_inventoried', 'values': ['false'], 'good': 'true', 'fix': 'Inventory third-party services and subprocessors.'}, {'id': 'sbom-owner-missing', 'title': 'No named SBOM owner', 'severity': 'medium', 'category': 'policy', 'kind': 'missing', 'key': 'sbom_owner', 'values': [], 'good': 'security-team', 'fix': 'Name an owner for SBOM quality and updates.'}, {'id': 'sbom-age', 'title': 'Latest SBOM is over 30 days old', 'severity': 'medium', 'category': 'generation', 'kind': 'gt', 'key': 'latest_sbom_age_days', 'values': ['30'], 'good': '7', 'fix': 'Refresh SBOMs with every release, at least monthly.'}, {'id': 'customer-sharing-off', 'title': 'Customers cannot get the SBOM on request', 'severity': 'low', 'category': 'sharing', 'kind': 'eq', 'key': 'sbom_shared_with_customers', 'values': ['false'], 'good': 'true', 'fix': 'Share SBOMs with customers under your policy.'}, {'id': 'sbom-public-secrets', 'title': 'SBOM contains internal URLs/secrets', 'severity': 'critical', 'category': 'sharing', 'kind': 'eq', 'key': 'sbom_contains_internal_secrets', 'values': ['true'], 'good': 'false', 'fix': 'Strip internal URLs, tokens and private registry names.'}, {'id': 'vex-off', 'title': 'VEX statements are not used for false positives', 'severity': 'low', 'category': 'vulnerabilities', 'kind': 'eq', 'key': 'vex_statements_used', 'values': ['false'], 'good': 'true', 'fix': 'Use VEX to mark not-affected components honestly.'}, {'id': 'dependency-pinning-off', 'title': 'Dependencies are not pinned/locked', 'severity': 'high', 'category': 'hygiene', 'kind': 'eq', 'key': 'dependencies_pinned_with_lockfile', 'values': ['false'], 'good': 'true', 'fix': 'Pin versions with lockfiles and hashes.'}, {'id': 'unmaintained-deps', 'title': 'Unmaintained dependencies (no release in 2+ years) are used', 'severity': 'medium', 'category': 'hygiene', 'kind': 'eq', 'key': 'unmaintained_dependencies_used', 'values': ['true'], 'good': 'false', 'fix': 'Replace or fork unmaintained critical dependencies.'}, {'id': 'dependency-count-low', 'title': 'Fewer than 10 components are tracked (likely incomplete)', 'severity': 'low', 'category': 'coverage', 'kind': 'lt', 'key': 'components_tracked_count', 'values': ['10'], 'good': '250', 'fix': 'A real app has hundreds of components; check completeness.'}, {'id': 'typosquat-check-off', 'title': 'Typosquatting/dependency-confusion checks are not done', 'severity': 'high', 'category': 'hygiene', 'kind': 'eq', 'key': 'dependency_confusion_checks_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Use private registry scoping and name checks.'}, {'id': 'private-registry-off', 'title': 'Internal packages are not on a private registry', 'severity': 'medium', 'category': 'hygiene', 'kind': 'eq', 'key': 'private_registry_for_internal_packages', 'values': ['false'], 'good': 'true', 'fix': 'Publish internal packages privately with scoped names.'}, {'id': 'sbom-diff-off', 'title': 'SBOM diff between releases is not reviewed', 'severity': 'medium', 'category': 'generation', 'kind': 'eq', 'key': 'sbom_diff_reviewed_per_release', 'values': ['false'], 'good': 'true', 'fix': 'Review new/changed components each release.'}, {'id': 'alerting-off', 'title': 'No alerting on new critical CVEs in SBOM', 'severity': 'high', 'category': 'vulnerabilities', 'kind': 'eq', 'key': 'critical_cve_alerting_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Alert when a critical/KEV CVE hits your SBOM.'}, {'id': 'critical-patch-sla', 'title': 'Critical dependency patch SLA is over 7 days', 'severity': 'high', 'category': 'vulnerabilities', 'kind': 'gt', 'key': 'critical_dependency_patch_sla_days', 'values': ['7'], 'good': '3', 'fix': 'Patch critical/KEV dependency CVEs within days.'}, {'id': 'high-patch-sla', 'title': 'High dependency patch SLA is over 30 days', 'severity': 'medium', 'category': 'vulnerabilities', 'kind': 'gt', 'key': 'high_dependency_patch_sla_days', 'values': ['30'], 'good': '14', 'fix': 'Patch high dependency CVEs within two weeks.'}, {'id': 'sbom-storage-off', 'title': 'SBOMs are not stored/versioned centrally', 'severity': 'medium', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_centrally_stored', 'values': ['false'], 'good': 'true', 'fix': 'Store SBOMs per product/version centrally.'}, {'id': 'sbom-retention-off', 'title': 'SBOM retention policy is missing', 'severity': 'low', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_retention_policy_defined', 'values': ['false'], 'good': 'true', 'fix': 'Keep SBOMs for the product support lifetime.'}, {'id': 'audit-log-off', 'title': 'SBOM changes are not audit-logged', 'severity': 'medium', 'category': 'integrity', 'kind': 'eq', 'key': 'sbom_audit_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Audit who generated/changed each SBOM.'}, {'id': 'tool-updates-off', 'title': 'SBOM tooling (Syft etc.) is not kept updated', 'severity': 'low', 'category': 'generation', 'kind': 'eq', 'key': 'sbom_tooling_updated', 'values': ['false'], 'good': 'true', 'fix': 'Update SBOM generators; parsers improve often.'}, {'id': 'manual-spreadsheet', 'title': 'SBOM is a manual spreadsheet only', 'severity': 'medium', 'category': 'generation', 'kind': 'eq', 'key': 'manual_spreadsheet_only', 'values': ['true'], 'good': 'false', 'fix': 'Automate generation; manual lists go stale immediately.'}, {'id': 'merge-sboms-off', 'title': 'SBOMs from all teams/products are not merged/viewable together', 'severity': 'low', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_portfolio_view_available', 'values': ['false'], 'good': 'true', 'fix': 'Provide one portfolio view across products.'}, {'id': 'risk-score-off', 'title': 'No component risk score (age, maintainers, downloads)', 'severity': 'low', 'category': 'hygiene', 'kind': 'eq', 'key': 'component_risk_scoring_used', 'values': ['false'], 'good': 'true', 'fix': 'Score components by maintenance and popularity risk.'}, {'id': 'license-policy-off', 'title': 'No allowed/blocked license policy', 'severity': 'medium', 'category': 'licenses', 'kind': 'eq', 'key': 'license_policy_defined', 'values': ['false'], 'good': 'true', 'fix': 'Define allowed/blocked licenses and enforce in CI.'}, {'id': 'sbom-in-release-notes-off', 'title': 'SBOM is not linked from release notes', 'severity': 'low', 'category': 'sharing', 'kind': 'eq', 'key': 'sbom_linked_from_release_notes', 'values': ['false'], 'good': 'true', 'fix': 'Link the SBOM from each release.'}, {'id': 'incident-use-off', 'title': 'SBOM is not used in incident response playbooks', 'severity': 'medium', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_in_incident_playbook', 'values': ['false'], 'good': 'true', 'fix': "Add 'check SBOM' to incident response steps."}, {'id': 'training-off', 'title': 'Developers are not trained on SBOM/dependency hygiene', 'severity': 'low', 'category': 'policy', 'kind': 'eq', 'key': 'developer_sbom_training_done', 'values': ['false'], 'good': 'true', 'fix': 'Train developers on dependency and license hygiene.'}, {'id': 'metrics-off', 'title': 'SBOM metrics (coverage, vulns, age) are not tracked', 'severity': 'low', 'category': 'policy', 'kind': 'eq', 'key': 'sbom_metrics_tracked', 'values': ['false'], 'good': 'true', 'fix': 'Track coverage, open vulns and SBOM age.'}, {'id': 'exceptions-off', 'title': 'No exception process for risky components', 'severity': 'medium', 'category': 'policy', 'kind': 'eq', 'key': 'component_exception_process_defined', 'values': ['false'], 'good': 'true', 'fix': 'Define who can approve risky components and for how long.'}, {'id': 'sbom-validation-off', 'title': 'Generated SBOMs are not validated against the schema', 'severity': 'medium', 'category': 'format', 'kind': 'eq', 'key': 'sbom_schema_validated', 'values': ['false'], 'good': 'true', 'fix': 'Validate SBOMs against CycloneDX/SPDX schema in CI.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
