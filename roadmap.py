"""Prioritisation + remediation roadmap for the Software Bill of Materials Platform.

Pure functions over audit results (findings / categories / history) —
no I/O, so they are easy to unit-test and reuse in app, CLI and reports.
"""
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PHASES = ("Phase 1 — fix in 0-7 days", "Phase 2 — fix in 8-30 days",
          "Phase 3 — fix in 31-90 days")


def roadmap(findings):
    """Prioritised fix list: critical first, grouped by category."""
    return sorted(findings, key=lambda f: (SEV_RANK.get(f["severity"], 9),
                                           f["category"], f["id"]))


def remediation_phases(findings):
    """Group findings into 0-7 / 8-30 / 31-90 day remediation phases."""
    phases = {name: [] for name in PHASES}
    for f in roadmap(findings):
        if f["severity"] in ("critical", "high"):
            phases[PHASES[0]].append(f)
        elif f["severity"] == "medium":
            phases[PHASES[1]].append(f)
        else:
            phases[PHASES[2]].append(f)
    return phases


def risk_summary(findings):
    """Count findings per severity, all severities always present."""
    counts = {sev: 0 for sev in SEV_RANK}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def account_risk_level(score):
    """Map a 0-100 posture score to a plain risk label."""
    if score >= 90:
        return "Low risk"
    if score >= 75:
        return "Moderate risk"
    if score >= 60:
        return "Elevated risk"
    if score >= 40:
        return "High risk"
    return "Critical risk"


def trend(audits):
    """audits newest-first -> chronological score list + delta."""
    scores = [a["score"] for a in reversed(audits)]
    delta = (scores[-1] - scores[0]) if len(scores) > 1 else 0
    return {"scores": scores, "delta": delta, "count": len(scores),
            "best": max(scores) if scores else None,
            "worst": min(scores) if scores else None}


def weakest_categories(categories, n=3):
    return sorted(categories.items(), key=lambda kv: kv[1]["score"])[:n]
