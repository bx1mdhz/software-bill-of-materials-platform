# Software Bill of Materials Platform

BIG offline SBOM platform: CycloneDX/SPDX format, generation in CI, transitive deps, licenses, vulnerability/KEV matching, signing, provenance, dashboard, history and remediation roadmap.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "sbom_policy_defined = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (50)

- [high] No SBOM policy for products/releases (policy)
- [high] No standard SBOM format (SPDX/CycloneDX) is used (format)
- [high] SBOM is not generated per release/build (generation)
- [medium] SBOM generation is not automated in CI (generation)
- [high] Transitive dependencies are not included (generation)
- [high] Direct dependencies are not fully listed (generation)
- [medium] Dependency licenses are not recorded (licenses)
- [medium] Copyleft/GPL dependencies are used without review (licenses)
- [critical] SBOM is not matched against vulnerability databases (vulnerabilities)
- [medium] Vulnerability matching is over 7 days old (vulnerabilities)
- [high] CISA KEV (known exploited) check is not done (vulnerabilities)
- [low] Exploit probability (EPSS) is not used for prioritisation (vulnerabilities)
- [medium] End-of-life components are not flagged (lifecycle)
- [medium] Package URLs (purl) are not included (format)
- [medium] Component hashes/checksums are not included (format)
- [low] Component supplier/author is not recorded (format)
- [medium] SBOMs are not signed (integrity)
- [medium] Build provenance/attestation (SLSA) is missing (integrity)
- [high] Container images have no SBOM (coverage)
- [medium] OS/base-image packages are not in the SBOM (coverage)
- [medium] Firmware/embedded components have no SBOM (if shipped) (coverage)
- [low] SaaS/third-party services are not inventoried (coverage)
- [medium] No named SBOM owner (policy)
- [medium] Latest SBOM is over 30 days old (generation)
- [low] Customers cannot get the SBOM on request (sharing)
- [critical] SBOM contains internal URLs/secrets (sharing)
- [low] VEX statements are not used for false positives (vulnerabilities)
- [high] Dependencies are not pinned/locked (hygiene)
- [medium] Unmaintained dependencies (no release in 2+ years) are used (hygiene)
- [low] Fewer than 10 components are tracked (likely incomplete) (coverage)
- [high] Typosquatting/dependency-confusion checks are not done (hygiene)
- [medium] Internal packages are not on a private registry (hygiene)
- [medium] SBOM diff between releases is not reviewed (generation)
- [high] No alerting on new critical CVEs in SBOM (vulnerabilities)
- [high] Critical dependency patch SLA is over 7 days (vulnerabilities)
- [medium] High dependency patch SLA is over 30 days (vulnerabilities)
- [medium] SBOMs are not stored/versioned centrally (policy)
- [low] SBOM retention policy is missing (policy)
- [medium] SBOM changes are not audit-logged (integrity)
- [low] SBOM tooling (Syft etc.) is not kept updated (generation)
- [medium] SBOM is a manual spreadsheet only (generation)
- [low] SBOMs from all teams/products are not merged/viewable together (policy)
- [low] No component risk score (age, maintainers, downloads) (hygiene)
- [medium] No allowed/blocked license policy (licenses)
- [low] SBOM is not linked from release notes (sharing)
- [medium] SBOM is not used in incident response playbooks (policy)
- [low] Developers are not trained on SBOM/dependency hygiene (policy)
- [low] SBOM metrics (coverage, vulns, age) are not tracked (policy)
- [medium] No exception process for risky components (policy)
- [medium] Generated SBOMs are not validated against the schema (format)

## License

MIT — see [LICENSE](LICENSE).
