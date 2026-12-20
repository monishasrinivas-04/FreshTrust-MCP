"""Human-readable formatting for FreshTrust-MCP OSV dependency scan results."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any


def _osv_fixed_versions(advisory: dict[str, Any]) -> list[str]:
    fixed: set[str] = set()
    for affected in advisory.get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        for version_range in affected.get("ranges", []) or []:
            if not isinstance(version_range, dict):
                continue
            for event in version_range.get("events", []) or []:
                if isinstance(event, dict) and event.get("fixed"):
                    fixed.add(str(event["fixed"]))
    return sorted(fixed)


def _unique_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate package/advisory records before counting and displaying them."""
    unique: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        advisory = item.get("advisory") or {}
        key = (
            str(item.get("ecosystem", "Unknown")),
            str(item.get("package", "unknown")),
            str(item.get("version", "unknown")),
            str(advisory.get("id") or "Unknown ID"),
        )
        unique.setdefault(key, item)
    return list(unique.values())


def _skipped_summary(skipped: list[dict[str, Any]]) -> list[str]:
    """Group skipped manifest entries by reason and show a small useful sample."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in skipped:
        if isinstance(item, dict):
            reason = str(item.get("reason") or "Reason not provided")
            grouped[reason].append(item)

    lines = ["", "### Dependencies not checked", f"**Skipped entries:** {len(skipped)}"]
    for reason, entries in sorted(grouped.items(), key=lambda pair: (-len(pair[1]), pair[0])):
        lines.append(f"- **{len(entries)} {'entry' if len(entries) == 1 else 'entries'} — {reason}**")
        manifests = Counter(
            str(entry.get("manifest"))
            for entry in entries
            if entry.get("manifest")
        )
        if manifests:
            manifest_text = ", ".join(
                f"`{name}` ({count})" for name, count in sorted(manifests.items())
            )
            lines.append(f"  - Manifest(s): {manifest_text}")
        samples = list(dict.fromkeys(
            str(entry.get("dependency", "unknown"))
            for entry in entries
            if entry.get("dependency")
        ))
        if samples:
            shown = samples[:5]
            suffix = f"; and {len(samples) - 5} more" if len(samples) > 5 else ""
            lines.append(f"  - Examples: {', '.join(f'`{name}`' for name in shown)}{suffix}")
    return lines


def format_osv_report(result: dict[str, Any]) -> str:
    """Format scan output with counts and interpretation grounded in scan data."""
    scan = result.get("scan") or {}
    findings = _unique_findings(scan.get("findings", []) or [])
    checked = max(0, int(scan.get("checked", 0) or 0))
    manifests = result.get("manifests", []) or []
    skipped = result.get("skipped", []) or []

    packages_with_findings = {
        (
            str(item.get("ecosystem", "Unknown")),
            str(item.get("package", "unknown")),
            str(item.get("version", "unknown")),
        )
        for item in findings
    }
    packages_without_findings = max(0, checked - len(packages_with_findings))

    lines = [
        "## OSV dependency vulnerability report",
        f"**Repository:** `{result.get('repository', 'Unknown repository')}`",
        "",
        f"- **Dependency manifests retrieved:** {len(manifests)}",
        f"- **Exact package versions checked:** {checked}",
        f"- **Packages with OSV findings:** {len(packages_with_findings)}",
        f"- **Packages with no matching OSV finding:** {packages_without_findings}",
        f"- **Distinct package/advisory records:** {len(findings)}",
        f"- **Dependency entries skipped:** {len(skipped)}",
    ]

    if checked:
        interpretation = (
            f"OSV checked {checked} exact package version(s) from "
            f"{len(manifests)} retrieved manifest(s). It returned "
            f"{len(findings)} distinct package/advisory record(s) affecting "
            f"{len(packages_with_findings)} package version(s). No matching OSV "
            f"record was returned for {packages_without_findings} checked "
            f"package version(s)."
        )
        if skipped:
            interpretation += (
                f" Another {len(skipped)} dependency entr(y/ies) could not be "
                "queried and are not included in the checked count."
            )
        lines.extend(["", "### What this scan means", interpretation])
    elif skipped:
        lines.extend([
            "",
            "### What this scan means",
            "No exact package versions were available to query. "
            f"The parser skipped {len(skipped)} dependency {'entry' if len(skipped) == 1 else 'entries'}, so "
            "those dependencies were not checked against OSV.",
        ])
    else:
        lines.extend([
            "",
            "### What this scan means",
            "The scan completed without submitting any exact package versions "
            "to OSV. No dependency-level security conclusion can be drawn.",
        ])

    lines.extend(["", "### Dependency manifests"])
    if manifests:
        lines.extend(f"- `{path}`" for path in manifests)
    else:
        lines.append("- No supported dependency manifests were retrieved.")

    if findings:
        lines.extend(["", "### Vulnerabilities"])
        for item in findings:
            advisory = item.get("advisory") or {}
            vulnerability_id = advisory.get("id") or "Unknown ID"
            summary = str(advisory.get("summary") or "No summary supplied by OSV.").replace("\n", " ")
            lines.extend([
                f"#### {vulnerability_id} — `{item.get('package', 'unknown')}=={item.get('version', 'unknown')}`",
                f"- **Ecosystem:** {item.get('ecosystem', 'Unknown')}",
                f"- **Summary:** {summary[:500]}",
            ])
            fixed = _osv_fixed_versions(advisory)
            if fixed:
                lines.append(
                    f"- **Fixed version(s) reported:** {', '.join(f'`{version}`' for version in fixed)}"
                )
            references = [
                reference.get("url")
                for reference in advisory.get("references", []) or []
                if isinstance(reference, dict) and reference.get("url")
            ]
            if references:
                lines.append(f"- **References:** [OSV advisory]({references[0]})")
            elif advisory.get("details_unavailable"):
                lines.append(
                    "- **Advisory details:** OSV returned the ID, but full details could not be retrieved."
                )

    if skipped:
        lines.extend(_skipped_summary(skipped))

    lines.extend([
        "",
        "> **Important:** A package with no matching OSV record is not guaranteed "
        "to be secure. This report reflects the OSV data returned at scan time. "
        "Only exact dependency versions parsed from the supported manifests are "
        "queried; skipped or unresolved dependencies are not assessed.",
    ])
    return "\n".join(lines)
