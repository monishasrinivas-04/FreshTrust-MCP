"""Parse supported dependency manifests into exact package/version pairs.

Only exact, pinned versions are sent to OSV. Ranges and unpinned entries are
reported as skipped rather than guessed.
"""
from __future__ import annotations

import json
import re
import tomllib
from typing import Any


_PINNED_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?$"
)
_EXACT_VERSION = re.compile(r"^(?:==)?\s*([0-9][A-Za-z0-9.+!_-]*)\s*$")


def _normalise_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _record(name: str, version: str, ecosystem: str) -> dict[str, str]:
    return {
        "name": name.strip(),
        "normalized_name": _normalise_name(name),
        "version": version.strip(),
        "ecosystem": ecosystem,
    }


def _parse_requirements(content: str, path: str, packages: list, skipped: list) -> None:
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "git+", "http:", "https:", "file:")):
            skipped.append({"manifest": path, "line": line_number, "dependency": line, "reason": "Editable, included, URL, VCS, or pip option is not resolved by this parser."})
            continue
        line = line.split(" #", 1)[0].strip()
        match = _PINNED_REQUIREMENT.match(line)
        if match:
            packages.append(_record(match.group(1), match.group(2), "PyPI"))
        else:
            name_match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            skipped.append({
                "manifest": path,
                "line": line_number,
                "dependency": name_match.group(1) if name_match else line[:120],
                "reason": "No exact == version pin was found; dependency was not queried.",
            })


def _parse_pep508(value: str, path: str, skipped: list) -> dict | None:
    match = _PINNED_REQUIREMENT.match(value)
    if match:
        return _record(match.group(1), match.group(2), "PyPI")
    name_match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", value)
    skipped.append({
        "manifest": path,
        "dependency": name_match.group(1) if name_match else value[:120],
        "reason": "Dependency is not pinned to one exact == version.",
    })
    return None


def _parse_pyproject(content: str, path: str, packages: list, skipped: list) -> None:
    data = tomllib.loads(content)
    project = data.get("project", {})
    for dependency in project.get("dependencies", []) or []:
        parsed = _parse_pep508(str(dependency), path, skipped)
        if parsed:
            packages.append(parsed)
    for group in (project.get("optional-dependencies", {}) or {}).values():
        for dependency in group or []:
            parsed = _parse_pep508(str(dependency), path, skipped)
            if parsed:
                packages.append(parsed)

    poetry = data.get("tool", {}).get("poetry", {})
    poetry_sections = [
        poetry.get("dependencies", {}) or {},
        poetry.get("dev-dependencies", {}) or {},
    ]
    for group in (poetry.get("group", {}) or {}).values():
        if isinstance(group, dict):
            poetry_sections.append(group.get("dependencies", {}) or {})

    for section in poetry_sections:
        for name, specification in section.items():
            if name.lower() == "python":
                continue
            version = specification.get("version") if isinstance(specification, dict) else specification
            match = _EXACT_VERSION.match(str(version or ""))
            if match:
                packages.append(_record(name, match.group(1), "PyPI"))
            else:
                skipped.append({"manifest": path, "dependency": name, "reason": "Poetry constraint is not one exact version."})


def _parse_pipfile_lock(content: str, path: str, packages: list, skipped: list) -> None:
    data = json.loads(content)
    for section_name in ("default", "develop"):
        for name, specification in (data.get(section_name, {}) or {}).items():
            version = specification.get("version") if isinstance(specification, dict) else None
            match = _EXACT_VERSION.match(str(version or ""))
            if match:
                packages.append(_record(name, match.group(1), "PyPI"))
            else:
                skipped.append({"manifest": path, "dependency": name, "reason": "Lockfile entry has no exact version."})


def _parse_poetry_lock(content: str, path: str, packages: list, skipped: list) -> None:
    data = tomllib.loads(content)
    for item in data.get("package", []) or []:
        name = item.get("name")
        version = item.get("version")
        if name and version:
            packages.append(_record(str(name), str(version), "PyPI"))
        else:
            skipped.append({"manifest": path, "dependency": str(name or "unknown"), "reason": "Lockfile entry is missing name or version."})


def parse_dependency_manifests(files: list[dict[str, Any]]) -> dict[str, list]:
    """Parse files returned by GitHub retrieval.

    Supported: requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock.
    Unknown manifests are ignored. Malformed supported manifests raise a
    ValueError naming the file so the caller does not silently claim a scan.
    """
    packages: list[dict] = []
    skipped: list[dict] = []
    manifests: list[str] = []

    for item in files:
        path = str(item.get("path", ""))
        basename = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        content = str(item.get("content", ""))
        if basename not in {"requirements.txt", "pyproject.toml", "pipfile.lock", "poetry.lock"}:
            continue
        manifests.append(path)
        try:
            if basename == "requirements.txt":
                _parse_requirements(content, path, packages, skipped)
            elif basename == "pyproject.toml":
                _parse_pyproject(content, path, packages, skipped)
            elif basename == "pipfile.lock":
                _parse_pipfile_lock(content, path, packages, skipped)
            elif basename == "poetry.lock":
                _parse_poetry_lock(content, path, packages, skipped)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Could not parse dependency manifest '{path}': {type(exc).__name__}.") from None

    # De-duplicate identical ecosystem/name/version tuples across manifests.
    unique: dict[tuple[str, str, str], dict] = {}
    for package in packages:
        key = (package["ecosystem"], package["normalized_name"], package["version"])
        unique.setdefault(key, package)

    return {
        "manifests": list(dict.fromkeys(manifests)),
        "packages": list(unique.values()),
        "skipped": skipped,
    }
