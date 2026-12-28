
"""Parse supported dependency manifests into exact package/version pairs.

Only exact, pinned versions are sent to OSV. Ranges, unpinned entries,
and non-registry sources are reported as skipped rather than guessed.
"""
from __future__ import annotations

import json
import re
import tomllib
from typing import Any


_PINNED_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*"
    r"(?:\[[^\]]+\])?\s*==\s*"
    r"([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?$"
)

_EXACT_VERSION = re.compile(
    r"^(?:==)?\s*([0-9][A-Za-z0-9.+!_-]*)\s*$"
)


def _normalise_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_supported_manifest(path: str) -> bool:
    """True when the parser can read a manifest with this file name."""
    basename = path.replace("\\", "/").rsplit("/", 1)[-1].lower()

    return basename in {
        "requirements.txt",
        "pyproject.toml",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pylock.toml",
    } or (basename.startswith("pylock.") and basename.endswith(".toml"))


def _record(
    name: str,
    version: str,
    ecosystem: str = "PyPI",
) -> dict[str, str]:
    return {
        "name": name.strip(),
        "normalized_name": _normalise_name(name),
        "version": version.strip(),
        "ecosystem": ecosystem,
    }


def _skip(
    skipped: list,
    path: str,
    dependency: str,
    reason: str,
    line: int | None = None,
) -> None:
    entry = {
        "manifest": path,
        "dependency": str(dependency)[:120],
        "reason": reason,
    }

    if line is not None:
        entry["line"] = line

    skipped.append(entry)


def _parse_requirements(
    content: str,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()

        # pip-compile writes --hash options on continuation lines. They are
        # not dependencies, and must not hide the pin on the line above them.
        if not line or line.startswith(("#", "--hash=")):
            continue

        line = re.sub(r"\s+--hash=\S+", "", line)
        line = line.removesuffix("\\").rstrip()

        if line.startswith(("-", "git+", "http:", "https:", "file:")):
            _skip(
                skipped,
                path,
                line,
                "Editable, included, URL, VCS, or pip option is not resolved by this parser.",
                line_number,
            )
            continue

        line = line.split(" #", 1)[0].strip()
        match = _PINNED_REQUIREMENT.match(line)

        if match:
            packages.append(_record(match.group(1), match.group(2)))
        else:
            name_match = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9._-]*)",
                line,
            )

            _skip(
                skipped,
                path,
                name_match.group(1) if name_match else line,
                "No exact == version pin was found; dependency was not queried.",
                line_number,
            )


def _parse_pep508(
    value: str,
    path: str,
    skipped: list,
) -> dict | None:
    match = _PINNED_REQUIREMENT.match(value)

    if match:
        return _record(match.group(1), match.group(2))

    name_match = re.match(
        r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)",
        value,
    )

    _skip(
        skipped,
        path,
        name_match.group(1) if name_match else value,
        "Dependency is not pinned to one exact == version.",
    )

    return None


def _parse_pyproject(
    content: str,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    data = tomllib.loads(content)

    if not isinstance(data, dict):
        raise ValueError("pyproject root must be a TOML table")

    project = data.get("project", {})

    if not isinstance(project, dict):
        raise ValueError("[project] must be a TOML table")

    dependencies = project.get("dependencies", []) or []

    if not isinstance(dependencies, list):
        raise ValueError("[project].dependencies must be a list")

    for dependency in dependencies:
        parsed = _parse_pep508(str(dependency), path, skipped)

        if parsed:
            packages.append(parsed)

    optional = project.get("optional-dependencies", {}) or {}

    if not isinstance(optional, dict):
        raise ValueError(
            "[project.optional-dependencies] must be a TOML table"
        )

    for group in optional.values():
        if not isinstance(group, list):
            raise ValueError("Optional dependency groups must be lists")

        for dependency in group:
            parsed = _parse_pep508(str(dependency), path, skipped)

            if parsed:
                packages.append(parsed)

    tool = data.get("tool", {}) or {}

    if not isinstance(tool, dict):
        raise ValueError("[tool] must be a TOML table")

    poetry = tool.get("poetry", {}) or {}

    if not isinstance(poetry, dict):
        raise ValueError("[tool.poetry] must be a TOML table")

    poetry_sections = [
        poetry.get("dependencies", {}) or {},
        poetry.get("dev-dependencies", {}) or {},
    ]

    groups = poetry.get("group", {}) or {}

    if not isinstance(groups, dict):
        raise ValueError("[tool.poetry.group] must be a TOML table")

    for group in groups.values():
        if not isinstance(group, dict):
            continue

        poetry_sections.append(
            group.get("dependencies", {}) or {}
        )

    for section in poetry_sections:
        if not isinstance(section, dict):
            raise ValueError(
                "Poetry dependency sections must be TOML tables"
            )

        for name, specification in section.items():
            if str(name).lower() == "python":
                continue

            if isinstance(specification, dict):
                if any(
                    key in specification
                    for key in ("git", "url", "path")
                ):
                    _skip(
                        skipped,
                        path,
                        str(name),
                        "Poetry dependency uses a Git, URL, or local path source.",
                    )
                    continue

                version = specification.get("version")
            else:
                version = specification

            match = _EXACT_VERSION.match(str(version or ""))

            if match:
                packages.append(
                    _record(str(name), match.group(1))
                )
            else:
                _skip(
                    skipped,
                    path,
                    str(name),
                    "Poetry constraint is not one exact version.",
                )


def _parse_pipfile_lock(
    content: str,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    data = json.loads(content)

    if not isinstance(data, dict):
        raise ValueError("Pipfile.lock root must be a JSON object")

    for section_name in ("default", "develop"):
        section = data.get(section_name, {}) or {}

        if not isinstance(section, dict):
            raise ValueError(
                f"Pipfile.lock [{section_name}] must be an object"
            )

        for name, specification in section.items():
            if not isinstance(specification, dict):
                _skip(
                    skipped,
                    path,
                    str(name),
                    "Lockfile entry is malformed.",
                )
                continue

            version = specification.get("version")
            match = _EXACT_VERSION.match(str(version or ""))

            if match:
                packages.append(
                    _record(str(name), match.group(1))
                )
            else:
                _skip(
                    skipped,
                    path,
                    str(name),
                    "Lockfile entry has no exact version.",
                )


def _is_non_registry_source(item: dict) -> bool:
    """Identify direct URL, VCS, local, and other non-registry sources."""
    source = item.get("source")

    if isinstance(source, dict):
        source_type = str(source.get("type", "")).lower()

        if source_type in {
            "git",
            "directory",
            "file",
            "url",
            "editable",
            "vcs",
            "path",
            "virtual",
        }:
            return True

        if any(
            source.get(key)
            for key in (
                "git",
                "directory",
                "url",
                "path",
                "editable",
                "vcs",
                "virtual",
            )
        ):
            return True

    return any(
        item.get(key)
        for key in (
            "url",
            "vcs",
            "git",
            "directory",
            "path",
            "editable",
            "direct_url",
        )
    )


def _parse_lock_entries(
    entries: Any,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    if isinstance(entries, dict):
        entries = list(entries.values())

    if not isinstance(entries, list):
        raise ValueError(
            "Lockfile package entries must be an array or object"
        )

    for item in entries:
        if not isinstance(item, dict):
            _skip(
                skipped,
                path,
                "unknown",
                "Lockfile package entry is malformed.",
            )
            continue

        name = item.get("name")
        version = item.get("version")

        if not name:
            _skip(
                skipped,
                path,
                "unknown",
                "Lockfile entry is missing its package name.",
            )
            continue

        if _is_non_registry_source(item):
            _skip(
                skipped,
                path,
                str(name),
                "Non-registry dependency source is not queried as a PyPI package.",
            )
            continue

        match = _EXACT_VERSION.match(str(version or ""))

        if not match:
            _skip(
                skipped,
                path,
                str(name),
                "Lockfile entry has no valid exact version.",
            )
            continue

        packages.append(
            _record(str(name), match.group(1))
        )


def _parse_toml_lock_packages(
    content: str,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    data = tomllib.loads(content)

    if not isinstance(data, dict):
        raise ValueError("Lockfile root must be a TOML table")

    basename = (
        path.replace("\\", "/")
        .rsplit("/", 1)[-1]
        .lower()
    )

    if basename.startswith("pylock.") or basename == "pylock.toml":
        entries = data.get("packages", [])
    else:
        # Poetry and uv lockfiles use [[package]].
        entries = data.get("package", [])

    _parse_lock_entries(
        entries,
        path,
        packages,
        skipped,
    )


def _parse_pdm_lock(
    content: str,
    path: str,
    packages: list,
    skipped: list,
) -> None:
    """Parse JSON- or TOML-formatted PDM lockfiles."""

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        data = tomllib.loads(content)

    if not isinstance(data, dict):
        raise ValueError(
            "PDM lockfile root must be a JSON object or TOML table"
        )

    entries = data.get("packages")

    if entries is None:
        entries = data.get("package", [])

    _parse_lock_entries(
        entries,
        path,
        packages,
        skipped,
    )


def parse_dependency_manifests(
    files: list[dict[str, Any]],
) -> dict[str, list]:
    """Parse supported dependency manifests retrieved from GitHub.

    Supported:
      - requirements.txt
      - pyproject.toml
      - Pipfile.lock
      - poetry.lock
      - uv.lock
      - pdm.lock
      - pylock.toml and named pylock.*.toml files

    Lockfiles contribute resolved versions. Only exact versions from
    registry-resolved dependencies are sent to OSV. Unsupported, unpinned,
    and non-registry entries are reported as skipped.
    """

    if not isinstance(files, list):
        raise ValueError(
            "Retrieved manifest files must be provided as a list"
        )

    packages: list[dict] = []
    skipped: list[dict] = []
    manifests: list[str] = []

    for item in files:
        if not isinstance(item, dict):
            continue

        path = str(item.get("path", ""))

        basename = (
            path.replace("\\", "/")
            .rsplit("/", 1)[-1]
            .lower()
        )

        content = str(item.get("content", ""))

        is_pylock = (
            basename == "pylock.toml"
            or (
                basename.startswith("pylock.")
                and basename.endswith(".toml")
            )
        )

        if not is_supported_manifest(path):
            continue

        manifests.append(path)

        try:
            if basename == "requirements.txt":
                _parse_requirements(
                    content, path, packages, skipped
                )

            elif basename == "pyproject.toml":
                _parse_pyproject(
                    content, path, packages, skipped
                )

            elif basename == "pipfile.lock":
                _parse_pipfile_lock(
                    content, path, packages, skipped
                )

            elif basename == "pdm.lock":
                _parse_pdm_lock(
                    content, path, packages, skipped
                )

            elif basename in {"poetry.lock", "uv.lock"} or is_pylock:
                _parse_toml_lock_packages(
                    content, path, packages, skipped
                )

        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Could not parse dependency manifest '{path}': "
                f"{type(exc).__name__}."
            ) from None

    # De-duplicate identical ecosystem/name/version tuples across manifests.
    unique: dict[tuple[str, str, str], dict] = {}

    for package in packages:
        key = (
            package["ecosystem"],
            package["normalized_name"],
            package["version"],
        )

        unique.setdefault(key, package)

    resolved_names = {
        package["normalized_name"]
        for package in unique.values()
        if package.get("normalized_name")
    }

    # A declaration without an exact pin is not an additional unresolved
    # dependency when a retrieved lockfile (or another supported manifest)
    # supplies an exact registry version for the same normalized name. Keep
    # non-registry and malformed lockfile entries skipped: a matching name
    # alone must not make those sources look successfully resolved.
    unresolved = []

    for entry in skipped:
        dependency = str(entry.get("dependency", "")).strip()
        normalized = _normalise_name(dependency) if dependency else ""
        reason = str(entry.get("reason", "")).lower()
        is_unpinned_declaration = any(
            marker in reason
            for marker in (
                "not pinned",
                "not one exact",
                "no exact == version pin",
                "constraint is not one exact",
            )
        )

        if is_unpinned_declaration and normalized in resolved_names:
            continue

        unresolved.append(entry)

    return {
        "manifests": list(dict.fromkeys(manifests)),
        "packages": list(unique.values()),
        "skipped": unresolved,
    }
