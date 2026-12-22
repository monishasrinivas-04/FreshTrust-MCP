
"""Prepare compact, provenance-preserving, redacted context for the LLM."""

from pathlib import PurePosixPath

from security.redaction import redact


SENSITIVE_PARTS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".cache",
    "secrets",
    "credentials",
}

SENSITIVE_SUFFIXES = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
}


def _sensitive_path(path):
    """Return True when a path should never enter model context."""
    p = PurePosixPath(str(path).replace("\\", "/"))
    parts = {part.lower() for part in p.parts}
    name = p.name.lower()

    return (
        bool(parts.intersection(SENSITIVE_PARTS))
        or name.startswith(".env")
        or name in {
            "id_rsa",
            "id_ed25519",
            "credentials",
            "secrets",
            "token",
        }
        or p.suffix.lower() in SENSITIVE_SUFFIXES
    )


def refine_context(chunks, max_chars=9000):
    """
    Keep ranked evidence in order while enforcing a strict character budget.

    Each included block retains its source marker. Oversized blocks may be
    shortened, but their provenance header is never removed.

    Sensitive paths are excluded and text is redacted before inclusion.
    """
    try:
        max_chars = max(0, int(max_chars))
    except (TypeError, ValueError):
        max_chars = 9000

    if max_chars == 0:
        return ""

    seen = set()
    parts = []
    used = 0

    for chunk in chunks or []:
        path = str(chunk.get("path", "")).strip()

        if not path or _sensitive_path(path):
            continue

        start_line = chunk.get("start_line")
        end_line = chunk.get("end_line")

        key = (path, start_line, end_line)

        if key in seen:
            continue

        seen.add(key)

        safe_text = redact(str(chunk.get("text", ""))).strip()

        if not safe_text:
            continue

        header = (
            f"[SOURCE: {path}:"
            f"{start_line if start_line is not None else '?'}-"
            f"{end_line if end_line is not None else '?'}]"
        )

        block = f"{header}\n{safe_text}"
        separator = "\n\n" if parts else ""
        remaining = max_chars - used - len(separator)

        if remaining <= 0:
            break

        if len(block) > remaining:
            truncation_marker = "\n[excerpt truncated]"
            room = remaining - len(header) - len(truncation_marker)

            # Do not include an incomplete or misleading source block.
            if room < 300:
                break

            body = safe_text[:room].rstrip()

            if not body:
                break

            block = f"{header}\n{body}{truncation_marker}"

        # Defensive check: the final output must never exceed max_chars.
        if len(block) > remaining:
            break

        parts.append(block)
        used += len(separator) + len(block)

        if used >= max_chars:
            break

    return "\n\n".join(parts)
