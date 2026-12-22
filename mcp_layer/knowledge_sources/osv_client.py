
"""Small OSV API client for querying exact dependency versions."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

OSV_BASE_URL = "https://api.osv.dev/v1"
MAX_RESULT_PAGES = 20


class OSVClientError(RuntimeError):
    """Raised when OSV requests or responses cannot be trusted."""


class OSVClient:
    def __init__(
        self,
        session: requests.Session | None = None,
        timeout: int = 20,
    ):
        self.session = session or requests.Session()
        self.timeout = timeout

    def _post(self, endpoint: str, payload: dict) -> dict:
        try:
            response = self.session.post(
                f"{OSV_BASE_URL}/{endpoint}",
                json=payload,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json()

            if not isinstance(data, dict):
                raise OSVClientError(
                    "OSV returned an unexpected response format."
                )

            return data

        except requests.RequestException as exc:
            raise OSVClientError(
                f"OSV API request failed ({type(exc).__name__})."
            ) from None
        except ValueError:
            raise OSVClientError("OSV returned invalid JSON.") from None

    def _get_vulnerability(self, vulnerability_id: str) -> dict:
        try:
            response = self.session.get(
                f"{OSV_BASE_URL}/vulns/{vulnerability_id}",
                headers={"Accept": "application/json"},
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json()

            if not isinstance(data, dict):
                return {
                    "id": vulnerability_id,
                    "details_unavailable": True,
                }

            return data

        except requests.RequestException:
            return {
                "id": vulnerability_id,
                "details_unavailable": True,
            }
        except ValueError:
            return {
                "id": vulnerability_id,
                "details_unavailable": True,
            }

    def scan(self, packages: list[dict[str, str]]) -> dict[str, Any]:
        findings: list[dict] = []
        checked = 0
        batch_size = 100

        for offset in range(0, len(packages), batch_size):
            batch = packages[offset:offset + batch_size]
            queries = []

            for item in batch:
                if not isinstance(item, dict):
                    raise OSVClientError(
                        "A dependency entry has an unexpected format."
                    )

                name = item.get("name")
                version = item.get("version")
                ecosystem = item.get("ecosystem")

                if not all(
                    isinstance(value, str) and value.strip()
                    for value in (name, version, ecosystem)
                ):
                    raise OSVClientError(
                        "A dependency is missing its name, version, "
                        "or ecosystem."
                    )

                queries.append({
                    "package": {
                        "name": name,
                        "ecosystem": ecosystem,
                    },
                    "version": version,
                })

            batch_ids: list[set[str]] = [
                set() for _ in batch
            ]

            pending = list(enumerate(queries))
            seen_page_tokens: list[set[str]] = [
                set() for _ in batch
            ]

            for _page in range(MAX_RESULT_PAGES):
                response = self._post(
                    "querybatch",
                    {
                        "queries": [
                            query for _, query in pending
                        ]
                    },
                )

                results = response.get("results")

                if (
                    not isinstance(results, list)
                    or len(results) != len(pending)
                ):
                    raise OSVClientError(
                        "OSV returned a batch response that did not "
                        "match the submitted packages."
                    )

                following = []

                for (index, query), result in zip(pending, results):
                    if not isinstance(result, dict):
                        raise OSVClientError(
                            "OSV returned a malformed individual "
                            "query result."
                        )

                    vulns = result.get("vulns", [])

                    if vulns is None:
                        vulns = []

                    if not isinstance(vulns, list):
                        raise OSVClientError(
                            "OSV returned an invalid vulnerability list."
                        )

                    for vulnerability in vulns:
                        if not isinstance(vulnerability, dict):
                            raise OSVClientError(
                                "OSV returned a malformed vulnerability "
                                "entry."
                            )

                        vulnerability_id = vulnerability.get("id")

                        if (
                            not isinstance(vulnerability_id, str)
                            or not vulnerability_id.strip()
                        ):
                            raise OSVClientError(
                                "OSV returned a vulnerability without "
                                "a valid ID."
                            )

                        batch_ids[index].add(
                            vulnerability_id.strip()
                        )

                    token = result.get("next_page_token")

                    if token is not None:
                        if (
                            not isinstance(token, str)
                            or not token.strip()
                        ):
                            raise OSVClientError(
                                "OSV returned an invalid pagination token."
                            )

                        token = token.strip()

                        if token in seen_page_tokens[index]:
                            raise OSVClientError(
                                "OSV repeated a pagination token; "
                                "the scan would be incomplete."
                            )

                        seen_page_tokens[index].add(token)

                        following.append((
                            index,
                            {
                                **query,
                                "page_token": token,
                            },
                        ))

                pending = following

                if not pending:
                    break

            else:
                raise OSVClientError(
                    "OSV result pagination did not finish; "
                    "the scan would be incomplete."
                )

            for package, ids in zip(batch, batch_ids):
                checked += 1

                for vulnerability_id in sorted(ids):
                    advisory = self._get_vulnerability(
                        vulnerability_id
                    )

                    findings.append({
                        "package": package["name"],
                        "version": package["version"],
                        "ecosystem": package["ecosystem"],
                        "advisory": advisory,
                    })

        return {
            "checked": checked,
            "vulnerabilities_found": len(findings),
            "findings": findings,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "source": OSV_BASE_URL,
        }
