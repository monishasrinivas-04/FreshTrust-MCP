"""Small OSV API client for querying exact dependency versions."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

OSV_BASE_URL = "https://api.osv.dev/v1"
MAX_RESULT_PAGES = 20


class OSVClientError(RuntimeError):
    pass


class OSVClient:
    def __init__(self, session: requests.Session | None = None, timeout: int = 20):
        self.session = session or requests.Session()
        self.timeout = timeout

    def _post(self, endpoint: str, payload: dict) -> dict:
        try:
            response = self.session.post(
                f"{OSV_BASE_URL}/{endpoint}",
                json=payload,
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise OSVClientError("OSV returned an unexpected response format.")
            return data
        except requests.RequestException as exc:
            raise OSVClientError(f"OSV API request failed ({type(exc).__name__}).") from None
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
            return data if isinstance(data, dict) else {"id": vulnerability_id}
        except requests.RequestException:
            # Keep the query result visible even if advisory hydration is unavailable.
            return {"id": vulnerability_id, "details_unavailable": True}
        except ValueError:
            return {"id": vulnerability_id, "details_unavailable": True}

    def scan(self, packages: list[dict[str, str]]) -> dict[str, Any]:
        findings: list[dict] = []
        checked = 0
        batch_size = 100

        for offset in range(0, len(packages), batch_size):
            batch = packages[offset:offset + batch_size]
            queries = [
                {"package": {"name": item["name"], "ecosystem": item["ecosystem"]}, "version": item["version"]}
                for item in batch
            ]
            batch_ids: list[set] = [set() for _ in batch]
            pending = list(enumerate(queries))

            # OSV paginates large results; only the queries with a token repeat.
            for _page in range(MAX_RESULT_PAGES):
                response = self._post("querybatch", {"queries": [query for _, query in pending]})
                results = response.get("results", [])
                if not isinstance(results, list) or len(results) != len(pending):
                    raise OSVClientError("OSV returned a batch response that did not match the submitted packages.")

                following = []
                for (index, query), result in zip(pending, results):
                    batch_ids[index].update(
                        item.get("id") for item in (result.get("vulns", []) or [])
                        if isinstance(item, dict) and item.get("id")
                    )
                    token = result.get("next_page_token")
                    if token:
                        following.append((index, {**query, "page_token": token}))
                pending = following
                if not pending:
                    break
            else:
                raise OSVClientError("OSV result pagination did not finish; the scan would be incomplete.")

            for package, ids in zip(batch, batch_ids):
                checked += 1
                for vulnerability_id in sorted(ids):
                    advisory = self._get_vulnerability(vulnerability_id)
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
