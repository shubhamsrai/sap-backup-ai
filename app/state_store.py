# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tier-1 Strongly Consistent Operational State Store backed by Cloud Firestore REST API v1.

Provides sub-50ms strongly consistent reads and atomic writes across all Cloud Run
replicas and Vertex AI Agent Runtime without adding any extra Python dependencies.
Automatically degrades gracefully (returns None / False) under pytest or in customer
projects where Firestore is not yet enabled, preserving Cloud Logging fallback.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

logger = logging.getLogger("sap_backup_state_store")

_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# Cache projects where Firestore returned 403/404 so we don't repeatedly pay timeout overhead.
_UNAVAILABLE_PROJECTS: set[str] = set()


def is_firestore_enabled(gcp_project_id: str) -> bool:
    """Return True when Firestore state store should be queried for gcp_project_id."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    if os.environ.get("SAP_BACKUP_DISABLE_FIRESTORE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        return False
    proj = str(gcp_project_id or "").strip()
    if not proj or not _PROJECT_ID_RE.match(proj):
        return False
    return proj not in _UNAVAILABLE_PROJECTS


def _to_fs_value(val: Any) -> dict[str, Any]:
    if val is None:
        return {"nullValue": None}
    if isinstance(val, bool):
        return {"booleanValue": val}
    if isinstance(val, int):
        return {"integerValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, str):
        return {"stringValue": val}
    if isinstance(val, (list, tuple)):
        return {"arrayValue": {"values": [_to_fs_value(v) for v in val]}}
    if isinstance(val, dict):
        return {
            "mapValue": {
                "fields": {str(k): _to_fs_value(v) for k, v in val.items()}
            }
        }
    return {"stringValue": str(val)}


def _from_fs_value(raw: dict[str, Any]) -> Any:
    if not isinstance(raw, dict):
        return None
    if "nullValue" in raw:
        return None
    if "booleanValue" in raw:
        return bool(raw["booleanValue"])
    if "integerValue" in raw:
        try:
            return int(raw["integerValue"])
        except (TypeError, ValueError):
            return 0
    if "doubleValue" in raw:
        try:
            return float(raw["doubleValue"])
        except (TypeError, ValueError):
            return 0.0
    if "stringValue" in raw:
        return str(raw["stringValue"])
    if "timestampValue" in raw:
        return str(raw["timestampValue"])
    if "arrayValue" in raw:
        vals = (raw["arrayValue"] or {}).get("values") or []
        return [_from_fs_value(v) for v in vals]
    if "mapValue" in raw:
        fields = (raw["mapValue"] or {}).get("fields") or {}
        return {str(k): _from_fs_value(v) for k, v in fields.items()}
    return None


def _doc_to_dict(doc: dict[str, Any]) -> dict[str, Any]:
    fields = doc.get("fields") or {}
    if not isinstance(fields, dict):
        return {}
    return {str(k): _from_fs_value(v) for k, v in fields.items()}


def _base_docs_url(gcp_project_id: str) -> str:
    return (
        f"https://firestore.googleapis.com/v1/projects/{gcp_project_id}"
        "/databases/(default)/documents"
    )


def _validate_segments(collection: str, doc_id: str = "") -> bool:
    if not _SAFE_SEGMENT_RE.match(collection):
        return False
    if doc_id and not _SAFE_SEGMENT_RE.match(doc_id):
        return False
    return True


def firestore_get_doc(
    gcp_project_id: str, collection: str, doc_id: str, *, timeout_s: int = 4
) -> dict[str, Any] | None:
    """Strongly consistent single-document read from Cloud Firestore."""
    proj = str(gcp_project_id or "").strip()
    if not is_firestore_enabled(proj) or not _validate_segments(collection, doc_id):
        return None
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        url = f"{_base_docs_url(proj)}/{collection}/{doc_id}"
        resp = session.get(url, timeout=timeout_s)
        if resp.status_code == 200:
            return _doc_to_dict(resp.json())
        if resp.status_code == 404:
            if "database (default) does not exist" in resp.text.lower():
                _UNAVAILABLE_PROJECTS.add(proj)
            return None
        if resp.status_code in {403, 400}:
            if "has not been used" in resp.text or "disabled" in resp.text.lower():
                _UNAVAILABLE_PROJECTS.add(proj)
            return None
    except Exception as exc:
        logger.debug("Firestore get_doc skipped (%s): %s", collection, type(exc).__name__)
    return None


def firestore_set_doc(
    gcp_project_id: str,
    collection: str,
    doc_id: str,
    payload: dict[str, Any],
    *,
    timeout_s: int = 5,
) -> bool:
    """Strongly consistent upsert of a single document in Cloud Firestore."""
    proj = str(gcp_project_id or "").strip()
    if not is_firestore_enabled(proj) or not _validate_segments(collection, doc_id):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        url = f"{_base_docs_url(proj)}/{collection}/{doc_id}"
        body = {"fields": {str(k): _to_fs_value(v) for k, v in payload.items()}}
        resp = session.patch(url, json=body, timeout=timeout_s)
        if resp.status_code == 200:
            return True
        if resp.status_code in {403, 404} and (
            "does not exist" in resp.text.lower()
            or "has not been used" in resp.text
        ):
            _UNAVAILABLE_PROJECTS.add(proj)
    except Exception as exc:
        logger.debug("Firestore set_doc skipped (%s): %s", collection, type(exc).__name__)
    return False


def firestore_delete_doc(
    gcp_project_id: str, collection: str, doc_id: str, *, timeout_s: int = 5
) -> bool:
    """Strongly consistent deletion of a single document in Cloud Firestore."""
    proj = str(gcp_project_id or "").strip()
    if not is_firestore_enabled(proj) or not _validate_segments(collection, doc_id):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        url = f"{_base_docs_url(proj)}/{collection}/{doc_id}"
        resp = session.delete(url, timeout=timeout_s)
        return resp.status_code in {200, 404}
    except Exception as exc:
        logger.debug(
            "Firestore delete_doc skipped (%s): %s", collection, type(exc).__name__
        )
    return False


def firestore_list_docs(
    gcp_project_id: str,
    collection: str,
    *,
    page_size: int = 100,
    timeout_s: int = 5,
) -> list[dict[str, Any]] | None:
    """Strongly consistent collection list from Cloud Firestore. Returns None if unavailable."""
    proj = str(gcp_project_id or "").strip()
    if not is_firestore_enabled(proj) or not _validate_segments(collection):
        return None
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        url = f"{_base_docs_url(proj)}/{collection}"
        resp = session.get(url, params={"pageSize": str(page_size)}, timeout=timeout_s)
        if resp.status_code == 200:
            docs = resp.json().get("documents") or []
            return [_doc_to_dict(d) for d in docs if isinstance(d, dict)]
        if resp.status_code in {403, 404} and (
            "does not exist" in resp.text.lower()
            or "has not been used" in resp.text
        ):
            _UNAVAILABLE_PROJECTS.add(proj)
            return None
    except Exception as exc:
        logger.debug(
            "Firestore list_docs skipped (%s): %s", collection, type(exc).__name__
        )
    return None
