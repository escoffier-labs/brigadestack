"""Explicit master roster publication and enrolled retrieval."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import fleet_client, fleet_master_roster as roster

# V1 roster values are ASCII. Allow space for the response envelope.
_WIRE_LIMIT = roster.MAX_DOCUMENT_BYTES + 65536
_TIMEOUT = fleet_client.REPORT_TIMEOUT_SECONDS
# A revision conflict body is a short JSON object; read no more than this.
_CONFLICT_LIMIT = 4096
_HTTP_REFUSALS = {
    401: "authorization-refused",
    403: "authorization-refused",
    404: "unpublished",
    502: "hub-unavailable",
    503: "hub-unavailable",
    504: "hub-unavailable",
}


@dataclass(frozen=True)
class FetchResult:
    source: str
    reason: str
    roster: dict[str, Any] | None = None


class _RevisionConflict(Exception):
    """HTTP 409 from a publication, with the Hub's current revision when it was valid."""

    def __init__(self, current_revision: int | None) -> None:
        super().__init__("master roster revision conflict")
        self.current_revision = current_revision


class _RosterRedirectHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_ROSTER_OPENER = urllib.request.build_opener(_RosterRedirectHandler(), urllib.request.ProxyHandler({}))


def _hub_url(hub: str) -> str:
    parsed = urllib.parse.urlsplit(hub)
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in hub
        or "#" in hub
        or any(ord(char) <= 32 or ord(char) == 127 for char in hub)
    ):
        raise ValueError("invalid fleet hub URL")
    # Accessing port also rejects a malformed configured port.
    port = parsed.port
    fleet_client._require_encrypted_or_loopback_hub(hub)
    host = parsed.hostname
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != {"http": 80, "https": 443}[parsed.scheme]:
        authority += f":{port}"
    return urllib.parse.urlunsplit((parsed.scheme, authority, parsed.path.rstrip("/"), "", ""))


def _conflict_revision(exc: urllib.error.HTTPError) -> int | None:
    """Read a bounded 409 body and return its ``current_revision`` only when it is valid."""
    try:
        raw = exc.read(_CONFLICT_LIMIT + 1)
        if not isinstance(raw, bytes) or len(raw) > _CONFLICT_LIMIT:
            return None
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=roster._object_without_duplicate_keys)
    except (AttributeError, OSError, ValueError, RecursionError, http.client.HTTPException):
        return None
    finally:
        exc.close()
    revision = value.get("current_revision") if isinstance(value, dict) else None
    if type(revision) is not int or not 0 <= revision <= roster.MAX_REVISION:
        return None
    return revision


def _encode(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _exchange(
    hub: str, token: str, *, node_id: str | None = None, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}"}
    if node_id is not None:
        headers[roster.NODE_HEADER] = node_id
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        hub + roster.HUB_PATH, headers=headers, data=_encode(body) if body is not None else None
    )

    def get() -> dict[str, Any]:
        try:
            opened = _ROSTER_OPENER.open(req, timeout=_TIMEOUT)
        except urllib.error.HTTPError as exc:
            # Read the conflict body inside the deadline, then close it.
            if exc.code == 409 and body is not None:
                raise _RevisionConflict(_conflict_revision(exc)) from None
            raise
        with opened as response:
            if response.status != 200 or response.geturl() != req.full_url:
                raise ValueError("unexpected master roster response")
            raw = response.read(_WIRE_LIMIT + 1)
        if len(raw) > _WIRE_LIMIT:
            raise ValueError("oversized master roster response")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=roster._object_without_duplicate_keys)
        if not isinstance(value, dict):
            raise ValueError("invalid master roster response")
        return value

    return fleet_client._run_with_deadline(get, timeout=_TIMEOUT)


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or len(value) > 32:
        raise ValueError("invalid master roster timestamp")
    stamp = datetime.fromisoformat(value[:-1] + "+00:00")
    if stamp.tzinfo != timezone.utc:
        raise ValueError("invalid master roster timestamp")
    return stamp


def _validate_metadata(value: dict[str, Any], parsed: dict[str, Any]) -> None:
    if (
        type(value.get("revision")) is not int
        or value["revision"] != parsed["revision"]
        or value.get("sha256") != parsed["sha256"]
        or value.get("published_by") != "admin"
    ):
        raise ValueError("invalid master roster metadata")
    _timestamp(value.get("published_at"))


def publish(hub: str, admin_token: str, parsed: dict[str, Any], expected_revision: int) -> dict[str, Any]:
    """Send one CAS request and return only validated publication metadata."""
    if not admin_token:
        raise fleet_client.FleetClientError("a fleet admin credential is required")
    # URL problems are local configuration errors: no request was attempted.
    try:
        hub = _hub_url(hub)
    except fleet_client.FleetClientError as exc:
        raise fleet_client.FleetClientError(f"master roster publication not sent: {exc}") from None
    except ValueError:
        raise fleet_client.FleetClientError("master roster publication not sent: invalid fleet hub URL") from None
    try:
        body = {"expected_revision": expected_revision, "document": roster.canonical_document(parsed)}
        value = _exchange(hub, admin_token, body=body)
        if set(value) != {"revision", "sha256", "published_by", "published_at"}:
            raise ValueError("invalid master roster metadata")
        _validate_metadata(value, parsed)
        return value
    except _RevisionConflict as exc:
        message = "master roster publication refused (HTTP 409)"
        if exc.current_revision is not None:
            current = exc.current_revision
            message += f": the Hub is at revision {current}; publish with --expect-revision {current}"
            message += f" and a document revision above {current}"
        raise fleet_client.FleetClientError(message) from None
    except urllib.error.HTTPError as exc:
        exc.close()
        raise fleet_client.FleetClientError(f"master roster publication refused (HTTP {exc.code})") from None
    except (OSError, ValueError, RecursionError, http.client.HTTPException, fleet_client.FleetClientError):
        raise fleet_client.FleetClientError("master roster publication could not be confirmed") from None


def _validate_read(value: dict[str, Any], node_id: str) -> None:
    if set(value) != {"node_id", "document", "revision", "sha256", "published_by", "published_at"}:
        raise ValueError("invalid master roster response fields")
    if value["node_id"] != node_id or not isinstance(value["document"], dict):
        raise ValueError("invalid master roster audience or document")
    _validate_metadata(value, roster.parse(value["document"]))


def fetch(hub: str, node_id: str, node_token: str) -> FetchResult:
    """Return the currently authenticated Hub revision from a live request."""
    if not node_token or not node_id or node_id == "unknown":
        return FetchResult("local", "enrollment-required")
    try:
        hub = _hub_url(hub)
    except (ValueError, fleet_client.FleetClientError):
        return FetchResult("local", "invalid-hub")
    try:
        value = _exchange(hub, node_token, node_id=node_id)
        _validate_read(value, node_id)
    except urllib.error.HTTPError as exc:
        exc.close()
        return FetchResult("local", _HTTP_REFUSALS.get(exc.code, "hub-refused"))
    except (ValueError, RecursionError, http.client.HTTPException):
        return FetchResult("local", "invalid-response")
    except OSError:
        return FetchResult("local", "hub-unavailable")
    return FetchResult("hub", "fetched", value)
