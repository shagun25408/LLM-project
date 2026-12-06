"""Defensive normalizers for Suricata EVE JSON and Zeek JSON events."""

from datetime import datetime, timezone
from typing import Any


def _severity_from_suricata(value: Any) -> str:
    try:
        numeric_value = int(value)
    except (TypeError, ValueError):
        return "MEDIUM"
    return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}.get(
        numeric_value, "LOW"
    )


def normalize_suricata_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    alert = raw_event.get("alert") or {}
    return {
        "source": "suricata",
        "event_type": alert.get("signature") or raw_event.get("event_type") or "Suricata event",
        "source_ip": raw_event.get("src_ip") or "unknown",
        "destination_ip": raw_event.get("dest_ip") or "unknown",
        "target_service": raw_event.get("app_proto") or raw_event.get("proto", "Unknown service"),
        "severity": _severity_from_suricata(alert.get("severity")),
        "confidence": 0.9 if alert else 0.6,
        "occurred_at": raw_event.get("timestamp"),
        "metadata": {
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "flow_id": raw_event.get("flow_id"),
            "proto": raw_event.get("proto"),
        },
    }


def normalize_zeek_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    return {
        "source": "zeek",
        "event_type": raw_event.get("note") or raw_event.get("event_type") or "Zeek event",
        "source_ip": raw_event.get("id.orig_h") or raw_event.get("source_ip") or "unknown",
        "destination_ip": raw_event.get("id.resp_h") or raw_event.get("destination_ip") or "unknown",
        "target_service": raw_event.get("service") or "Unknown service",
        "severity": raw_event.get("severity", "MEDIUM").upper(),
        "confidence": float(raw_event.get("confidence", 0.7)),
        "occurred_at": raw_event.get("ts"),
        "metadata": {
            "uid": raw_event.get("uid"),
            "proto": raw_event.get("proto"),
            "conn_state": raw_event.get("conn_state"),
            "notice": raw_event.get("note"),
        },
    }


def parse_event_time(value: str | datetime | None) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)
