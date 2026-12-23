"""Read-only, sanitized alert records for the HoneyLite+ investigation view."""
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from collections.abc import Mapping

CATEGORIES = {9001001: 'SQLI', 9001002: 'XSS', 9001003: 'TRAVERSAL'}
TITLES = {'SQLI': 'SQL Injection', 'XSS': 'Cross-Site Scripting (XSS)',
          'TRAVERSAL': 'Path Traversal'}


def safe_ip(value):
    try:
        return str(ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def safe_time(value):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return stamp.astimezone(timezone.utc).isoformat(timespec='microseconds') if stamp.tzinfo else None
    except (ValueError, OverflowError):
        return None


def safe_numeric_id(value):
    if type(value) is int:
        return str(value) if 0 <= value < 2**64 else None
    if isinstance(value, str) and 1 <= len(value) <= 20 and value.isascii() and value.isdigit():
        return value if int(value) < 2**64 else None
    return None


@dataclass(frozen=True)
class IncidentRecord:
    category: str
    sid: int
    observed_at_utc: str | None
    observed_source: str | None
    observed_destination: str | None
    flow_id: str | None
    tx_id: str | None
    scope: str
    provenance: str = 'Desktop IDS snapshot / Alerts API'
    client_ip: str | None = None
    request_id: str | None = None
    association: str = 'NOT_VERIFIED'
    impact: str = 'NOT_VERIFIED'


def normalize_alert(record, scope):
    if scope not in ('SESSION', 'HISTORY') or not isinstance(record, Mapping):
        return None
    alert = record.get('alert')
    if not isinstance(alert, Mapping):
        return None
    sid = safe_numeric_id(alert.get('sid'))
    sid = int(sid) if sid is not None else None
    if sid not in CATEGORIES:
        return None
    return IncidentRecord(CATEGORIES[sid], sid, safe_time(alert.get('timestamp')),
                          safe_ip(alert.get('src')), safe_ip(alert.get('dst')),
                          safe_numeric_id(alert.get('flow_id')), safe_numeric_id(alert.get('tx_id')), scope)


@dataclass(frozen=True)
class AlertSnapshot:
    records: tuple
    available: int
    truncated: bool
    scope: str
    freshness: str
    last_poll_utc: str | None
    rejected: int


def snapshot_alerts(owner, category, scope, limit=1000):
    if category not in TITLES or scope not in ('SESSION', 'HISTORY') or not 1 <= limit <= 1000:
        raise ValueError('Invalid snapshot selection')
    # Call only on the Tk main thread. No I/O, network or source mutations.
    source = owner.session_alerts if scope == 'SESSION' else owner.historical_alerts
    rows = []
    rejected = 0
    available = 0
    from itertools import islice
    for record in islice(reversed(source), 5000):
        item = normalize_alert(record, scope)
        if item is None:
            rejected += 1
        elif item.category == category:
            available += 1
            if len(rows) < limit:
                rows.append(item)
    last = getattr(owner, 'https_last_poll', None)
    last = safe_time(last.isoformat()) if isinstance(last, datetime) else None
    if last is None:
        freshness = 'UNAVAILABLE'
    else:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
        freshness = 'RECENT' if getattr(owner, 'https_connected', False) and 0 <= age <= 30 else 'STALE'
    return AlertSnapshot(tuple(rows), available, available > limit or len(source)>5000, scope, freshness, last, rejected)
