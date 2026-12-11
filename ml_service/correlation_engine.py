"""Correlation pass over recent NGAO alert documents.

Groups alerts that share a source IP inside a time window and emits a
campaign-style summary. This sits on top of Sigma and the ML detector.
"""
from collections import defaultdict
from datetime import datetime

WINDOW_SECONDS = 3600
MIN_EVENTS = 3


def _ts(alert):
    raw = alert.get("ml_detected_at") or alert.get("@timestamp") or ""
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def correlate(alerts, window_seconds=WINDOW_SECONDS, min_events=MIN_EVENTS):
    buckets = defaultdict(list)
    for alert in alerts:
        ip = alert.get("src_ip")
        if ip:
            buckets[ip].append(alert)

    campaigns = []
    for ip, items in buckets.items():
        stamped = []
        for alert in items:
            ts = _ts(alert)
            if ts:
                stamped.append((ts, alert))
        stamped.sort(key=lambda pair: pair[0])
        if len(stamped) < min_events:
            continue
        start, end = stamped[0][0], stamped[-1][0]
        if (end - start).total_seconds() > window_seconds:
            continue
        techniques = []
        sites = set()
        for _, alert in stamped:
            raw = alert.get("mitre_techniques") or alert.get("mitre_technique") or []
            if isinstance(raw, str):
                raw = [raw]
            techniques.extend(t for t in raw if t)
            if alert.get("site_id"):
                sites.add(alert["site_id"])
        campaigns.append({
            "src_ip": ip,
            "event_count": len(stamped),
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),
            "techniques": sorted(set(techniques)),
            "sites": sorted(sites),
            "confidence": min(0.95, 0.4 + 0.1 * len(stamped)),
        })
    campaigns.sort(key=lambda c: c["event_count"], reverse=True)
    return campaigns
