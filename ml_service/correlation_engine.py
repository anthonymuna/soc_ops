"""Correlation pass over recent NGAO alert documents.

Groups alerts that share a source IP inside a time window and emits a
campaign-style summary. This sits on top of Sigma and the ML detector.
The latest dense window is kept when an IP has a longer history.
"""
from collections import defaultdict
from datetime import datetime

WINDOW_SECONDS = 3600
MIN_EVENTS = 3


def _ts(alert):
    raw = alert.get("ml_detected_at") or alert.get("@timestamp") or ""
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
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

        best = None
        left = 0
        for right in range(len(stamped)):
            while (stamped[right][0] - stamped[left][0]).total_seconds() > window_seconds:
                left += 1
            cluster = stamped[left:right + 1]
            if len(cluster) >= min_events and (best is None or len(cluster) >= len(best)):
                best = cluster
        if not best:
            continue

        start, end = best[0][0], best[-1][0]
        techniques = []
        sites = set()
        for _, alert in best:
            raw = alert.get("mitre_techniques") or alert.get("mitre_technique") or []
            if isinstance(raw, str):
                raw = [raw]
            techniques.extend(t for t in raw if t)
            site = alert.get("site_id")
            if site:
                sites.add(str(site))
        campaigns.append({
            "src_ip": ip,
            "event_count": len(best),
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),
            "techniques": sorted(set(techniques)),
            "sites": sorted(sites),
            "confidence": min(0.95, round(0.4 + 0.1 * len(best), 2)),
        })
    campaigns.sort(key=lambda c: c["event_count"], reverse=True)
    return campaigns
