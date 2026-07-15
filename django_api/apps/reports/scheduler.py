import logging
import fcntl

import httpx
import pytz
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from django.conf import settings
from django.core.mail import EmailMultiAlternatives

from .models import ReportRecipient, ScheduledReportLog, Site

logger = logging.getLogger("ngao.reports.scheduler")
EAT = pytz.timezone("Africa/Nairobi")
QUALIFYING_WINDOW_HOURS = 6

_scheduler = None
_scheduler_lock = None


def _recipient_queryset(window: str, site: Site | None = None):
    field = "receives_2pm" if window == "2pm" else "receives_8pm"
    if site is not None:
        return ReportRecipient.objects.filter(is_active=True, scope_type="site", site=site, **{field: True})
    return ReportRecipient.objects.filter(is_active=True, scope_type="org_wide", **{field: True})


def _fetch_incidents() -> list[dict]:
    url = f"{settings.ML_SERVICE_URL.rstrip('/')}/reports/moran-csoc/incidents"
    with httpx.Client(timeout=30.0) as client:
        response = client.get(url, params={"hours": QUALIFYING_WINDOW_HOURS})
        response.raise_for_status()
        return response.json().get("alerts", [])


def _render_report(window: str, incidents: list[dict], reporting_analyst: str) -> dict:
    url = f"{settings.ML_SERVICE_URL.rstrip('/')}/reports/moran-csoc/render"
    payload = {
        "window": window,
        "reporting_analyst": reporting_analyst,
        "alerts": incidents,
    }
    with httpx.Client(timeout=120.0) as client:
        response = client.post(url, json=payload)
        response.raise_for_status()
        return response.json()


def _filter_incidents_for_site(incidents: list[dict], site: Site) -> list[dict]:
    from apps.alerts.models import Asset

    hostnames = set(
        Asset.objects.filter(site=site, is_active=True).values_list("hostname", flat=True)
    )
    filtered = []
    for incident in incidents:
        agent_name = incident.get("agent_name")
        src_ip = incident.get("src_ip") or ""
        dst_ip = incident.get("dst_ip") or ""
        if agent_name in hostnames or site.matches_ip(src_ip) or site.matches_ip(dst_ip):
            filtered.append(incident)
    return filtered


def _critical_asset_summary(incidents: list[dict]) -> str:
    from apps.alerts.models import Asset

    agents = [item.get("agent_name") for item in incidents if item.get("agent_name")]
    if not agents:
        return ""
    critical_count = Asset.objects.filter(
        hostname__in=agents,
        criticality="critical",
        is_active=True,
    ).count()
    if not critical_count:
        return ""
    return f"{critical_count} critical asset(s) were targeted in this reporting period.\n\n"


def _send_report(window: str, body: str, recipients: list[str]) -> tuple[int, int]:
    if not recipients:
        logger.warning("No active MORAN CSOC recipients configured for %s", window)
        return 0, 0

    subject = f"MORAN CSOC {window.upper()} Report"
    sent = 0
    failed = 0
    for recipient in recipients:
        try:
            msg = EmailMultiAlternatives(subject=subject, body=body, to=[recipient])
            msg.send()
            sent += 1
        except Exception as exc:
            failed += 1
            logger.error("Failed sending MORAN CSOC report to %s: %s", recipient, exc, exc_info=True)
    return sent, failed


def _analyst_name(user=None) -> str:
    if user is None:
        return "NGAO SOC Analyst"
    rank = getattr(user, "rank", "") or ""
    name = getattr(user, "name", "") or ""
    label = f"{rank} {name}".strip()
    return label or getattr(user, "service_number", "NGAO SOC Analyst")


def run_moran_csoc_report(window: str, triggered_by=None, site: Site | None = None, incidents: list[dict] | None = None) -> ScheduledReportLog:
    if window not in ("2pm", "8pm"):
        raise ValueError("window must be '2pm' or '8pm'")

    recipients = list(_recipient_queryset(window, site=site).values_list("email", flat=True))
    if site and site.manager_email:
        recipients.append(site.manager_email)
    recipients = sorted(set(recipients))
    log = ScheduledReportLog.objects.create(report_window=window, recipients=recipients, site=site)

    try:
        if incidents is None:
            incidents = _fetch_incidents()
        scoped_incidents = _filter_incidents_for_site(incidents, site) if site else incidents
        if scoped_incidents:
            rendered = _render_report(window, scoped_incidents, _analyst_name(triggered_by))
            body = rendered.get("body") or ""
            incident_count = int(rendered.get("incident_count") or 0)
            if not body:
                body = "No critical/high severity incidents in this reporting period."
            body = _critical_asset_summary(scoped_incidents) + body
        else:
            body = "No critical/high severity incidents in this reporting period."
            incident_count = 0

        sent, failed = _send_report(window, body, recipients)
        log.incident_count = incident_count
        log.recipients_sent = sent
        log.recipients_failed = failed
        log.generation_success = failed == 0
        log.body_preview = body[:4000]
        log.save(update_fields=[
            "incident_count",
            "recipients_sent",
            "recipients_failed",
            "generation_success",
            "body_preview",
        ])
    except Exception as exc:
        logger.error("MORAN CSOC report generation failed for %s: %s", window, exc, exc_info=True)
        log.error_message = str(exc)[:2000]
        log.generation_success = False
        log.save(update_fields=["error_message", "generation_success"])
    return log


def run_all_moran_csoc_reports(window: str, triggered_by=None) -> list[ScheduledReportLog]:
    incidents = _fetch_incidents()
    logs = [run_moran_csoc_report(window, triggered_by=triggered_by, incidents=incidents)]
    for site in Site.objects.filter(is_active=True):
        logs.append(run_moran_csoc_report(window, triggered_by=triggered_by, site=site, incidents=incidents))
    return logs


def start_scheduler():
    global _scheduler, _scheduler_lock
    if _scheduler is not None:
        return _scheduler

    lock_file = open("/tmp/ngao_moran_scheduler.lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.info("MORAN CSOC scheduler already owned by another process")
        return None
    _scheduler_lock = lock_file

    scheduler = BackgroundScheduler(timezone=EAT)
    scheduler.add_job(
        run_all_moran_csoc_reports,
        CronTrigger(hour=14, minute=0, timezone=EAT),
        args=["2pm"],
        id="moran_csoc_2pm",
        replace_existing=True,
    )
    scheduler.add_job(
        run_all_moran_csoc_reports,
        CronTrigger(hour=20, minute=0, timezone=EAT),
        args=["8pm"],
        id="moran_csoc_8pm",
        replace_existing=True,
    )
    scheduler.start()
    _scheduler = scheduler
    logger.info("MORAN CSOC scheduler started")
    return scheduler
