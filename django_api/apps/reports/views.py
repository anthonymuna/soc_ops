import os
import httpx
import logging
from django.conf import settings
from datetime import datetime, timezone, timedelta
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from rest_framework.exceptions import ValidationError
from django.http import HttpResponse
from elasticsearch import Elasticsearch, NotFoundError

from .models import ReportJob, DailyReport, ScheduledReportLog, Site
from .serializers import DailyReportSerializer
from apps.alerts.models import ThreatActorProfile
from apps.hunt.models import HuntCampaign, BaselineDeviation

ES_HOST = os.environ.get("ES_HOST", "http://elasticsearch:9200")
es = Elasticsearch(ES_HOST)
logger = logging.getLogger("ngao.reports")

QWEN_API_URL = os.environ.get("QWEN_API_URL", "https://10.101.7.72/v1").rstrip('/')
QWEN_API_KEY = os.environ.get("QWEN_API_KEY", "")
QWEN_MODEL   = os.environ.get("QWEN_MODEL", "qwen-military-advisor-q8_0_v2.gguf")

if not QWEN_API_KEY:
    logger.warning("QWEN_API_KEY not set - report generation will fail until configured")


class ReportDownloadView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        hours = request.GET.get('hours', 24)
        ReportJob.objects.create(
            requested_by=request.user,
            hours=hours,
            status='completed'
        )
        with httpx.Client(timeout=60.0) as client:
            r = client.get(f"{settings.ML_SERVICE_URL}/report", params={"hours": hours})
            return HttpResponse(
                r.content,
                content_type=r.headers.get("content-type", "application/pdf"),
                headers={"Content-Disposition": r.headers.get("content-disposition", "")}
            )


class DailyReportListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        reports = DailyReport.objects.all()
        serializer = DailyReportSerializer(reports, many=True)
        return Response(serializer.data)

    def post(self, request):
        try:
            hours = int(request.data.get("hours", 24))
            
            # 1. Fetch Alert Stats from Elasticsearch
            since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
            try:
                r = es.search(index="ngao-ml-alerts", body={
                    "query": {
                        "range": {"ml_detected_at": {"gte": since}}
                    },
                    "size": 0,
                    "aggs": {
                        "by_severity": {"terms": {"field": "ml_severity.keyword"}},
                        "by_class": {"terms": {"field": "ml_rf_class.keyword"}},
                        "by_event": {"terms": {"field": "event_type.keyword"}},
                        "by_time": {
                            "date_histogram": {
                                "field": "ml_detected_at",
                                "calendar_interval": "1h" if hours <= 48 else "1d",
                                "min_doc_count": 0,
                                "extended_bounds": {
                                    "min": since,
                                    "max": datetime.now(timezone.utc).isoformat()
                                }
                            }
                        }
                    }
                })
                total_alerts = r["hits"]["total"]["value"] if isinstance(r["hits"]["total"], dict) else r["hits"]["total"]
                aggs = r.get("aggregations", {})
                severities = {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])}
                classes = {b["key"]: b["doc_count"] for b in aggs.get("by_class", {}).get("buckets", [])}
                events = {b["key"]: b["doc_count"] for b in aggs.get("by_event", {}).get("buckets", [])}
                
                # Build time series chart data
                time_series = []
                for b in aggs.get("by_time", {}).get("buckets", []):
                    time_series.append({"time": b["key_as_string"], "count": b["doc_count"]})
                    
                chart_data = {
                    "time_series": time_series,
                    "severities": [{"name": k, "value": v} for k, v in severities.items()],
                    "classes": [{"name": k, "value": v} for k, v in classes.items()]
                }
            except Exception:
                total_alerts = 0
                severities = {}
                classes = {}
                events = {}
                chart_data = {}

            # 2. Fetch Threat Intel Stats
            enriched_profiles = ThreatActorProfile.objects.filter(enrichment_status="complete", is_whitelisted=False)
            total_threat_actors = enriched_profiles.count()
            critical_actors = enriched_profiles.filter(threat_level="critical").count()
            high_actors = enriched_profiles.filter(threat_level="high").count()

            # 3. Fetch Hunt Stats
            active_campaigns = HuntCampaign.objects.filter(status="active")
            total_campaigns = active_campaigns.count()
            findings_count = sum(c.findings_count for c in active_campaigns)

            # 4. Fetch Baseline Deviations
            active_deviations = BaselineDeviation.objects.filter(is_acknowledged=False)
            deviations_count = active_deviations.count()
            volume_spikes = active_deviations.filter(deviation_type="volume_spike").count()

            # 5. Compile Prompt for Qwen
            stats_summary = (
                f"SUMMARY STATISTICS FOR THE LAST {hours} HOURS:\n"
                f"- Total Anomalous Alerts detected: {total_alerts}\n"
                f"  - Severity breakdowns: {severities}\n"
                f"  - Classification types (TTPs): {classes}\n"
                f"  - Common Event Sources: {events}\n"
                f"- Threat Intelligence Profiles Active: {total_threat_actors} ({critical_actors} Critical, {high_actors} High)\n"
                f"- Active Threat Hunting Campaigns: {total_campaigns} campaigns with {findings_count} verified findings\n"
                f"- Log Baseline Anomalies: {deviations_count} unacknowledged anomalies ({volume_spikes} volume spikes)\n"
            )

            system_prompt = f"""
You are an Elite Lead Security Architect and CISO analyzing recent security telemetry.

{stats_summary}

CRITICAL WRITING RULES:
1. Write a highly professional, forensic-level security executive report. 
2. Use sophisticated, authoritative cyber language (e.g. "We observed a statistically significant standard deviation in anomalous ingress patterns"). 
3. DO NOT write like a generic AI or use phrases like "Certainly!" or "Here is the report."
4. Start immediately with a "# 🛡️ NGAO SOC Executive Daily Briefing".
5. Use markdown extensively: bolding, blockquotes for key findings, and horizontal rules to separate sections.
6. The report MUST contain the following sections:
    - **Executive Summary**: High-level impact and risk assessment.
    - **Telemetry & Alert Analysis**: Deep dive into the numbers (correlate the stats above).
    - **Threat Landscape Assessment**: Analyze the Threat Actor profiles and what they imply.
    - **Hunt & Baseline Operations**: Discuss ongoing hunt campaigns and active baseline deviations.
    - **Strategic Recommendations**: 3-5 actionable remediation steps.
7. Be highly creative, making assumptions about specific TTPs (Tactics, Techniques, and Procedures) that might align with the stats to make the report feel grounded in reality.
"""

            payload = {
                "model": QWEN_MODEL,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": stats_summary}
                ],
                "max_tokens": 2000,
                "temperature": 0.3
            }

            try:
                with httpx.Client(verify=False, timeout=60.0) as client:
                    res = client.post(
                        f"{QWEN_API_URL}/chat/completions",
                        headers={"Authorization": f"Bearer {QWEN_API_KEY}"},
                        json=payload
                    )
                    res.raise_for_status()
                    report_content = res.json()["choices"][0]["message"]["content"].strip()
            except Exception as e:
                logger.error(f"Qwen contact failed for daily report: {e}", exc_info=True)
                return Response({"error": "Failed to generate report - AI service unavailable."}, status=502)

            # 6. Save the generated report
            report = DailyReport.objects.create(
                title=f"Daily Executive Security Report ({hours}h window)",
                generated_by=request.user,
                content=report_content,
                hours_covered=hours,
                chart_data=chart_data
            )

            serializer = DailyReportSerializer(report)
            return Response(serializer.data, status=201)
        except Exception as e:
            logger.error(f"Daily report generation failed: {e}", exc_info=True)
            return Response({"error": "Internal error generating report. Check server logs."}, status=500)


class DailyReportDetailView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        try:
            report = DailyReport.objects.get(pk=pk)
            serializer = DailyReportSerializer(report)
            return Response(serializer.data)
        except DailyReport.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)

    def delete(self, request, pk):
        try:
            report = DailyReport.objects.get(pk=pk)
            report.delete()
            return Response({"status": "success", "message": "Report deleted."})
        except DailyReport.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)


class TriggerMoranReportView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        window = request.data.get("window")
        if window not in ("2pm", "8pm"):
            return Response({"error": "window must be '2pm' or '8pm'"}, status=400)
        from .scheduler import run_all_moran_csoc_reports, run_moran_csoc_report
        try:
            site_id = request.data.get("site_id")
            if site_id:
                site = Site.objects.get(pk=site_id)
                log = run_moran_csoc_report(window, triggered_by=request.user, site=site)
                logs = [log]
            else:
                logs = run_all_moran_csoc_reports(window, triggered_by=request.user)
                log = logs[0]
            return Response({
                "status": "triggered",
                "log_id": log.id,
                "logs_created": [item.id for item in logs],
                "generation_success": log.generation_success,
                "incident_count": log.incident_count,
                "recipients_sent": log.recipients_sent,
                "recipients_failed": log.recipients_failed,
            })
        except Exception as e:
            logger.error(f"Manual MORAN CSOC trigger failed: {e}", exc_info=True)
            return Response({"error": "Trigger failed - check server logs"}, status=500)


class SiteListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(list(
            Site.objects.filter(is_active=True).values("id", "name", "location", "country", "subnet_cidrs", "manager_email")
        ))


class ScheduledReportArchiveView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        logs = ScheduledReportLog.objects.select_related("site").all()[:100]
        return Response([
            {
                "id": log.id,
                "report_window": log.report_window,
                "site": log.site.name if log.site else "Org-Wide",
                "incident_count": log.incident_count,
                "recipients_sent": log.recipients_sent,
                "recipients_failed": log.recipients_failed,
                "generation_success": log.generation_success,
                "triggered_at": log.triggered_at,
                "body_preview": log.body_preview,
                "error_message": log.error_message,
            }
            for log in logs
        ])


class ScheduledReportDownloadView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        try:
            log = ScheduledReportLog.objects.select_related("site").get(pk=pk)
        except ScheduledReportLog.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)
        site_label = log.site.name if log.site else "Org-Wide"
        body = log.body_preview or log.error_message or "No report body was stored for this run."
        filename = f"moran_csoc_{log.report_window}_{log.triggered_at.strftime('%Y%m%d_%H%M')}.txt"
        content = (
            f"MORAN CSOC Scheduled Report\n"
            f"Window: {log.report_window}\n"
            f"Scope: {site_label}\n"
            f"Triggered: {log.triggered_at}\n"
            f"Incidents: {log.incident_count}\n\n"
            f"{body}"
        )
        return HttpResponse(
            content,
            content_type="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )


class ManagementDashboardView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from django.db.models import Sum
        from django.utils import timezone as dj_tz
        from apps.alerts.models import Asset

        now = dj_tz.now()
        last_7 = now - timedelta(days=7)
        prior_14 = now - timedelta(days=14)

        recent_logs = ScheduledReportLog.objects.filter(triggered_at__gte=last_7)
        prior_logs = ScheduledReportLog.objects.filter(triggered_at__gte=prior_14, triggered_at__lt=last_7)
        recent_incidents = recent_logs.aggregate(total=Sum("incident_count"))["total"] or 0
        prior_incidents = prior_logs.aggregate(total=Sum("incident_count"))["total"] or 0
        critical_assets = Asset.objects.filter(is_active=True, criticality="critical").count()
        critical_assets_with_vulns = sum(
            1 for asset in Asset.objects.filter(is_active=True, criticality="critical")
            if any(str(v.get("severity", "")).lower() == "critical" for v in asset.known_vulnerabilities)
        )

        incident_penalty = min(recent_incidents * 3, 45)
        asset_penalty = min(critical_assets_with_vulns * 5, 30)
        health_score = max(0, 100 - incident_penalty - asset_penalty)

        site_rows = []
        for site in Site.objects.filter(is_active=True):
            site_rows.append({
                "id": site.id,
                "name": site.name,
                "location": site.location,
                "incident_count": recent_logs.filter(site=site).aggregate(total=Sum("incident_count"))["total"] or 0,
                "asset_count": Asset.objects.filter(site=site, is_active=True).count(),
            })

        trend_delta = recent_incidents - prior_incidents
        top_risks = [
            f"{recent_incidents} critical/high incident(s) reported in the last 7 days.",
            f"{critical_assets_with_vulns} critical asset(s) have critical vulnerabilities recorded.",
            f"Incident trend changed by {trend_delta:+d} compared with the previous 7 days.",
        ]
        if QWEN_API_KEY:
            context = "\n\n".join(
                item.body_preview
                for item in recent_logs.exclude(body_preview="").order_by("-triggered_at")[:10]
            ) or "\n".join(top_risks)
            payload = {
                "model": QWEN_MODEL,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Summarize the organization's cyber risk into exactly three concise "
                            "leadership-facing bullet strings. Return JSON only: "
                            "{\"top_risks\":[\"risk 1\",\"risk 2\",\"risk 3\"]}"
                        ),
                    },
                    {"role": "user", "content": context},
                ],
                "max_tokens": 400,
                "temperature": 0.2,
            }
            try:
                with httpx.Client(verify=False, timeout=30.0) as client:
                    response = client.post(
                        f"{QWEN_API_URL}/chat/completions",
                        headers={"Authorization": f"Bearer {QWEN_API_KEY}"},
                        json=payload,
                    )
                    response.raise_for_status()
                import json
                content = response.json()["choices"][0]["message"]["content"].strip()
                content = content.replace("```json", "").replace("```", "").strip()
                parsed = json.loads(content)
                if isinstance(parsed.get("top_risks"), list) and parsed["top_risks"]:
                    top_risks = parsed["top_risks"][:3]
            except Exception as e:
                logger.error(f"Qwen management risk summary failed: {e}", exc_info=True)

        return Response({
            "health_score": health_score,
            "recent_incidents": recent_incidents,
            "previous_incidents": prior_incidents,
            "trend_delta": trend_delta,
            "critical_assets": critical_assets,
            "critical_assets_with_vulnerabilities": critical_assets_with_vulns,
            "top_risks": top_risks,
            "sites": site_rows,
        })
