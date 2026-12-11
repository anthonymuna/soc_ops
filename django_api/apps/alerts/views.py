import httpx
import logging
from django.conf import settings
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from django.http import StreamingHttpResponse, JsonResponse
from elasticsearch import Elasticsearch, NotFoundError
import os
from .models import AlertFeedback
from .serializers import AssetSerializer
from apps.auth_app.permissions import IsExecutiveOrManager

es = Elasticsearch(settings.ES_HOST)
logger = logging.getLogger("ngao.alerts")


def _agent_id_from_doc(doc):
    agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
    return doc.get("agent_id") or doc.get("wazuh_agent_id") or agent.get("id")


def _agent_name_from_doc(doc):
    agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
    return doc.get("agent_name") or agent.get("name") or doc.get("hostname")


def _hydrate_asset_ips(docs):
    if not docs:
        return docs

    from .models import Asset

    names = {_agent_name_from_doc(doc) for doc in docs if _agent_name_from_doc(doc)}
    agent_ids = {_agent_id_from_doc(doc) for doc in docs if _agent_id_from_doc(doc)}

    assets_by_name = {}
    assets_by_id = {}
    qs = Asset.objects.filter(is_active=True)
    if names:
        for asset in qs.filter(hostname__in=names):
            assets_by_name[asset.hostname] = asset
    if agent_ids:
        for asset in qs.filter(wazuh_agent_id__in=agent_ids):
            assets_by_id[asset.wazuh_agent_id] = asset

    enriched = []
    for doc in docs:
        item = dict(doc)
        asset = assets_by_name.get(_agent_name_from_doc(item)) or assets_by_id.get(_agent_id_from_doc(item))
        if asset and asset.ip_address:
            item.setdefault("asset_ip", str(asset.ip_address))
            item.setdefault("agent_ip", str(asset.ip_address))
            agent = item.get("agent") if isinstance(item.get("agent"), dict) else {}
            item["agent"] = {**agent, "ip": agent.get("ip") or str(asset.ip_address)}
        enriched.append(item)
    return enriched



class AlertsListView(APIView):
    def get(self, request):
        limit = int(request.GET.get('limit', 50))
        minutes = int(request.GET.get('minutes', 60))
        connector = request.GET.get('connector')
        timeframe = request.GET.get('timeframe', 'live')
        site = request.GET.get('site')
        
        must_clauses = []

        if connector:
            must_clauses.append({"term": {"connector.keyword": connector}})
        site_clause = _site_clause(site)
        if site_clause:
            must_clauses.append(site_clause)

        try:
            resp = es.search(
                index=settings.ES_ALERT_INDEX,
                body={
                    "query": {"bool": {"must": must_clauses}},
                    "size": limit,
                    "sort": [{"ml_detected_at": {"order": "desc"}}],
                },
            )
            alerts = [h["_source"] for h in resp["hits"]["hits"]]
            return Response({
                "total": resp["hits"]["total"]["value"],
                "alerts": _hydrate_asset_ips(alerts)
            })
        except NotFoundError:
            return Response({"total": 0, "alerts": []})

class RawLogsListView(APIView):
    def get(self, request):
        limit = int(request.GET.get('limit', 100))
        timeframe = request.GET.get('timeframe', 'live')
        connector = request.GET.get('connector')
        site = request.GET.get('site')
        
        must_clauses = []

            
        if connector:
            must_clauses.append({"term": {"connector.keyword": connector}})
        site_clause = _site_clause(site)
        if site_clause:
            must_clauses.append(site_clause)

        try:
            resp = es.search(
                index=settings.ES_LOG_INDEX,
                body={
                    "query": {"bool": {"must": must_clauses}},
                    "size": limit,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                },
            )
            logs = [h["_source"] for h in resp["hits"]["hits"]]
            return Response({
                "total": resp["hits"]["total"]["value"],
                "logs": _hydrate_asset_ips(logs)
            })
        except NotFoundError:
            return Response({"total": 0, "logs": []})

class AlertDetailView(APIView):
    def get(self, request, pk):
        try:
            resp = es.search(index=settings.ES_ALERT_INDEX, body={"query": {"match": {"_id": pk}}})
            if not resp["hits"]["hits"]:
                resp = es.search(index=settings.ES_ALERT_INDEX, body={"query": {"term": {"id": pk}}})
                if not resp["hits"]["hits"]:
                    return Response({"detail": "Not found."}, status=404)
            doc = resp["hits"]["hits"][0]["_source"]
            return Response(_hydrate_asset_ips([doc])[0])
        except Exception as e:
            return Response({"error": str(e)}, status=500)

class AlertFeedbackView(APIView):
    def post(self, request, pk):
        label = request.data.get('label')
        comment = request.data.get('comment', '')
        
        # Incorporate the user info into the comment
        user_comment = comment
        if request.user and request.user.username:
             user_comment = f"[{request.user.username}] {comment}"
        
        # Save to PostgreSQL
        feedback = AlertFeedback.objects.create(
            alert_id=pk,
            label=label,
            comment=comment,
            submitted_by=request.user
        )
        
        # Call ml_service
        try:
            with httpx.Client() as client:
                res = client.post(
                    f"{settings.ML_SERVICE_URL}/alerts/{pk}/feedback",
                    json={"label": label, "comment": user_comment},
                    timeout=10
                )
                res.raise_for_status()
        except Exception as e:
            return Response({"error": f"Failed to reach ML service: {str(e)}"}, status=500)
            
        return Response({"status": "success", "id": feedback.id})

class AlertReportView(APIView):
    def get(self, request, pk):
        with httpx.Client() as client:
            req = client.build_request("GET", f"{settings.ML_SERVICE_URL}/alerts/{pk}/report")
            r = client.send(req, stream=True)
            return StreamingHttpResponse(
                r.iter_bytes(),
                content_type=r.headers.get("content-type", "application/pdf"),
                headers={"Content-Disposition": r.headers.get("content-disposition", "")}
            )

import socket

def check_tcp(host, port, timeout=1):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

def check_host(host):
    try:
        socket.gethostbyname(host)
        return True
    except Exception:
        return False

class MLProxyView(APIView):
    def handle_request(self, request, path):
        url = f"{settings.ML_SERVICE_URL}/{path}"
        try:
            with httpx.Client() as client:
                query_string = request.META.get('QUERY_STRING', '')
                if query_string:
                    url = f"{url}?{query_string}"
                
                # Check for body safely
                json_data = None
                if request.method in ['POST', 'PUT', 'PATCH'] and request.body:
                    try:
                        json_data = request.data
                    except:
                        pass

                req = client.build_request(request.method, url, json=json_data)
                r = client.send(req)
                
                if path == 'health':
                    data = r.json() if r.status_code == 200 else {}
                    data['es_connected'] = check_tcp('elasticsearch', 9200)
                    data['kafka_connected'] = check_tcp('kafka', 9092)
                    data['brain_connected'] = check_tcp('ngao_brain', 9000)
                    data['wazuh_connected'] = check_host('wazuh_connector')
                    data['fortisiem_connected'] = check_host('fortisiem_connector')
                    data['umbrella_connected'] = check_host('umbrella_connector')
                    data['collector_connected'] = check_host('ngao_collector')
                    data['django_connected'] = True
                    data['status'] = 'ok' if r.status_code == 200 else 'error'
                    return Response(data, status=200)

                return Response(r.json(), status=r.status_code)
        except Exception as e:
            if path == 'health':
                return Response({
                    "status": "error",
                    "es_connected": check_tcp('elasticsearch', 9200),
                    "kafka_connected": check_tcp('kafka', 9092),
                    "brain_connected": check_tcp('ngao_brain', 9000),
                    "wazuh_connected": check_host('wazuh_connector'),
                    "fortisiem_connected": check_host('fortisiem_connector'),
                    "umbrella_connected": check_host('umbrella_connector'),
                    "collector_connected": check_host('ngao_collector'),
                    "django_connected": True
                }, status=200)
            return Response({"error": str(e)}, status=500)

    def get(self, request, *args, **kwargs):
        return self.handle_request(request, kwargs.get('path', ''))

    def post(self, request, *args, **kwargs):
        return self.handle_request(request, kwargs.get('path', ''))

class PredictiveAnalysisView(APIView):
    def get(self, request):
        from .models import PredictiveAnalysisReport
        limit = int(request.GET.get('limit', 10))
        reports = PredictiveAnalysisReport.objects.all()[:limit]
        
        if not reports:
            return Response({"reports": []})
            
        data = []
        for r in reports:
            data.append({
                "id": r.id,
                "created_at": r.created_at,
                "analysis": r.analysis,
                "alerts_analyzed": r.alerts_analyzed
            })
            
        return Response({"reports": data})
        
    def post(self, request):
        from django.core.management import call_command
        try:
            call_command('generate_predictive_analysis')
            from .models import PredictiveAnalysisReport
            latest = PredictiveAnalysisReport.objects.first()
            if latest:
                return Response({
                    "id": latest.id,
                    "created_at": latest.created_at,
                    "analysis": latest.analysis,
                    "alerts_analyzed": latest.alerts_analyzed
                })
            else:
                return Response({"error": "Failed to generate analysis"}, status=500)
        except Exception as e:
            return Response({"error": str(e)}, status=500)


class ThreatIntelligenceView(APIView):
    """
    Reads pre-enriched ThreatActorProfile records from PostgreSQL.
    ZERO live API calls — all enrichment happens in the background worker.
    Fast, consistent, cacheable.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from .models import ThreatActorProfile
        from django.db.models import Count

        threat_level = request.query_params.get("threat_level")
        country_iso  = request.query_params.get("country")
        min_score    = int(request.query_params.get("min_score", 0))
        limit        = int(request.query_params.get("limit", 50))

        qs = ThreatActorProfile.objects.filter(
            enrichment_status="complete",
            is_whitelisted=False
        )

        if threat_level:
            qs = qs.filter(threat_level=threat_level)
        if country_iso:
            qs = qs.filter(country_iso=country_iso)
        if min_score > 0:
            qs = qs.filter(abuse_score__gte=min_score)

        qs = qs.order_by("-last_seen")[:limit]

        profiles = []
        for p in qs:
            profiles.append({
                # Identity
                "ip":                   p.ip_address,
                "threat_level":         p.threat_level,
                "composite_score":      p.composite_threat_score,
                "attacker_type":        p.attacker_type,
                "campaign_name":        p.campaign_name,

                # Geography
                "location":             f"{p.city}, {p.country}" if p.city else p.country,
                "country_iso":          p.country_iso,
                "continent":            p.continent,
                "latitude":             p.latitude,
                "longitude":            p.longitude,

                # Network
                "asn":                  p.asn,
                "asn_org":              p.asn_org,
                "isp":                  p.isp,
                "connection_type":      p.connection_type,
                "is_tor":               p.is_tor_exit_node,
                "is_proxy":             p.is_anonymous_proxy,
                "is_hosting":           p.is_hosting_provider,

                # External intel
                "abuse_score":          p.abuse_score,
                "abuse_reports":        p.abuse_total_reports,
                "abuse_last_reported":  p.abuse_last_reported,
                "vt_malicious":         p.vt_malicious_count,
                "vt_suspicious":        p.vt_suspicious_count,

                # Internal history
                "first_seen":           p.first_seen,
                "last_seen":            p.last_seen,
                "total_events":         p.total_events,
                "attack_classes":       p.attack_classes,
                "mitre_techniques":     p.mitre_techniques,
                "targeted_agents":      p.targeted_agents,
                "connectors_seen":      p.connectors_seen,

                # Qwen analysis
                "threat_summary":       p.threat_summary,
                "recommended_actions":  p.recommended_actions,
                "analyst_notes":        p.analyst_notes,

                # Meta
                "is_blocked":           p.is_blocked,
                "enriched_at":          p.updated_at,
            })

        # Summary stats for dashboard header
        all_profiles = ThreatActorProfile.objects.filter(
            enrichment_status="complete",
            is_whitelisted=False
        )
        summary = {
            "total_ips":      all_profiles.count(),
            "critical_count": all_profiles.filter(threat_level="critical").count(),
            "high_count":     all_profiles.filter(threat_level="high").count(),
            "pending_count":  ThreatActorProfile.objects.filter(
                                  enrichment_status__in=["pending","enriching"]).count(),
            "top_countries":  list(
                all_profiles.values("country_iso")
                .annotate(count=Count("id"))
                .order_by("-count")[:5]
            ),
        }

        return Response({"intelligence": profiles, "summary": summary})

class ThreatActorDetailView(APIView):
    permission_classes = [IsAuthenticated]
    
    def get(self, request, ip):
        from .models import ThreatActorProfile
        try:
            p = ThreatActorProfile.objects.get(ip_address=ip)
            return Response({
                "ip":                   p.ip_address,
                "threat_level":         p.threat_level,
                "composite_score":      p.composite_threat_score,
                "attacker_type":        p.attacker_type,
                "campaign_name":        p.campaign_name,
                "location":             f"{p.city}, {p.country}" if p.city else p.country,
                "city":                 p.city,
                "country":              p.country,
                "country_iso":          p.country_iso,
                "continent":            p.continent,
                "latitude":             p.latitude,
                "longitude":            p.longitude,
                "asn":                  p.asn,
                "asn_org":              p.asn_org,
                "isp":                  p.isp,
                "connection_type":      p.connection_type,
                "is_tor":               p.is_tor_exit_node,
                "is_proxy":             p.is_anonymous_proxy,
                "is_hosting":           p.is_hosting_provider,
                "abuse_score":          p.abuse_score,
                "abuse_reports":        p.abuse_total_reports,
                "abuse_last_reported":  p.abuse_last_reported,
                "vt_malicious":         p.vt_malicious_count,
                "vt_suspicious":        p.vt_suspicious_count,
                "first_seen":           p.first_seen,
                "last_seen":            p.last_seen,
                "total_events":         p.total_events,
                "attack_classes":       p.attack_classes,
                "mitre_techniques":     p.mitre_techniques,
                "targeted_agents":      p.targeted_agents,
                "connectors_seen":      p.connectors_seen,
                "threat_summary":       p.threat_summary,
                "recommended_actions":  p.recommended_actions,
                "analyst_notes":        p.analyst_notes,
                "is_blocked":           p.is_blocked,
                "enriched_at":          p.updated_at,
            })
        except ThreatActorProfile.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)

class WhitelistIPView(APIView):
    permission_classes = [IsAuthenticated]
    
    def post(self, request, ip):
        from .models import ThreatActorProfile
        try:
            p = ThreatActorProfile.objects.get(ip_address=ip)
            p.is_whitelisted = True
            p.save()
            return Response({"status": "success", "message": f"IP {ip} whitelisted."})
        except ThreatActorProfile.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)

class TriggerEnrichmentView(APIView):
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        ip = request.data.get("ip")
        if not ip:
            return Response({"error": "Missing IP parameter"}, status=400)
        from .models import ThreatActorProfile
        p, created = ThreatActorProfile.objects.get_or_create(ip_address=ip)
        p.enrichment_status = "pending"
        p.save()
        
        # Trigger enrichment in a separate thread so the HTTP call remains non-blocking
        import threading
        from .enrichment import enrich_maxmind, enrich_abuseipdb, enrich_virustotal, get_internal_history, analyze_with_qwen, MAXMIND_ID, MAXMIND_KEY
        import geoip2.webservice
        from django.utils import timezone as dj_tz
        
        def run_single_enrichment():
            try:
                p.enrichment_status = "enriching"
                p.save()
                mm_client = None
                if MAXMIND_ID and MAXMIND_KEY:
                    mm_client = geoip2.webservice.Client(MAXMIND_ID, MAXMIND_KEY, host="geolite.info")
                if mm_client:
                    mm_data = enrich_maxmind(p.ip_address, mm_client)
                    for f, v in mm_data.items():
                        setattr(p, f, v)
                    p.maxmind_enriched_at = dj_tz.now()
                ab_data = enrich_abuseipdb(p.ip_address)
                for f, v in ab_data.items():
                    if v is not None:
                        setattr(p, f, v)
                vt_data = enrich_virustotal(p.ip_address)
                for f, v in vt_data.items():
                    setattr(p, f, v)
                hist = get_internal_history(p.ip_address)
                for f, v in hist.items():
                    if v is not None:
                        setattr(p, f, v)
                qwen_res = analyze_with_qwen(p)
                if qwen_res:
                    p.threat_level = qwen_res.get("threat_level", "unknown")
                    p.attacker_type = qwen_res.get("attacker_type", "unknown")
                    p.campaign_name = qwen_res.get("campaign_name", "")
                    p.threat_summary = qwen_res.get("threat_summary", "")
                    p.recommended_actions = qwen_res.get("recommended_actions", [])
                    p.analyst_notes = qwen_res.get("analyst_notes", "")
                    p.qwen_analyzed_at = dj_tz.now()
                p.enrichment_status = "complete"
                p.save()
            except Exception as e:
                p.enrichment_status = "failed"
                p.save()
                
        threading.Thread(target=run_single_enrichment, daemon=True).start()
        return Response({"status": "success", "message": f"Enrichment triggered for {ip}."})

class ThreatIntelStatsView(APIView):
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        from .models import ThreatActorProfile
        all_profiles = ThreatActorProfile.objects.filter(is_whitelisted=False)
        return Response({
            "total_ips": all_profiles.count(),
            "critical_count": all_profiles.filter(threat_level="critical").count(),
            "high_count": all_profiles.filter(threat_level="high").count(),
            "pending_count": ThreatActorProfile.objects.filter(enrichment_status__in=["pending", "enriching"]).count()
        })


class ExecutiveDashboardView(APIView):
    permission_classes = [IsAuthenticated, IsExecutiveOrManager]

    def get(self, request):
        from datetime import timedelta
        from django.utils import timezone
        from .models import PendingAction, PredictiveAnalysisReport, ThreatActorProfile
        from apps.hunt.models import BaselineDeviation, HuntCampaign

        now = timezone.now()

        pending_qs = PendingAction.objects.filter(status="awaiting_approval")
        pending_oldest = pending_qs.order_by("created_at").first()
        oldest_pending_age_hours = None
        if pending_oldest:
            oldest_pending_age_hours = round((now - pending_oldest.created_at).total_seconds() / 3600, 1)

        latest_prediction = PredictiveAnalysisReport.objects.first()
        prediction_data = None
        if latest_prediction:
            prediction_data = {
                "id": latest_prediction.id,
                "created_at": latest_prediction.created_at,
                "analysis": latest_prediction.analysis,
                "alerts_analyzed": latest_prediction.alerts_analyzed,
                "age_hours": round((now - latest_prediction.created_at).total_seconds() / 3600, 1),
            }

        stall_cutoff = now - timedelta(days=7)
        stalled_campaigns = list(
            HuntCampaign.objects.filter(status="active", updated_at__lt=stall_cutoff)
            .select_related("lead_analyst")
            .values("id", "name", "lead_analyst__name", "updated_at", "findings_count", "events_reviewed")
        )
        active_campaign_count = HuntCampaign.objects.filter(status="active").count()

        deviations_qs = BaselineDeviation.objects.filter(is_acknowledged=False)
        unack_deviations = list(
            deviations_qs.order_by("-detected_at")[:10].values(
                "id", "agent_name", "deviation_type", "severity", "title", "detected_at"
            )
        )
        unack_deviation_count = deviations_qs.count()

        candidate_actors = list(
            ThreatActorProfile.objects.filter(
                is_whitelisted=False,
                threat_level__in=["critical", "high"],
            ).order_by("-last_seen")[:50]
        )
        top_actors = sorted(candidate_actors, key=lambda actor: actor.composite_threat_score, reverse=True)[:10]
        top_actors_data = [
            {
                "ip_address": actor.ip_address,
                "country": actor.country,
                "threat_level": actor.threat_level,
                "attacker_type": actor.attacker_type,
                "campaign_name": actor.campaign_name,
                "composite_threat_score": actor.composite_threat_score,
                "total_events": actor.total_events,
                "is_blocked": actor.is_blocked,
                "last_seen": actor.last_seen,
            }
            for actor in top_actors
        ]

        connector_health = self._get_connector_health()
        risk_score = self._compute_org_risk_score(
            pending_qs.count(), unack_deviation_count, top_actors_data
        )

        return Response({
            "generated_at": now,
            "org_risk_score": risk_score,
            "pending_actions": {
                "count": pending_qs.count(),
                "oldest_age_hours": oldest_pending_age_hours,
            },
            "predictive_analysis": prediction_data,
            "hunt_campaigns": {
                "active_count": active_campaign_count,
                "stalled": stalled_campaigns,
            },
            "baseline_deviations": {
                "unacknowledged_count": unack_deviation_count,
                "recent": unack_deviations,
            },
            "top_threat_actors": top_actors_data,
            "connector_health": connector_health,
            "correlation_campaigns": _recent_campaigns(limit=8),
            "indicator_hits": _indicator_hits(limit=5),
        })

    def _get_connector_health(self):
        from django.conf import settings
        from django.utils.dateparse import parse_datetime
        from django.utils import timezone

        connectors = ["wazuh", "fortisiem", "umbrella", "collector"]
        health = {}
        for connector in connectors:
            try:
                resp = es.search(
                    index=settings.ES_ALERT_INDEX,
                    body={
                        "query": {"term": {"connector.keyword": connector}},
                        "sort": [{"ml_detected_at": {"order": "desc"}}],
                        "size": 1,
                    },
                )
                hits = resp["hits"]["hits"]
                if not hits:
                    health[connector] = {"status": "no_data", "last_seen": None, "age_minutes": None}
                    continue
                last_ts_str = hits[0]["_source"].get("ml_detected_at")
                if not last_ts_str:
                    health[connector] = {"status": "no_data", "last_seen": None, "age_minutes": None}
                    continue
                last_ts = parse_datetime(last_ts_str)
                if not last_ts:
                    health[connector] = {"status": "error", "error": "unparseable timestamp", "age_minutes": None}
                    continue
                if timezone.is_naive(last_ts):
                    last_ts = timezone.make_aware(last_ts, timezone.get_current_timezone())
                age_minutes = (timezone.now() - last_ts).total_seconds() / 60
                health[connector] = {
                    "status": "healthy" if age_minutes < 30 else "degraded",
                    "last_seen": last_ts_str,
                    "age_minutes": round(age_minutes, 1),
                }
            except Exception as exc:
                health[connector] = {"status": "error", "error": str(exc), "age_minutes": None}
        return health

    def _compute_org_risk_score(self, pending_count, unack_deviations, top_actors):
        score = 100
        score -= min(pending_count * 3, 30)
        score -= min(unack_deviations * 2, 20)
        critical_actor_count = sum(1 for actor in top_actors if actor["threat_level"] == "critical")
        score -= min(critical_actor_count * 5, 30)
        return max(0, min(100, score))


class AssetListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from .models import Asset
        qs = Asset.objects.select_related("site").all()
        criticality = request.query_params.get("criticality")
        site = request.query_params.get("site")
        search = request.query_params.get("search")
        if criticality:
            qs = qs.filter(criticality=criticality)
        if site:
            qs = qs.filter(site_id=site)
        if search:
            qs = qs.filter(hostname__icontains=search)
        serializer = AssetSerializer(qs[:500], many=True)
        return Response(serializer.data)


class AssetCriticalityMapView(APIView):
    permission_classes = []

    def get(self, request):
        configured_token = getattr(settings, "INTERNAL_API_TOKEN", "")
        presented_token = request.headers.get("X-Internal-Token", "")
        if configured_token:
            if not presented_token or not secrets.compare_digest(configured_token, presented_token):
                return Response({"detail": "Forbidden"}, status=403)
        elif not request.user.is_authenticated:
            return Response({"detail": "Authentication credentials were not provided."}, status=401)

        from .models import Asset
        return Response(dict(
            Asset.objects.filter(is_active=True).values_list("hostname", "criticality")
        ))


class TriggerAssetSyncView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        try:
            from .asset_sync import sync_assets_from_wazuh
            sync_assets_from_wazuh()
            return Response({"status": "success", "message": "Asset sync completed."})
        except Exception as e:
            logger.error(f"Manual asset sync failed: {e}", exc_info=True)
            return Response({"error": "Asset sync failed - check server logs"}, status=500)


class VulnerabilityIngestView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        from .models import Asset
        hostname = request.data.get("hostname")
        vulnerabilities = request.data.get("vulnerabilities", [])
        if not hostname:
            return Response({"error": "hostname is required"}, status=400)
        if not isinstance(vulnerabilities, list):
            return Response({"error": "vulnerabilities must be a list"}, status=400)
        try:
            asset = Asset.objects.get(hostname=hostname)
        except Asset.DoesNotExist:
            return Response({"error": f"Unknown asset: {hostname}"}, status=404)
        asset.known_vulnerabilities = vulnerabilities
        asset.save(update_fields=["known_vulnerabilities"])
        critical_count = sum(
            1 for vuln in vulnerabilities
            if str(vuln.get("severity", "")).lower() == "critical"
        )
        return Response({
            "status": "ingested",
            "hostname": hostname,
            "vulnerability_count": len(vulnerabilities),
            "critical_count": critical_count,
        })

from .feeds import get_threat_advisories

class AdvisoryFeedView(APIView):
    def get(self, request):
        try:
            advisories = get_threat_advisories()
            return Response({"advisories": advisories})
        except Exception as e:
            logger.error(f"Failed to fetch advisories: {e}")
            return Response({"error": "Failed to fetch advisories"}, status=500)

import hashlib
import secrets
from datetime import datetime, timezone, timedelta

def get_kenya_coords(agent_name):
    # Deterministic coords within Kenya: Lat -4 to +4, Lng 34 to 41
    hash_val = int(hashlib.sha256(str(agent_name).encode('utf-8')).hexdigest(), 16)
    lat = -4.0 + ((hash_val % 1000) / 1000.0) * 8.0
    lng = 34.0 + (((hash_val // 1000) % 1000) / 1000.0) * 7.0
    return [lat, lng]

from .osint_scraper import scrape_osint_map_data

class MapDataView(APIView):
    def get(self, request):
        try:
            data = scrape_osint_map_data()
            return Response(data)
        except Exception as e:
            logger.error(f"Failed to fetch OSINT map data: {e}")
            return Response({"agents": [], "vectors": []})



def _site_keys(site):
    keys = {str(site)} if site else set()
    if not site:
        return None, []
    from apps.reports.models import Site
    from .models import Asset

    site_obj = None
    qs = Site.objects.filter(is_active=True)
    if str(site).isdigit():
        site_obj = qs.filter(id=int(site)).first()
    if site_obj is None:
        site_obj = qs.filter(name__iexact=str(site)).first()
    if site_obj:
        keys.add(str(site_obj.id))
        keys.add(site_obj.name)
        agent_names = list(
            Asset.objects.filter(site=site_obj, is_active=True).values_list("hostname", flat=True)
        )
    elif str(site).isdigit():
        agent_names = list(
            Asset.objects.filter(site_id=int(site), is_active=True).values_list("hostname", flat=True)
        )
    else:
        agent_names = []
    return keys, agent_names


def _site_clause(site):
    """Match logs stamped with the site name/id, or agents registered to that site."""
    if not site:
        return None
    keys, agent_names = _site_keys(site)
    should = [{"terms": {"site_id.keyword": list(keys)}}]
    if agent_names:
        should.append({"terms": {"agent_name.keyword": agent_names}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _recent_campaigns(limit=20):
    index = getattr(settings, "ES_CAMPAIGN_INDEX", "ngao-campaigns")
    try:
        resp = es.search(
            index=index,
            body={
                "query": {"match_all": {}},
                "size": limit,
                "sort": [{"event_count": {"order": "desc"}}],
            },
        )
        rows = [hit["_source"] for hit in resp["hits"]["hits"]]
    except Exception as exc:
        logger.warning("Campaign query failed: %s", exc)
        return []
    ips = [row.get("src_ip") for row in rows if row.get("src_ip")]
    profiles = {}
    if ips:
        from .models import ThreatActorProfile
        for actor in ThreatActorProfile.objects.filter(ip_address__in=ips):
            profiles[actor.ip_address] = actor
    for row in rows:
        actor = profiles.get(row.get("src_ip"))
        if not actor:
            continue
        row["threat_level"] = actor.threat_level
        row["attacker_type"] = actor.attacker_type
        row["known_campaign"] = actor.campaign_name
        row["composite_score"] = actor.composite_threat_score
    return rows


def _indicator_hits(limit=25, site=None):
    """Alerts whose source or destination matches a stored STIX indicator value."""
    from .models import ThreatIndicator

    indicators = list(
        ThreatIndicator.objects.exclude(value="").order_by("-ingested_at")[:300]
    )
    if not indicators:
        return []
    by_value = {}
    for indicator in indicators:
        by_value.setdefault(indicator.value, indicator)
    values = list(by_value.keys())[:200]
    index = getattr(settings, "ES_ALERT_INDEX", "ngao-ml-alerts")
    try:
        resp = es.search(
            index=index,
            body={
                "query": {
                    "bool": {
                        "should": [
                            {"terms": {"src_ip.keyword": values}},
                            {"terms": {"dst_ip.keyword": values}},
                        ],
                        "minimum_should_match": 1,
                    }
                },
                "size": max(1, min(int(limit), 100)),
                "sort": [{"ml_detected_at": {"order": "desc"}}],
            },
        )
        docs = [hit["_source"] for hit in resp["hits"]["hits"]]
    except Exception as exc:
        logger.warning("Indicator match query failed: %s", exc)
        return []

    keys = set()
    if site:
        keys, _names = _site_keys(site)
    hits = []
    for src in docs:
        if keys and str(src.get("site_id") or "") not in keys:
            continue
        matched = None
        for field in ("src_ip", "dst_ip"):
            value = src.get(field)
            if value in by_value:
                matched = (field, by_value[value])
                break
        if not matched:
            continue
        field, indicator = matched
        hits.append({
            "value": indicator.value,
            "field": field,
            "indicator_name": indicator.name,
            "indicator_type": indicator.indicator_type,
            "source": indicator.source,
            "src_ip": src.get("src_ip"),
            "dst_ip": src.get("dst_ip"),
            "ml_severity": src.get("ml_severity"),
            "ml_detected_at": src.get("ml_detected_at"),
            "site_id": src.get("site_id"),
            "connector": src.get("connector"),
        })
    return hits


class CampaignsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        limit = int(request.GET.get("limit", 50))
        site = request.GET.get("site")
        rows = _recent_campaigns(limit=limit)
        if site:
            keys, _names = _site_keys(site)
            rows = [
                row for row in rows
                if not row.get("sites") or keys.intersection({str(item) for item in row.get("sites") or []})
            ]
        return Response({
            "campaigns": rows,
            "indicator_hits": _indicator_hits(limit=limit, site=site),
        })


class WazuhAgentsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        index = getattr(settings, "ES_AGENT_INDEX", "ngao-wazuh-agents")
        site = request.GET.get("site")
        try:
            resp = es.search(
                index=index,
                body={
                    "query": {"match_all": {}},
                    "size": 500,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                },
            )
            agents = [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception as exc:
            logger.warning("Wazuh agent status query failed: %s", exc)
            agents = []
        if site:
            keys, _names = _site_keys(site)
            agents = [agent for agent in agents if str(agent.get("site_id") or "") in keys]
        return Response({"total": len(agents), "agents": agents})


class ThreatIndicatorListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from .models import ThreatIndicator
        limit = int(request.GET.get("limit", 100))
        rows = ThreatIndicator.objects.all()[:limit]
        return Response({
            "total": ThreatIndicator.objects.count(),
            "indicators": [
                {
                    "stix_id": row.stix_id,
                    "indicator_type": row.indicator_type,
                    "name": row.name,
                    "pattern": row.pattern,
                    "value": row.value,
                    "source": row.source,
                    "valid_from": row.valid_from,
                    "ingested_at": row.ingested_at,
                }
                for row in rows
            ],
        })


class TaxiiIngestView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        from .taxii import ingest_taxii
        return Response(ingest_taxii())
