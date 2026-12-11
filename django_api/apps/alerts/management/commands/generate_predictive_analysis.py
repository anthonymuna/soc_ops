from django.core.management.base import BaseCommand
from apps.alerts.models import PredictiveAnalysisReport
from django.conf import settings
from datetime import datetime, timezone, timedelta
from elasticsearch.exceptions import NotFoundError
from elasticsearch import Elasticsearch
from collections import Counter, defaultdict
import httpx

es = Elasticsearch([settings.ES_HOST], basic_auth=('elastic', settings.ELASTIC_PASSWORD)) if hasattr(settings, 'ELASTIC_PASSWORD') else Elasticsearch([settings.ES_HOST])

class Command(BaseCommand):
    help = 'Generates hybrid predictive analysis (stats + LLM) for senior officers'

    def handle(self, *args, **kwargs):
        since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        must_clauses = [
            {"range": {"ml_detected_at": {"gte": since}}},
            {"term": {"connector.keyword": "wazuh"}}
        ]

        try:
            resp = es.search(
                index=settings.ES_ALERT_INDEX,
                body={
                    "query": {"bool": {"must": must_clauses}},
                    "size": 200,
                    "sort": [{"ml_detected_at": {"order": "desc"}}],
                },
            )
            alerts = [h["_source"] for h in resp["hits"]["hits"]]
        except NotFoundError:
            alerts = []

        if not alerts:
            self.stdout.write(self.style.WARNING("No recent alerts found for analysis."))
            return

        # --- Statistical forecasting ---
        daily_counts = defaultdict(int)
        severity_counts = Counter()
        mitre_counts = Counter()
        now = datetime.now(timezone.utc)

        for a in alerts:
            ts_str = a.get('ml_detected_at') or a.get('@timestamp')
            try:
                ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00')) if ts_str else now
            except Exception:
                ts = now
            day = ts.strftime('%Y-%m-%d')
            daily_counts[day] += 1
            sev = (a.get('severity') or a.get('wazuh_level') or 'low').lower()
            severity_counts[sev] += 1
            mitres = a.get('mitre_techniques') or a.get('mitre_technique') or []
            if isinstance(mitres, str):
                mitres = [mitres]
            for m in mitres:
                if m:
                    mitre_counts[m] += 1

        recent_days = sorted(daily_counts.keys())[-7:]
        recent_vol = [daily_counts[d] for d in recent_days]
        avg_daily = sum(recent_vol) / len(recent_vol) if recent_vol else 0
        trend = 'increasing' if len(recent_vol) >= 2 and recent_vol[-1] > recent_vol[0] else 'stable or decreasing'
        top_mitre = mitre_counts.most_common(5)
        top_sev = severity_counts.most_common(3)

        forecast_24h = round(avg_daily * 1.1 if trend == 'increasing' else avg_daily * 0.95)
        forecast_72h = round(forecast_24h * 2.8)

        stats_summary = (
            f"Statistical forecast (last 7 days avg {avg_daily:.1f} alerts/day, trend: {trend}):\n"
            f"- Predicted volume next 24h: ~{forecast_24h} alerts\n"
            f"- Predicted volume next 72h: ~{forecast_72h} alerts\n"
            f"- Top severities: {', '.join(f'{k}={v}' for k,v in top_sev)}\n"
            f"- Top MITRE techniques: {', '.join(f'{k}({v})' for k,v in top_mitre)}"
        )

        # --- Build LLM prompt with stats ---
        prompt_lines = [
            "Recent security anomalies plus quantitative forecast. Predict attacker intent, next steps, and business impact for senior officers.\n",
            stats_summary,
            "\nRecent alerts:\n"
        ]
        for a in alerts[:30]:
            ts = a.get('ml_detected_at', '')
            evt = a.get('event_type', '')
            desc = (a.get('wazuh_description') or '')[:90]
            src = a.get('src_ip', 'Unknown')
            mitre = a.get('mitre_technique') or a.get('mitre_techniques') or ''
            prompt_lines.append(f"- {ts} | {evt} | {desc} | src={src} | MITRE={mitre}")

        prompt = "\n".join(prompt_lines)

        system_prompt = (
            "You are a senior SOC analyst briefing non-technical military/senior officers. "
            "Translate technical data into plain English. Focus on attacker intent, likely next moves, business/operational impact, and recommended priorities. "
            "Structure EXACTLY three markdown sections. Each section must be a full paragraph (4-6 sentences). No bullet lists inside sections.\n\n"
            "### 1. Current Threat Landscape (Executive Summary)\n"
            "### 2. Predicted Attacker Progression (Next 24-72h)\n"
            "### 3. Operational Impact & Recommended Focus"
        )

        payload = {
            "model": settings.QWEN_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 1600
        }

        self.stdout.write(self.style.SUCCESS(f"Hybrid analysis: {len(alerts)} alerts, forecast 24h={forecast_24h}"))

        try:
            with httpx.Client(verify=False) as client:
                res = client.post(
                    f"{settings.QWEN_BASE_URL}/chat/completions",
                    headers={"Authorization": f"Bearer {settings.QWEN_API_KEY}"},
                    json=payload,
                    timeout=120
                )
                res.raise_for_status()
                data = res.json()
                analysis = data['choices'][0]['message']['content']
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"Failed to analyze with Qwen: {str(e)}"))
            return

        full_analysis = f"**Quantitative Forecast**\n{stats_summary}\n\n---\n\n{analysis}"

        report = PredictiveAnalysisReport.objects.create(
            analysis=full_analysis,
            alerts_analyzed=len(alerts)
        )
        self.stdout.write(self.style.SUCCESS(f"Successfully generated hybrid PredictiveAnalysisReport {report.id}"))
