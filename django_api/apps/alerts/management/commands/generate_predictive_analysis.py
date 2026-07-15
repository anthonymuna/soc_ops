from django.core.management.base import BaseCommand
from apps.alerts.models import PredictiveAnalysisReport
from apps.alerts.enrichment import analyze_with_qwen
from django.conf import settings
from datetime import datetime, timezone, timedelta
from elasticsearch.exceptions import NotFoundError
from elasticsearch import Elasticsearch

# Use the same ES setup as in views.py
es = Elasticsearch([settings.ES_HOST], basic_auth=('elastic', settings.ELASTIC_PASSWORD)) if hasattr(settings, 'ELASTIC_PASSWORD') else Elasticsearch([settings.ES_HOST])

class Command(BaseCommand):
    help = 'Generates predictive analysis based on recent alerts'

    def handle(self, *args, **kwargs):
        since = (datetime.now(timezone.utc) - timedelta(days=70)).isoformat()
        must_clauses = [
            {"range": {"ml_detected_at": {"gte": since}}},
            {"term": {"connector.keyword": "wazuh"}}
        ]
        
        limit = 25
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
        except NotFoundError:
            alerts = []

        if not alerts:
            self.stdout.write(self.style.WARNING("No recent alerts found for analysis."))
            return
            
        prompt_lines = ["Analyze the following recent security anomalies and predict potential attacker intent or next steps. Highlight critical risks:\n"]
        for a in alerts:
            ts = a.get('ml_detected_at', '')
            evt = a.get('event_type', '')
            desc = a.get('wazuh_description', '')
            if len(desc) > 100:
                desc = desc[:97] + '...'
            src = a.get('src_ip', 'Unknown')
            dst = a.get('dst_ip', 'Unknown')
            mitre = a.get('mitre_technique') or a.get('mitre_techniques') or ''
            prompt_lines.append(f"- Time: {ts} | Type: {evt} | Desc: {desc} | Src: {src} | Dst: {dst} | MITRE: {mitre}")
        
        prompt = "\n".join(prompt_lines)
        
        system_prompt = (
            "You are a senior SOC analyst reporting to a non-technical executive. Provide a predictive threat analysis of the provided anomalies. "
            "CRITICAL INSTRUCTION: Your audience is NOT technical. Do NOT just dump lists of MITRE technique codes. Translate the technical alerts into plain English and focus on the business impact, the story of what the attacker is trying to achieve, and why it matters. "
            "You MUST structure your response into EXACTLY THREE distinct sections using markdown headers. Under each header, write a full, comprehensive paragraph of at least 4-5 sentences. Do NOT use bullet points or lists.\n\n"
            "### 1. Current Threat Landscape (Executive Summary)\n"
            "(Write a detailed paragraph explaining what the current anomalies mean in plain English. Describe what the attackers seem to be doing right now without using technical jargon or codes. Focus on the 'who' and 'what'.)\n\n"
            "### 2. The Attacker's Playbook (Logical Progression)\n"
            "(Write a detailed paragraph explaining what the attacker's likely next move is. If they succeed with their current activities, what will they try to do next? Explain this using a real-world analogy if helpful, such as 'like a burglar checking windows before trying the door'.)\n\n"
            "### 3. Predicted Business Impact & Recommended Focus\n"
            "(Write a detailed paragraph predicting the ultimate goal of the attacker (e.g., stealing data, taking systems offline) and the potential impact on the organization. Conclude with what the security team should be prioritizing to stop them.)"
        )
        
        payload = {
            "model": settings.QWEN_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 1500
        }
        
        self.stdout.write(self.style.SUCCESS(f"Sending {len(alerts)} alerts to Qwen..."))
        
        import httpx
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
            
        report = PredictiveAnalysisReport.objects.create(
            analysis=analysis,
            alerts_analyzed=len(alerts)
        )
        self.stdout.write(self.style.SUCCESS(f"Successfully generated PredictiveAnalysisReport {report.id}"))
