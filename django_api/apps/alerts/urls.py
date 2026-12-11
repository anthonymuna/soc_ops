from django.urls import path
from .views import (
    AlertsListView, AlertDetailView, AlertFeedbackView, AlertReportView, 
    PredictiveAnalysisView, ThreatIntelligenceView, ThreatActorDetailView, 
    WhitelistIPView, TriggerEnrichmentView, ThreatIntelStatsView, RawLogsListView,
    AssetListView, AssetCriticalityMapView, TriggerAssetSyncView, VulnerabilityIngestView,
    ExecutiveDashboardView, CampaignsView, WazuhAgentsView,
    ThreatIndicatorListView, TaxiiIngestView,
)

urlpatterns = [
    path('', AlertsListView.as_view(), name='alerts-list'),
    path('raw-logs/', RawLogsListView.as_view(), name='raw-logs-list'),
    path('predictive-analysis/', PredictiveAnalysisView.as_view(), name='predictive-analysis'),
    path('executive-dashboard/', ExecutiveDashboardView.as_view(), name='executive-dashboard'),
    path('campaigns/', CampaignsView.as_view(), name='campaigns'),
    path('wazuh/agents/', WazuhAgentsView.as_view(), name='wazuh-agents'),
    path('assets/', AssetListView.as_view(), name='asset-list'),
    path('assets/criticality-map/', AssetCriticalityMapView.as_view(), name='asset-criticality-map'),
    path('assets/sync/', TriggerAssetSyncView.as_view(), name='asset-sync'),
    path('vulnerabilities/ingest/', VulnerabilityIngestView.as_view(), name='vuln-ingest'),
    path('ti/', ThreatIntelligenceView.as_view(), name='threat-intelligence'),
    path('ti/stats/', ThreatIntelStatsView.as_view(), name='threat-intel-stats'),
    path('ti/enrich/', TriggerEnrichmentView.as_view(), name='trigger-enrichment'),
    path('ti/indicators/', ThreatIndicatorListView.as_view(), name='ti-indicators'),
    path('ti/taxii/', TaxiiIngestView.as_view(), name='taxii-ingest'),
    path('ti/<str:ip>/', ThreatActorDetailView.as_view(), name='threat-actor-detail'),
    path('ti/<str:ip>/whitelist/', WhitelistIPView.as_view(), name='whitelist-ip'),
    path('<str:pk>/', AlertDetailView.as_view(), name='alert-detail'),
    path('<str:pk>/feedback/', AlertFeedbackView.as_view(), name='alert-feedback'),
    path('<str:pk>/report/', AlertReportView.as_view(), name='alert-report'),
]
