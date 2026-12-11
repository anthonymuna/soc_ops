from django.contrib import admin

from .models import Asset, ThreatIndicator


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ("hostname", "ip_address", "criticality", "site", "is_active", "last_seen")
    list_filter = ("criticality", "site", "is_active")
    search_fields = ("hostname", "ip_address", "wazuh_agent_id", "owner_name", "owner_email")


@admin.register(ThreatIndicator)
class ThreatIndicatorAdmin(admin.ModelAdmin):
    list_display = ("value", "name", "indicator_type", "source", "ingested_at")
    search_fields = ("value", "name", "stix_id", "pattern", "source")
    list_filter = ("indicator_type", "source")
