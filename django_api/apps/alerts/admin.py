from django.contrib import admin

from .models import Asset


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ("hostname", "ip_address", "criticality", "site", "is_active", "last_seen")
    list_filter = ("criticality", "site", "is_active")
    search_fields = ("hostname", "ip_address", "wazuh_agent_id", "owner_name", "owner_email")
