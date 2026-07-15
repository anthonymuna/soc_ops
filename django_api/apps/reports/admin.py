from django.contrib import admin

from .models import DailyReport, ReportJob, ReportRecipient, ScheduledReportLog, Site


@admin.register(Site)
class SiteAdmin(admin.ModelAdmin):
    list_display = ("name", "location", "country", "manager_email", "is_active")
    list_filter = ("country", "is_active")
    search_fields = ("name", "location", "manager_email")


@admin.register(ReportRecipient)
class ReportRecipientAdmin(admin.ModelAdmin):
    list_display = ("name", "email", "scope_type", "site", "receives_2pm", "receives_8pm", "is_active")
    list_filter = ("scope_type", "receives_2pm", "receives_8pm", "is_active")
    search_fields = ("name", "email")


@admin.register(ScheduledReportLog)
class ScheduledReportLogAdmin(admin.ModelAdmin):
    list_display = ("report_window", "site", "incident_count", "recipients_sent", "recipients_failed", "generation_success", "triggered_at")
    list_filter = ("report_window", "site", "generation_success")
    readonly_fields = ("triggered_at",)


admin.site.register(ReportJob)
admin.site.register(DailyReport)
