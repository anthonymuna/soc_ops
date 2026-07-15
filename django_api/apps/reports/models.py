from django.db import models
from django.conf import settings
import ipaddress

class ReportJob(models.Model):
    requested_at = models.DateTimeField(auto_now_add=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    hours = models.IntegerField(default=24)
    status = models.CharField(max_length=20, default='pending')
    completed_at = models.DateTimeField(null=True)


class DailyReport(models.Model):
    title = models.CharField(max_length=200)
    generated_at = models.DateTimeField(auto_now_add=True)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    content = models.TextField()  # Markdown generated report content
    hours_covered = models.IntegerField(default=24)
    chart_data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ['-generated_at']

    def __str__(self):
        return f"{self.title} - {self.generated_at.strftime('%Y-%m-%d')}"


class Site(models.Model):
    name = models.CharField(max_length=100, unique=True)
    location = models.CharField(max_length=150, blank=True)
    country = models.CharField(max_length=100, blank=True)
    subnet_cidrs = models.JSONField(default=list, blank=True)
    manager_email = models.EmailField(blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def matches_ip(self, ip: str) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for cidr in self.subnet_cidrs or []:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False


class ReportRecipient(models.Model):
    SCOPE_TYPES = [("org_wide", "Org-Wide"), ("site", "Site")]

    name = models.CharField(max_length=100)
    email = models.EmailField()
    scope_type = models.CharField(max_length=20, choices=SCOPE_TYPES, default="org_wide")
    site = models.ForeignKey(Site, on_delete=models.CASCADE, null=True, blank=True, related_name="report_recipients")
    receives_2pm = models.BooleanField(default=True)
    receives_8pm = models.BooleanField(default=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        scope = self.site.name if self.site else "Org-Wide"
        return f"{self.name} <{self.email}> [{scope}]"


class ScheduledReportLog(models.Model):
    REPORT_WINDOWS = [("2pm", "2:00 PM Report"), ("8pm", "8:00 PM Report")]

    report_window = models.CharField(max_length=10, choices=REPORT_WINDOWS)
    incident_count = models.IntegerField(default=0)
    recipients = models.JSONField(default=list)
    recipients_sent = models.IntegerField(default=0)
    recipients_failed = models.IntegerField(default=0)
    generation_success = models.BooleanField(default=False)
    error_message = models.TextField(blank=True)
    body_preview = models.TextField(blank=True)
    site = models.ForeignKey(Site, on_delete=models.SET_NULL, null=True, blank=True, related_name="scheduled_report_logs")
    triggered_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-triggered_at"]

    def __str__(self):
        status = "OK" if self.generation_success else "FAILED"
        return f"[{status}] {self.report_window} - {self.triggered_at}"
