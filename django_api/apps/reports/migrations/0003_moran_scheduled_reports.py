import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("reports", "0002_dailyreport_chart_data"),
    ]

    operations = [
        migrations.CreateModel(
            name="Site",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=100, unique=True)),
                ("location", models.CharField(blank=True, max_length=150)),
                ("country", models.CharField(blank=True, max_length=100)),
                ("subnet_cidrs", models.JSONField(blank=True, default=list)),
                ("manager_email", models.EmailField(blank=True, max_length=254)),
                ("is_active", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.CreateModel(
            name="ScheduledReportLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("report_window", models.CharField(choices=[("2pm", "2:00 PM Report"), ("8pm", "8:00 PM Report")], max_length=10)),
                ("incident_count", models.IntegerField(default=0)),
                ("recipients", models.JSONField(default=list)),
                ("recipients_sent", models.IntegerField(default=0)),
                ("recipients_failed", models.IntegerField(default=0)),
                ("generation_success", models.BooleanField(default=False)),
                ("error_message", models.TextField(blank=True)),
                ("body_preview", models.TextField(blank=True)),
                ("triggered_at", models.DateTimeField(auto_now_add=True)),
                ("site", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="scheduled_report_logs", to="reports.site")),
            ],
            options={"ordering": ["-triggered_at"]},
        ),
        migrations.CreateModel(
            name="ReportRecipient",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=100)),
                ("email", models.EmailField(max_length=254)),
                ("scope_type", models.CharField(choices=[("org_wide", "Org-Wide"), ("site", "Site")], default="org_wide", max_length=20)),
                ("receives_2pm", models.BooleanField(default=True)),
                ("receives_8pm", models.BooleanField(default=True)),
                ("is_active", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("site", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name="report_recipients", to="reports.site")),
            ],
            options={"ordering": ["name"]},
        ),
    ]
