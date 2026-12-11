from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("alerts", "0003_asset"),
    ]

    operations = [
        migrations.CreateModel(
            name="ThreatIndicator",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("stix_id", models.CharField(max_length=256, unique=True)),
                ("indicator_type", models.CharField(default="indicator", max_length=64)),
                ("name", models.CharField(blank=True, max_length=300)),
                ("pattern", models.TextField(blank=True)),
                ("value", models.CharField(blank=True, db_index=True, max_length=255)),
                ("source", models.CharField(blank=True, max_length=200)),
                ("valid_from", models.DateTimeField(blank=True, null=True)),
                ("ingested_at", models.DateTimeField(auto_now=True)),
                ("raw", models.JSONField(blank=True, default=dict)),
            ],
            options={"ordering": ["-ingested_at"]},
        ),
    ]
