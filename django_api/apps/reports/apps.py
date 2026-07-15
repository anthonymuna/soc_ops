from django.apps import AppConfig

class ReportsConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'apps.reports'

    def ready(self):
        import os
        if os.environ.get("DJANGO_SKIP_WORKER") == "1":
            return
        try:
            from .scheduler import start_scheduler
            start_scheduler()
        except Exception as e:
            print(f"[ReportsConfig] Failed to start MORAN CSOC scheduler: {e}", flush=True)
