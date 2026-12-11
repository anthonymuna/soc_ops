from django.core.management.base import BaseCommand

from apps.alerts.taxii import ingest_taxii


class Command(BaseCommand):
    help = "Pull indicators from a TAXII 2.1 collection when configured"

    def handle(self, *args, **options):
        result = ingest_taxii()
        self.stdout.write(str(result))
