import os
import django
import sys

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ngao_api.settings')
django.setup()

from django.core.mail import send_mail

try:
    send_mail(
        subject='Test from NGAO SOC',
        message='This is a test email to confirm SMTP configuration.',
        from_email='noreply@ngaosoc.com',
        recipient_list=['muna.anthony.kamau@gmail.com'],
        fail_silently=False,
    )
    print("SUCCESS: Test email sent successfully!")
except Exception as e:
    print(f"FAILED: {e}")
    sys.exit(1)
