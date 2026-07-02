import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'syndicate4.settings')
django.setup()

from apps.auth_app.models import SOCUser

# Delete existing admin if any
SOCUser.objects.filter(service_number='admin').delete()

# Create superuser
user = SOCUser.objects.create_superuser(
    service_number='admin',
    email='admin@ngao.soc',
    password='AdminPassword123!',
)
user.name = 'System Admin'
user.is_verified = True
user.save()

print("Superuser 'admin' created successfully with password 'AdminPassword123!'")
