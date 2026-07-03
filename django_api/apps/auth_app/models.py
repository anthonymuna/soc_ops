from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.db import models

class SOCUserManager(BaseUserManager):
    use_in_migrations = True

    def _create_user(self, service_number, password, **extra_fields):
        if not service_number:
            raise ValueError('The given service number must be set')
        user = self.model(service_number=service_number, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(self, service_number, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', False)
        extra_fields.setdefault('is_superuser', False)
        return self._create_user(service_number, password, **extra_fields)

    def create_superuser(self, service_number, password, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)

        if extra_fields.get('is_staff') is not True:
            raise ValueError('Superuser must have is_staff=True.')
        if extra_fields.get('is_superuser') is not True:
            raise ValueError('Superuser must have is_superuser=True.')

        return self._create_user(service_number, password, **extra_fields)


class SOCUser(AbstractUser):
    SERVICE_CHOICES = [
        ('Kenya Army', 'Kenya Army'),
        ('Kenya Navy', 'Kenya Navy'),
        ('Kenya Airforce', 'Kenya Airforce'),
    ]
    ROLE_CHOICES = [
        ('Soc Analyst', 'Soc Analyst'),
        ('Soldier', 'Soldier'),
        ('Executive', 'Executive'),
    ]

    username = None
    service_number = models.CharField(max_length=50, unique=True)
    name = models.CharField(max_length=255, blank=True)
    rank = models.CharField(max_length=50, blank=True)
    service = models.CharField(max_length=50, choices=SERVICE_CHOICES, blank=True)
    unit = models.CharField(max_length=100, blank=True)
    role = models.CharField(max_length=50, choices=ROLE_CHOICES, blank=True)
    phone_number = models.CharField(max_length=20, blank=True)
    
    is_verified = models.BooleanField(default=False)
    totp_secret = models.CharField(max_length=32, blank=True)
    
    visible_cards = models.JSONField(default=list, blank=True)

    USERNAME_FIELD = 'service_number'
    REQUIRED_FIELDS = []

    objects = SOCUserManager()

    def __str__(self):
        return f"{self.service_number} - {self.name}"

class PasswordResetToken(models.Model):
    user = models.ForeignKey(SOCUser, on_delete=models.CASCADE)
    token_hash = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    attempts_left = models.IntegerField(default=3)
    is_verified = models.BooleanField(default=False)
    
    def __str__(self):
        return f"Reset Token for {self.user.service_number}"
