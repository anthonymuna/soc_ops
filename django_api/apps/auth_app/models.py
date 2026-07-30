from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.db import models
import secrets
from django.utils import timezone
from datetime import timedelta
from django.conf import settings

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
    email_confirmed = models.BooleanField(default=False)
    email_confirmation_token = models.CharField(max_length=64, blank=True, db_index=True)

    USERNAME_FIELD = 'service_number'
    REQUIRED_FIELDS = ['email']

    objects = SOCUserManager()

    def generate_confirmation_token(self):
        self.email_confirmation_token = secrets.token_urlsafe(48)
        self.save(update_fields=['email_confirmation_token'])
        return self.email_confirmation_token

    def __str__(self):
        return f"{self.service_number} - {self.name}"

class PasswordResetToken(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='reset_tokens'
    )
    token = models.CharField(max_length=64, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    is_used = models.BooleanField(default=False)

    class Meta:
        ordering = ['-created_at']

    def save(self, *args, **kwargs):
        if not self.token:
            self.token = secrets.token_urlsafe(48)
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(minutes=30)
        super().save(*args, **kwargs)

    @property
    def is_valid(self):
        return not self.is_used and self.expires_at > timezone.now()

    @property
    def is_verified(self):
        return self.is_valid and self.token.startswith('V')

    def __str__(self):
        return f"ResetToken({self.user.service_number}, expires={self.expires_at}, used={self.is_used})"
