from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers
from .models import SOCUser

SENIOR_RANKS = {"MAJ", "LT COL", "COL", "BRIG", "MAJ GEN", "LT GEN", "GEN"}

class SOCUserSerializer(serializers.ModelSerializer):
    class Meta:
        model = SOCUser
        fields = [
            'id', 'service_number', 'name', 'email', 'rank', 
            'service', 'unit', 'role', 'phone_number', 
            'is_staff', 'visible_cards', 'is_verified'
        ]

class RegistrationSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)
    confirm_password = serializers.CharField(write_only=True)

    class Meta:
        model = SOCUser
        fields = [
            'service_number', 'name', 'rank', 'service', 
            'unit', 'role', 'email', 'phone_number', 
            'password', 'confirm_password'
        ]
        extra_kwargs = {
            'email': {'required': True},
            'name':  {'required': True},
        }

    def validate_email(self, value):
        if SOCUser.objects.filter(email__iexact=value).exists():
            raise serializers.ValidationError(
                "An account with this email address already exists.")
        return value.lower()

    def validate_service_number(self, value):
        if SOCUser.objects.filter(service_number__iexact=value).exists():
            raise serializers.ValidationError(
                "This service number is already registered.")
        return value

    def validate(self, data):
        if data.get('password') != data.get('confirm_password'):
            raise serializers.ValidationError({"confirm_password": "Passwords do not match."})
        rank = (data.get('rank') or '').upper().strip()
        role = (data.get('role') or '').strip()
        if role == 'Executive' and rank not in SENIOR_RANKS:
            raise serializers.ValidationError({
                "role": "Executive Dashboard access is only available for MAJ and above."
            })
        try:
            validate_password(data.get('password'))
        except DjangoValidationError as e:
            raise serializers.ValidationError({"password": list(e.messages)})
        return data

    def create(self, validated_data):
        validated_data.pop('confirm_password', None)
        password = validated_data.pop('password')
        user = SOCUser(
            **validated_data,
            is_active=False,
            email_confirmed=False,
        )
        user.set_password(password)
        user.save()
        return user

class LoginSerializer(serializers.Serializer):
    service_number = serializers.CharField()
    password = serializers.CharField(write_only=True)

class Verify2FASerializer(serializers.Serializer):
    service_number = serializers.CharField()
    code = serializers.CharField()
    method = serializers.ChoiceField(choices=['authenticator', 'sms', 'email'])

class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()

class PasswordResetConfirmSerializer(serializers.Serializer):
    token = serializers.CharField()
    password = serializers.CharField(write_only=True, min_length=8)
    password2 = serializers.CharField(write_only=True)

    def validate(self, data):
        if data['password'] != data['password2']:
            raise serializers.ValidationError(
                {"password2": "Passwords do not match."})
        try:
            validate_password(data['password'])
        except DjangoValidationError as e:
            raise serializers.ValidationError({"password": list(e.messages)})
        return data

class PasswordResetCodeSerializer(serializers.Serializer):
    email = serializers.EmailField()
    code = serializers.RegexField(
        r'^\d{6}$',
        error_messages={'invalid': 'Enter the 6-digit code from your email.'},
    )
