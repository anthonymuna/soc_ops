from rest_framework import serializers
from .models import SOCUser

class SOCUserSerializer(serializers.ModelSerializer):
    class Meta:
        model = SOCUser
        fields = [
            'id', 'service_number', 'name', 'email', 'rank', 
            'service', 'unit', 'role', 'phone_number', 
            'is_staff', 'visible_cards', 'is_verified'
        ]

class RegistrationSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True)
    confirm_password = serializers.CharField(write_only=True)

    class Meta:
        model = SOCUser
        fields = [
            'service_number', 'name', 'rank', 'service', 
            'unit', 'role', 'email', 'phone_number', 
            'password', 'confirm_password'
        ]

    def validate(self, data):
        if data.get('password') != data.get('confirm_password'):
            raise serializers.ValidationError({"password": "Passwords do not match."})
        return data

    def create(self, validated_data):
        validated_data.pop('confirm_password', None)
        password = validated_data.pop('password')
        user = SOCUser(**validated_data)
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
