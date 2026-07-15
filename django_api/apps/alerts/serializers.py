from rest_framework import serializers
from .models import AlertFeedback, Asset, BlockedIP, PendingAction

class AlertFeedbackSerializer(serializers.ModelSerializer):
    class Meta:
        model = AlertFeedback
        fields = '__all__'

class PendingActionSerializer(serializers.ModelSerializer):
    class Meta:
        model = PendingAction
        fields = '__all__'


class AssetSerializer(serializers.ModelSerializer):
    site_name = serializers.ReadOnlyField(source='site.name')

    class Meta:
        model = Asset
        fields = '__all__'

