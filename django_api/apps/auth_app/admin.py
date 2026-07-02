from django import forms
from django.contrib import admin
from .models import SOCUser

CARD_CHOICES = [
    ('stat_logs', 'Logs Scanned (Stat)'),
    ('stat_alerts', 'ML Alerts (Stat)'),
    ('stat_critical', 'Critical Alerts (Stat)'),
    ('stat_high', 'High Alerts (Stat)'),
    ('stat_session', 'Session Alerts (Stat)'),
    ('stat_model', 'Model Status (Stat)'),
    ('timeline', 'Timeline Chart'),
    ('heatmap', 'MITRE Heatmap'),
    ('alert_feed', 'Alert Feed'),
    ('alert_map', 'Geo Map'),
    ('model_status', 'Detailed Model Status'),
    ('class_breakdown', 'Attack Class Breakdown'),
]

class SOCUserForm(forms.ModelForm):
    visible_cards = forms.MultipleChoiceField(
        choices=CARD_CHOICES,
        required=False,
        widget=forms.CheckboxSelectMultiple,
        help_text="Select the dashboard cards this user is allowed to see."
    )

    class Meta:
        model = SOCUser
        fields = '__all__'

    def clean_visible_cards(self):
        return list(self.cleaned_data.get('visible_cards', []))

class SOCUserAdmin(admin.ModelAdmin):
    form = SOCUserForm
    list_display = ('service_number', 'name', 'rank', 'service', 'role', 'is_staff', 'is_verified')
    ordering = ('service_number',)
    search_fields = ('service_number', 'name', 'email')
    fieldsets = (
        (None, {'fields': ('service_number', 'password')}),
        ('Personal info', {'fields': ('name', 'email', 'phone_number')}),
        ('Military info', {'fields': ('rank', 'service', 'unit', 'role')}),
        ('Permissions', {
            'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions'),
        }),
        ('Important dates', {'fields': ('last_login', 'date_joined')}),
        ('Security', {'fields': ('is_verified', 'totp_secret')}),
        ('Dashboard Configuration', {'fields': ('visible_cards',)}),
    )

admin.site.register(SOCUser, SOCUserAdmin)
