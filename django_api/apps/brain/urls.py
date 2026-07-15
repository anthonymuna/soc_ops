from django.urls import path
from .views import TriageListView, TriageApproveView, TriageDismissView, ChatProxyView, ChatNonStreamProxyView, HealthProxyView

urlpatterns = [
    path('triage/', TriageListView.as_view(), name='triage-list'),
    path('triage/<str:triage_id>/approve/', TriageApproveView.as_view(), name='triage-approve'),
    path('triage/<str:triage_id>/dismiss/', TriageDismissView.as_view(), name='triage-dismiss'),
    path('ask/', ChatProxyView.as_view(), name='brain-ask'),
    path('chat/', ChatNonStreamProxyView.as_view(), name='brain-chat-nonstream'),
    path('health/', HealthProxyView.as_view(), name='brain-health'),
]
