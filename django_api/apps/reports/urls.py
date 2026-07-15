from django.urls import path
from .views import (
    ReportDownloadView, DailyReportListView, DailyReportDetailView,
    ManagementDashboardView, ScheduledReportArchiveView, ScheduledReportDownloadView,
    SiteListView, TriggerMoranReportView
)

urlpatterns = [
    path('', ReportDownloadView.as_view(), name='report-download'),
    path('daily/', DailyReportListView.as_view(), name='daily-report-list'),
    path('daily/<int:pk>/', DailyReportDetailView.as_view(), name='daily-report-detail'),
    path('sites/', SiteListView.as_view(), name='site-list'),
    path('trigger-moran/', TriggerMoranReportView.as_view(), name='trigger-moran-report'),
    path('scheduled/archive/', ScheduledReportArchiveView.as_view(), name='scheduled-report-archive'),
    path('scheduled/<int:pk>/download/', ScheduledReportDownloadView.as_view(), name='scheduled-report-download'),
    path('management/summary/', ManagementDashboardView.as_view(), name='management-dashboard'),
]
