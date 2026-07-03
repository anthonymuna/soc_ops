from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView, TokenBlacklistView
from .views import (
    UserMeView, admin_sso_form, ChangePasswordView,
    RegisterView, VerifyEmailView, LoginStep1View, 
    RequestOTPView, LoginStep2View,
    ForgotPasswordRequestView, VerifyPasswordResetOTPView, ConfirmPasswordResetView
)

urlpatterns = [
    path('register/', RegisterView.as_view(), name='register'),
    path('verify-email/<str:token>/', VerifyEmailView.as_view(), name='verify_email'),
    path('login/', LoginStep1View.as_view(), name='login_step1'),
    path('request-otp/', RequestOTPView.as_view(), name='request_otp'),
    path('login-2fa/', LoginStep2View.as_view(), name='login_step2'),
    path('admin-sso/', admin_sso_form, name='admin_sso'),
    path('refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('logout/', TokenBlacklistView.as_view(), name='token_blacklist'),
    path('me/', UserMeView.as_view(), name='user_me'),
    path('password/change/', ChangePasswordView.as_view(), name='change_password'),
    path('password-reset/request/', ForgotPasswordRequestView.as_view(), name='password_reset_request'),
    path('password-reset/verify/', VerifyPasswordResetOTPView.as_view(), name='password_reset_verify'),
    path('password-reset/confirm/', ConfirmPasswordResetView.as_view(), name='password_reset_confirm'),
]
