from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView, TokenBlacklistView
from .views import (
    UserMeView, admin_sso_form, ChangePasswordView,
    RegisterView, ConfirmEmailView, LoginStep1View, 
    RequestOTPView, LoginStep2View,
    ForgotPasswordView, VerifyPasswordResetCodeView, ResetPasswordView,
    ValidateResetTokenView
)

urlpatterns = [
    path('register/', RegisterView.as_view(), name='register'),
    path('confirm-email/<str:token>/', ConfirmEmailView.as_view(), name='confirm_email'),
    path('login/', LoginStep1View.as_view(), name='login_step1'),
    path('request-otp/', RequestOTPView.as_view(), name='request_otp'),
    path('login-2fa/', LoginStep2View.as_view(), name='login_step2'),
    path('admin-sso/', admin_sso_form, name='admin_sso'),
    path('refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('logout/', TokenBlacklistView.as_view(), name='token_blacklist'),
    path('me/', UserMeView.as_view(), name='user_me'),
    path('password/change/', ChangePasswordView.as_view(), name='change_password'),
    path('forgot-password/', ForgotPasswordView.as_view(), name='forgot_password'),
    path('forgot-password/verify/', VerifyPasswordResetCodeView.as_view(), name='verify_password_reset_code'),
    path('reset-password/', ResetPasswordView.as_view(), name='reset_password'),
    path('reset-password/validate/', ValidateResetTokenView.as_view(), name='validate_reset_token'),
]
