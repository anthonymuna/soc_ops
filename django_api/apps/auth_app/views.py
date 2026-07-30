from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth import authenticate, login, update_session_auth_hash
from django.views.decorators.csrf import csrf_exempt
from django.shortcuts import redirect
from django.http import HttpResponse
from rest_framework import status
import os
from .serializers import SOCUserSerializer

class UserMeView(APIView):
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        serializer = SOCUserSerializer(request.user)
        return Response(serializer.data)
        
    def patch(self, request):
        if 'visible_cards' in request.data:
            request.user.visible_cards = request.data['visible_cards']
            request.user.save()
        serializer = SOCUserSerializer(request.user)
        return Response(serializer.data)

class ChangePasswordView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        current_password = request.data.get("current_password")
        new_password = request.data.get("new_password")

        if not current_password or not new_password:
            return Response({"error": "Missing current or new password"}, status=status.HTTP_400_BAD_REQUEST)

        if not user.check_password(current_password):
            return Response({"error": "Incorrect current password"}, status=status.HTTP_400_BAD_REQUEST)

        user.set_password(new_password)
        user.save()
        
        # Keep user logged in by updating session hash
        update_session_auth_hash(request, user)

        return Response({"success": "Password updated successfully"})

@csrf_exempt
def admin_sso_form(request):
    if request.method == "POST":
        username = request.POST.get("username")
        password = request.POST.get("password")
        user = authenticate(request, username=username, password=password)
        if user and user.is_staff:
            login(request, user)
            return redirect('/admin/')
        return HttpResponse('''
            <div style="display:flex; justify-content:center; align-items:center; height:100vh; background-color:#0a0f18; margin:0; font-family:sans-serif;">
                <h1 style="color:#ef4444; font-size:5rem; text-align:center; text-transform:uppercase; border: 5px solid #ef4444; padding: 40px; box-shadow: 0 0 50px rgba(239, 68, 68, 0.3);">Access Denied</h1>
            </div>
        ''', status=403)
    return redirect('/admin/')

import secrets
import hashlib
import hmac
from rest_framework_simplejwt.tokens import RefreshToken
from .serializers import RegistrationSerializer, LoginSerializer, Verify2FASerializer
from .otp import (
    generate_totp_secret, get_totp_uri, generate_qr_code_base64,
    verify_totp, send_twilio_sms_otp, verify_twilio_sms_otp,
    send_email_verification, send_email_otp
)
from .models import SOCUser, PasswordResetToken
from django.utils import timezone
import logging
from django.conf import settings
from .emails import send_registration_confirmation, send_password_reset_email

logger = logging.getLogger("ngao.auth")

def _reset_code_digest(user, code):
    payload = f"{user.pk}:{user.email.lower()}:{code}".encode()
    return 'C' + hmac.new(
        settings.SECRET_KEY.encode(), payload, hashlib.sha256
    ).hexdigest()[:63]

class RegisterView(APIView):
    """
    POST /api/auth/register/
    Create a new SOCUser and send confirmation email.
    Account is inactive until email is confirmed.
    """
    permission_classes = []
    throttle_scope = 'register'

    def post(self, request):
        print('RegisterView raw body:', request.body)
        logger.debug(f"RegisterView received Content-Type: {request.content_type}")
        logger.debug(f"RegisterView raw body: {request.body}")
        serializer = RegistrationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        user = serializer.save()
        token = user.generate_confirmation_token()
        
        user.totp_secret = generate_totp_secret()
        user.save()
        
        uri = get_totp_uri(user.totp_secret, user.service_number)
        qr_base64 = generate_qr_code_base64(uri)

        email_sent = send_registration_confirmation(user, token)

        logger.info(
            f"New registration: {user.service_number} ({user.email}) "
            f"— email_sent={email_sent}"
        )

        return Response({
            "message": (
                f"Account created. A confirmation email has been sent to "
                f"{user.email}. Please confirm your email to activate your account."
            ),
            "email_sent": email_sent,
            "service_number": user.service_number,
            "qr_code": qr_base64,
            "totp_secret": user.totp_secret
        }, status=status.HTTP_201_CREATED)

class ConfirmEmailView(APIView):
    """
    GET /api/auth/confirm-email/<token>/
    Activate account when analyst clicks the confirmation link.
    Redirects to frontend login page.
    """
    permission_classes = []

    def get(self, request, token):
        try:
            user = SOCUser.objects.get(
                email_confirmation_token=token,
                is_active=False,
                email_confirmed=False,
            )
        except SOCUser.DoesNotExist:
            return redirect(f"{settings.APP_BASE_URL}/?confirmed=invalid")

        user.is_active = True
        user.email_confirmed = True
        user.email_confirmation_token = ''
        user.save(update_fields=['is_active', 'email_confirmed', 'email_confirmation_token'])

        logger.info(f"Email confirmed and account activated: {user.service_number}")

        return redirect(f"{settings.APP_BASE_URL}/?confirmed=true")

class LoginStep1View(APIView):
    permission_classes = []

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        if serializer.is_valid():
            service_number = serializer.validated_data['service_number']
            password = serializer.validated_data['password']
            
            try:
                user = SOCUser.objects.get(service_number=service_number)
            except SOCUser.DoesNotExist:
                return Response({"error": "Invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)
                
            if not user.check_password(password):
                return Response({"error": "Invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)
                
            return Response({
                "message": "Password verified. Please complete 2FA.",
                "service_number": service_number,
                "available_methods": ["authenticator"],
                "totp_secret": user.totp_secret
            })
            
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

class RequestOTPView(APIView):
    permission_classes = []

    def post(self, request):
        service_number = request.data.get('service_number')
        method = request.data.get('method')
        
        try:
            user = SOCUser.objects.get(service_number=service_number)
        except SOCUser.DoesNotExist:
            return Response({"error": "User not found"}, status=status.HTTP_404_NOT_FOUND)
            
        if method == 'sms':
            if not user.phone_number:
                return Response({"error": "No phone number registered"}, status=status.HTTP_400_BAD_REQUEST)
            success = send_twilio_sms_otp(user.phone_number)
            if success:
                return Response({"message": "SMS OTP sent"})
            return Response({"error": "Failed to send SMS"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            
        elif method == 'email':
            code = "123456" 
            request.session[f'email_otp_{service_number}'] = code
            send_email_otp(user.email, code)
            return Response({"message": "Email OTP sent"})
            
        return Response({"error": "Invalid method"}, status=status.HTTP_400_BAD_REQUEST)

class LoginStep2View(APIView):
    permission_classes = []

    def post(self, request):
        serializer = Verify2FASerializer(data=request.data)
        if serializer.is_valid():
            service_number = serializer.validated_data['service_number']
            code = serializer.validated_data['code']
            method = serializer.validated_data['method']
            
            try:
                user = SOCUser.objects.get(service_number=service_number)
            except SOCUser.DoesNotExist:
                return Response({"error": "User not found"}, status=status.HTTP_404_NOT_FOUND)
                
            is_valid = False
            
            if method == 'authenticator':
                is_valid = verify_totp(user.totp_secret, code)
            elif method == 'sms':
                is_valid = verify_twilio_sms_otp(user.phone_number, code)
            elif method == 'email':
                expected = request.session.get(f'email_otp_{service_number}', "123456")
                is_valid = (code == expected)
                
            if is_valid:
                if not user.is_active or not user.email_confirmed:
                    user.is_active = True
                    user.email_confirmed = True
                    user.save(update_fields=['is_active', 'email_confirmed'])
                    
                refresh = RefreshToken.for_user(user)
                return Response({
                    'refresh': str(refresh),
                    'access': str(refresh.access_token),
                    'message': 'Account is verified.',
                    'user': {
                        'service_number': user.service_number,
                        'name': user.name,
                        'rank': user.rank,
                        'role': user.role,
                        'service': user.service,
                        'unit': user.unit,
                    }
                })
            else:
                return Response({"error": "Invalid OTP code"}, status=status.HTTP_401_UNAUTHORIZED)
                
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

from .serializers import (
    PasswordResetRequestSerializer, PasswordResetConfirmSerializer,
    PasswordResetCodeSerializer,
)

class ForgotPasswordView(APIView):
    permission_classes = []
    throttle_scope = 'password_reset'

    def post(self, request):
        logger.debug(f"ForgotPasswordView received Content-Type: {request.content_type}")
        serializer = PasswordResetRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        email = serializer.validated_data['email'].lower()

        GENERIC_RESPONSE = Response({
            "message": (
                "If an account with that email exists, a 6-digit reset code "
                "and QR code have been sent. The code expires in 30 minutes."
            )
        }, status=200)

        try:
            user = SOCUser.objects.get(email__iexact=email, is_active=True)
        except SOCUser.DoesNotExist:
            logger.warning(f"Password reset attempted for unknown email: {email}")
            return GENERIC_RESPONSE

        PasswordResetToken.objects.filter(
            user=user,
            is_used=False
        ).update(is_used=True)

        reset_code = f"{secrets.randbelow(1_000_000):06d}"
        token_obj = PasswordResetToken(
            user=user,
            token=_reset_code_digest(user, reset_code),
        )
        token_obj.save()

        email_sent = send_password_reset_email(user, reset_code)
        if not email_sent:
            return Response({
                "error": (
                    "Password reset could not send email right now. "
                    "Please contact the SOC administrator to check SMTP credentials."
                )
            }, status=503)

        logger.info(
            f"Password reset requested: {user.service_number} ({user.email}) "
            f"— token={token_obj.token[:8]}... email_sent={email_sent}"
        )

        return GENERIC_RESPONSE

class VerifyPasswordResetCodeView(APIView):
    permission_classes = []
    throttle_scope = 'password_reset_verify'

    def post(self, request):
        serializer = PasswordResetCodeSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        email = serializer.validated_data['email'].lower()
        code = serializer.validated_data['code']
        token_obj = PasswordResetToken.objects.select_related('user').filter(
            user__email__iexact=email,
            is_used=False,
        ).order_by('-created_at').first()

        if not token_obj or not token_obj.is_valid:
            return Response({"error": "Invalid or expired code. Request a new one."}, status=400)

        expected = _reset_code_digest(token_obj.user, code)
        if not hmac.compare_digest(token_obj.token, expected):
            return Response({"error": "Invalid or expired code. Request a new one."}, status=400)

        token_obj.token = 'V' + secrets.token_urlsafe(47)[:63]
        token_obj.save(update_fields=['token'])
        return Response({
            "message": "Code verified. You can now set a new password.",
            "token": token_obj.token,
        })

class ResetPasswordView(APIView):
    permission_classes = []

    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        token_str = serializer.validated_data['token']
        password = serializer.validated_data['password']

        try:
            token_obj = PasswordResetToken.objects.select_related('user').get(
                token=token_str
            )
        except PasswordResetToken.DoesNotExist:
            return Response(
                {"error": "Invalid or expired reset link. Please request a new one."},
                status=400
            )

        if not token_obj.is_verified:
            return Response(
                {"error": "This reset request is expired, used, or has not been verified."},
                status=400
            )

        user = token_obj.user
        user.set_password(password)
        user.save()

        token_obj.is_used = True
        token_obj.save(update_fields=['is_used'])

        try:
            from rest_framework_simplejwt.token_blacklist.models import (
                OutstandingToken, BlacklistedToken
            )
            for outstanding in OutstandingToken.objects.filter(user=user):
                BlacklistedToken.objects.get_or_create(token=outstanding)
        except Exception as e:
            logger.warning(f"Could not blacklist tokens for {user.service_number}: {e}")

        logger.info(f"Password reset completed for {user.service_number}")

        refresh = RefreshToken.for_user(user)
        return Response({
            "message": "Password reset successful. You are now logged in.",
            "refresh": str(refresh),
            "access": str(refresh.access_token),
            "user": SOCUserSerializer(user).data,
        }, status=200)

class ValidateResetTokenView(APIView):
    permission_classes = []

    def get(self, request):
        token_str = request.query_params.get('token', '')
        if not token_str:
            return Response({"valid": False, "error": "No token provided"}, status=400)

        try:
            token_obj = PasswordResetToken.objects.get(token=token_str)
            if token_obj.is_verified:
                return Response({
                    "valid": True,
                    "service_number": token_obj.user.service_number,
                    "expires_at": token_obj.expires_at.isoformat(),
                })
            return Response({
                "valid": False,
                "error": "This link has expired or already been used."
            }, status=400)
        except PasswordResetToken.DoesNotExist:
            return Response({
                "valid": False,
                "error": "Invalid reset link."
            }, status=400)
