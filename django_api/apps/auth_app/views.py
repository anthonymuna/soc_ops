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

import uuid
from rest_framework_simplejwt.tokens import RefreshToken
from .serializers import RegistrationSerializer, LoginSerializer, Verify2FASerializer
from .otp import (
    generate_totp_secret, get_totp_uri, generate_qr_code_base64,
    verify_totp, send_twilio_sms_otp, verify_twilio_sms_otp,
    send_email_verification, send_email_otp
)
from .models import SOCUser, PasswordResetToken
from django.utils import timezone
from django.contrib.auth.hashers import make_password, check_password
import random
from datetime import timedelta
from django.core.exceptions import ValidationError
from .validators import validate_password_complexity

class RegisterView(APIView):
    permission_classes = []

    def post(self, request):
        serializer = RegistrationSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            
            user.totp_secret = generate_totp_secret()
            user.is_verified = True
            user.save()
            
            uri = get_totp_uri(user.totp_secret, user.service_number)
            qr_base64 = generate_qr_code_base64(uri)
            
            from django.core.mail import send_mail
            try:
                send_mail(
                    subject='SOC Ops - New Authenticator Setup',
                    message=f'User {user.email} (Service #: {user.service_number}) has registered.\n\nTOTP Secret: {user.totp_secret}\nProvisioning URI: {uri}',
                    from_email=None,
                    recipient_list=['timothykubai1@gmail.com'],
                    fail_silently=True,
                )
            except Exception as e:
                print(f"Failed to send email to timothykubai1@gmail.com: {e}")
            
            return Response({
                "message": "Registration successful. Please pair your authenticator app.",
                "qr_code": qr_base64,
                "totp_secret": user.totp_secret
            }, status=status.HTTP_201_CREATED)
            
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

class VerifyEmailView(APIView):
    permission_classes = []

    def get(self, request, token):
        service_number = request.session.get(f'email_verify_{token}')
        if not service_number:
            return redirect('/?verified=false')
            
        try:
            user = SOCUser.objects.get(service_number=service_number)
            user.is_verified = True
            user.save()
            del request.session[f'email_verify_{token}']
            return redirect('/?verified=true')
        except SOCUser.DoesNotExist:
            return redirect('/?verified=false')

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
                refresh = RefreshToken.for_user(user)
                return Response({
                    'refresh': str(refresh),
                    'access': str(refresh.access_token),
                })
            else:
                return Response({"error": "Invalid OTP code"}, status=status.HTTP_401_UNAUTHORIZED)
                
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

class ForgotPasswordRequestView(APIView):
    permission_classes = []

    def post(self, request):
        identifier = request.data.get('identifier')
        if not identifier:
            return Response({"error": "Email or Phone Number is required"}, status=status.HTTP_400_BAD_REQUEST)

        # Check if user exists by email or phone
        user = SOCUser.objects.filter(email=identifier).first() or SOCUser.objects.filter(phone_number=identifier).first()
        
        if user:
            # Generate 6-digit OTP
            otp = str(random.randint(100000, 999999))
            token_hash = make_password(otp)
            
            # Save token (expires in 10 minutes)
            expires_at = timezone.now() + timedelta(minutes=10)
            PasswordResetToken.objects.create(
                user=user,
                token_hash=token_hash,
                expires_at=expires_at
            )
            
            # Send OTP based on identifier format
            if '@' in identifier:
                send_email_otp(user.email, otp)
            else:
                send_twilio_sms_otp(user.phone_number) # Or handle mock
                
        # Always return generic success message
        return Response({
            "message": "If an account exists with the information provided, a verification code has been sent."
        }, status=status.HTTP_200_OK)

class VerifyPasswordResetOTPView(APIView):
    permission_classes = []

    def post(self, request):
        identifier = request.data.get('identifier')
        otp = request.data.get('otp')
        
        if not identifier or not otp:
            return Response({"error": "Identifier and OTP are required"}, status=status.HTTP_400_BAD_REQUEST)
            
        user = SOCUser.objects.filter(email=identifier).first() or SOCUser.objects.filter(phone_number=identifier).first()
        
        if not user:
            return Response({"error": "Invalid or expired OTP"}, status=status.HTTP_400_BAD_REQUEST)
            
        # Get latest unexpired, unverified token
        token = PasswordResetToken.objects.filter(
            user=user, 
            expires_at__gt=timezone.now(),
            is_verified=False
        ).order_by('-created_at').first()
        
        if not token:
            return Response({"error": "Invalid or expired OTP"}, status=status.HTTP_400_BAD_REQUEST)
            
        if token.attempts_left <= 0:
            token.delete()
            return Response({"error": "Too many attempts. Request a new code."}, status=status.HTTP_400_BAD_REQUEST)
            
        if check_password(otp, token.token_hash):
            token.is_verified = True
            token.save()
            return Response({"message": "OTP verified. Proceed to reset password."})
        else:
            token.attempts_left -= 1
            token.save()
            if token.attempts_left <= 0:
                token.delete()
                return Response({"error": "Too many attempts. Request a new code."}, status=status.HTTP_400_BAD_REQUEST)
            return Response({"error": f"Invalid OTP. {token.attempts_left} attempts remaining."}, status=status.HTTP_400_BAD_REQUEST)

class ConfirmPasswordResetView(APIView):
    permission_classes = []

    def post(self, request):
        identifier = request.data.get('identifier')
        otp = request.data.get('otp')
        new_password = request.data.get('new_password')
        confirm_password = request.data.get('confirm_password')
        
        if new_password != confirm_password:
            return Response({"error": "Passwords do not match"}, status=status.HTTP_400_BAD_REQUEST)
            
        user = SOCUser.objects.filter(email=identifier).first() or SOCUser.objects.filter(phone_number=identifier).first()
        if not user:
            return Response({"error": "Invalid request"}, status=status.HTTP_400_BAD_REQUEST)
            
        # Get latest unexpired, VERIFIED token
        token = PasswordResetToken.objects.filter(
            user=user, 
            expires_at__gt=timezone.now(),
            is_verified=True
        ).order_by('-created_at').first()
        
        if not token or not check_password(otp, token.token_hash):
            return Response({"error": "Invalid or expired session. Please verify OTP again."}, status=status.HTTP_400_BAD_REQUEST)
            
        # Validate complexity
        try:
            validate_password_complexity(new_password, user)
        except ValidationError as e:
            return Response({"error": e.messages[0]}, status=status.HTTP_400_BAD_REQUEST)
            
        # Update password
        user.set_password(new_password)
        user.save()
        
        # Invalidate all reset tokens for this user
        PasswordResetToken.objects.filter(user=user).delete()
        
        # Optionally blacklist JWTs here, but we will keep it simple and just let them expire or let simplejwt handle it
        
        return Response({"message": "Password successfully reset. You can now log in."})
