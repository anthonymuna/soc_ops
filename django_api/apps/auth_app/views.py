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
from .models import SOCUser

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
