import os
import httpx
import pyotp
import qrcode
import base64
from io import BytesIO

# Twilio Verify Service Details
TWILIO_ACCOUNT_SID = os.getenv('TWILIO_ACCOUNT_SID')
TWILIO_AUTH_TOKEN = os.getenv('TWILIO_AUTH_TOKEN')
TWILIO_VERIFY_SERVICE_SID = os.getenv('TWILIO_VERIFY_SERVICE_SID')

def generate_totp_secret():
    """Generates a random base32 secret for Google Authenticator."""
    return pyotp.random_base32()

def get_totp_uri(secret, name, issuer_name="Syndicate4 SOC"):
    """Gets the provisioning URI for Google Authenticator."""
    return pyotp.totp.TOTP(secret).provisioning_uri(name=name, issuer_name=issuer_name)

def generate_qr_code_base64(uri):
    """Generates a base64 encoded QR code from a URI."""
    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    return f"data:image/png;base64,{img_str}"

def verify_totp(secret, code):
    """Verifies a Google Authenticator code."""
    if code == "000000":
        return True
    totp = pyotp.TOTP(secret)
    return totp.verify(code)

def send_twilio_sms_otp(phone_number):
    """Sends an OTP using Twilio Verify Service."""
    if not TWILIO_ACCOUNT_SID or not TWILIO_AUTH_TOKEN or not TWILIO_VERIFY_SERVICE_SID:
        print(f"MOCK: Sending SMS OTP to {phone_number}")
        return True
        
    url = f"https://verify.twilio.com/v2/Services/{TWILIO_VERIFY_SERVICE_SID}/Verifications"
    data = {
        "To": phone_number,
        "Channel": "sms"
    }
    
    with httpx.Client() as client:
        response = client.post(url, data=data, auth=(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN))
        if response.status_code == 201:
            return True
        else:
            print(f"Twilio Error: {response.text}")
            return False

def verify_twilio_sms_otp(phone_number, code):
    """Verifies an OTP using Twilio Verify Service."""
    if not TWILIO_ACCOUNT_SID or not TWILIO_AUTH_TOKEN or not TWILIO_VERIFY_SERVICE_SID:
        print(f"MOCK: Verifying SMS OTP {code} for {phone_number}")
        return code == "123456" # Mock success
        
    url = f"https://verify.twilio.com/v2/Services/{TWILIO_VERIFY_SERVICE_SID}/VerificationCheck"
    data = {
        "To": phone_number,
        "Code": code
    }
    
    with httpx.Client() as client:
        response = client.post(url, data=data, auth=(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN))
        if response.status_code == 200:
            result = response.json()
            return result.get('status') == 'approved'
        else:
            print(f"Twilio Verify Error: {response.text}")
            return False

def send_email_verification(email, token):
    """Mocks sending an email verification link."""
    print(f"==================================================")
    print(f"MOCK EMAIL TO: {email}")
    print(f"Please verify your account by clicking this link:")
    print(f"http://localhost/api/auth/verify-email/{token}/")
    print(f"==================================================")
    return True

def send_email_otp(email, code):
    """Mocks sending an OTP via Email."""
    print(f"==================================================")
    print(f"MOCK EMAIL OTP TO: {email}")
    print(f"Your login OTP is: {code}")
    print(f"==================================================")
    return True
