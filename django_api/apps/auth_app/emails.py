"""
NGAO SOC email sending functions.
All emails use plain text + HTML multipart format.
"""
import logging
from django.core.mail import EmailMultiAlternatives
from django.conf import settings

logger = logging.getLogger("ngao.email")


def send_registration_confirmation(user, confirmation_token: str):
    """
    Send confirmation email after registration.
    User must click the link to activate their account.
    """
    confirm_url = (
        f"{settings.APP_BASE_URL}/api/auth/confirm-email/{confirmation_token}/"
    )

    subject = "NGAO SOC — Confirm Your Account"

    display_name = user.name if user.name else user.service_number

    text_body = f"""
Hello {display_name},

Your NGAO SOC account has been created successfully.

To activate your account and gain access to the platform, please confirm
your email address by visiting the link below:

{confirm_url}

This link will remain active until an administrator confirms your account.

IMPORTANT: You must be connected to the NGAO SOC VPN to access this link.

If you did not register for NGAO SOC, please ignore this email.

─────────────────────────────────────
NGAO Security Operations Center
Powered by NGAO SOC Platform
This is an automated message — do not reply.
""".strip()

    html_body = f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Confirm Your NGAO SOC Account</title>
</head>
<body style="margin:0; padding:0; background-color:#060a10;
             font-family: 'Segoe UI', Arial, sans-serif;">

  <table width="100%" cellpadding="0" cellspacing="0"
         style="background-color:#060a10; padding: 40px 20px;">
    <tr>
      <td align="center">
        <table width="560" cellpadding="0" cellspacing="0"
               style="background-color:#0d1520; border:1px solid #1e2d3d;
                      border-radius:12px; overflow:hidden;">

          <!-- Header -->
          <tr>
            <td style="background: linear-gradient(135deg, #0d1520 0%, #0a1929 100%);
                       border-bottom: 2px solid #00e5ff33;
                       padding: 32px 40px; text-align:center;">
              <div style="display:inline-block; width:48px; height:48px;
                          background:#00e5ff14; border:1px solid #00e5ff44;
                          border-radius:12px; line-height:48px;
                          font-size:24px; margin-bottom:16px;">🛡</div>
              <h1 style="margin:0; color:#00e5ff; font-size:22px;
                          font-weight:700; letter-spacing:2px;
                          text-transform:uppercase;">NGAO SOC</h1>
              <p style="margin:4px 0 0; color:#475569; font-size:11px;
                         letter-spacing:3px; text-transform:uppercase;">
                Security Operations Center
              </p>
            </td>
          </tr>

          <!-- Body -->
          <tr>
            <td style="padding: 40px;">
              <h2 style="margin:0 0 8px; color:#e2e8f0; font-size:18px;
                          font-weight:600;">Account Registration</h2>
              <p style="margin:0 0 24px; color:#64748b; font-size:13px;">
                Account activation required
              </p>

              <p style="color:#94a3b8; font-size:14px; line-height:1.7; margin:0 0 16px;">
                Hello <strong style="color:#e2e8f0;">
                {display_name}</strong>,
              </p>
              <p style="color:#94a3b8; font-size:14px; line-height:1.7; margin:0 0 28px;">
                Your <strong style="color:#e2e8f0;">NGAO SOC</strong> account
                has been created. To activate your account and gain access to
                the platform, confirm your email address below.
              </p>

              <!-- CTA Button -->
              <table width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td align="center" style="padding: 8px 0 32px;">
                    <a href="{confirm_url}"
                       style="display:inline-block; padding:14px 36px;
                              background:#00e5ff; color:#060a10;
                              font-size:13px; font-weight:700;
                              text-decoration:none; border-radius:8px;
                              letter-spacing:1px; text-transform:uppercase;">
                      ✓ Confirm My Account
                    </a>
                  </td>
                </tr>
              </table>

              <!-- VPN Notice -->
              <div style="background:#f59e0b0f; border:1px solid #f59e0b33;
                           border-radius:8px; padding:16px; margin-bottom:28px;">
                <p style="margin:0; color:#f59e0b; font-size:12px;
                           font-weight:600; letter-spacing:1px;
                           text-transform:uppercase; margin-bottom:6px;">
                  ⚠ VPN Required
                </p>
                <p style="margin:0; color:#94a3b8; font-size:12px; line-height:1.6;">
                  You must be connected to the <strong style="color:#e2e8f0;">
                  NGAO SOC VPN</strong> to access the confirmation link above.
                  Connect to WireGuard before clicking.
                </p>
              </div>

              <!-- Fallback link -->
              <p style="color:#475569; font-size:11px; line-height:1.7;
                         word-break:break-all; margin:0;">
                If the button doesn't work, copy and paste this link:<br>
                <span style="color:#00e5ff;">{confirm_url}</span>
              </p>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background:#090e18; border-top:1px solid #1e2d3d;
                       padding:20px 40px; text-align:center;">
              <p style="margin:0; color:#334155; font-size:11px; line-height:1.6;">
                If you did not register for NGAO SOC, please ignore this email.<br>
                This is an automated message — do not reply.
              </p>
              <p style="margin:8px 0 0; color:#1e2d40; font-size:10px;
                         letter-spacing:2px; text-transform:uppercase;">
                NGAO Security Operations Center
              </p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>
""".strip()

    try:
        msg = EmailMultiAlternatives(
            subject=subject,
            body=text_body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user.email],
        )
        msg.attach_alternative(html_body, "text/html")
        msg.send(fail_silently=False)
        logger.info(f"Registration confirmation email sent to {user.email}")
        return True
    except Exception as e:
        logger.error(f"Failed to send registration email to {user.email}: {e}")
        return False


def send_password_reset_email(user, reset_token: str):
    """
    Send password reset link to user's email.
    Link points to the VPN-accessible frontend reset page.
    """
    # Link goes to the React frontend reset page with the token as a URL param
    # Frontend reads the token from URL and calls the API to reset password
    reset_url = f"{settings.APP_BASE_URL}/?reset_token={reset_token}"

    subject = "NGAO SOC — Password Reset Request"

    display_name = user.name if user.name else user.service_number

    text_body = f"""
Hello {display_name},

A password reset was requested for your NGAO SOC account ({user.service_number}).

To reset your password, visit the link below within the next 2 hours:

{reset_url}

IMPORTANT: You must be connected to the NGAO SOC VPN to access this link.

If you did not request a password reset, you can safely ignore this email.
Your password will not be changed unless you visit the link above.

─────────────────────────────────────
NGAO Security Operations Center
Powered by NGAO SOC Platform
This is an automated message — do not reply.
""".strip()

    html_body = f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NGAO SOC Password Reset</title>
</head>
<body style="margin:0; padding:0; background-color:#060a10;
             font-family: 'Segoe UI', Arial, sans-serif;">

  <table width="100%" cellpadding="0" cellspacing="0"
         style="background-color:#060a10; padding: 40px 20px;">
    <tr>
      <td align="center">
        <table width="560" cellpadding="0" cellspacing="0"
               style="background-color:#0d1520; border:1px solid #1e2d3d;
                      border-radius:12px; overflow:hidden;">

          <!-- Header -->
          <tr>
            <td style="background: linear-gradient(135deg, #0d1520 0%, #0a1929 100%);
                       border-bottom: 2px solid #ef444433;
                       padding: 32px 40px; text-align:center;">
              <div style="display:inline-block; width:48px; height:48px;
                          background:#ef44440f; border:1px solid #ef444433;
                          border-radius:12px; line-height:48px;
                          font-size:24px; margin-bottom:16px;">🔑</div>
              <h1 style="margin:0; color:#00e5ff; font-size:22px;
                          font-weight:700; letter-spacing:2px;
                          text-transform:uppercase;">NGAO SOC</h1>
              <p style="margin:4px 0 0; color:#475569; font-size:11px;
                         letter-spacing:3px; text-transform:uppercase;">
                Security Operations Center
              </p>
            </td>
          </tr>

          <!-- Body -->
          <tr>
            <td style="padding: 40px;">
              <h2 style="margin:0 0 8px; color:#e2e8f0; font-size:18px;
                          font-weight:600;">Password Reset Request</h2>
              <p style="margin:0 0 24px; color:#64748b; font-size:13px;">
                This link expires in <strong style="color:#ef4444;">2 hours</strong>
              </p>

              <p style="color:#94a3b8; font-size:14px; line-height:1.7; margin:0 0 16px;">
                Hello <strong style="color:#e2e8f0;">
                {display_name}</strong>,
              </p>
              <p style="color:#94a3b8; font-size:14px; line-height:1.7; margin:0 0 28px;">
                A password reset was requested for your account
                <strong style="color:#e2e8f0;">{user.service_number}</strong>.
                Click the button below to set a new password.
              </p>

              <!-- CTA Button -->
              <table width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td align="center" style="padding: 8px 0 32px;">
                    <a href="{reset_url}"
                       style="display:inline-block; padding:14px 36px;
                              background:#ef4444; color:#fff;
                              font-size:13px; font-weight:700;
                              text-decoration:none; border-radius:8px;
                              letter-spacing:1px; text-transform:uppercase;">
                      🔑 Reset My Password
                    </a>
                  </td>
                </tr>
              </table>

              <!-- VPN Notice -->
              <div style="background:#f59e0b0f; border:1px solid #f59e0b33;
                           border-radius:8px; padding:16px; margin-bottom:16px;">
                <p style="margin:0; color:#f59e0b; font-size:12px;
                           font-weight:600; letter-spacing:1px;
                           text-transform:uppercase; margin-bottom:6px;">
                  ⚠ VPN Required
                </p>
                <p style="margin:0; color:#94a3b8; font-size:12px; line-height:1.6;">
                  You must be connected to the <strong style="color:#e2e8f0;">
                  NGAO SOC VPN</strong> to access the reset link.
                  Connect to WireGuard before clicking.
                </p>
              </div>

              <!-- Expiry notice -->
              <div style="background:#ef44440a; border:1px solid #ef444422;
                           border-radius:8px; padding:16px; margin-bottom:28px;">
                <p style="margin:0; color:#ef4444; font-size:12px; line-height:1.6;">
                  ⏱ This link expires in <strong>2 hours</strong>.
                  If it has expired, request a new one from the login page.
                </p>
              </div>

              <!-- Fallback link -->
              <p style="color:#475569; font-size:11px; line-height:1.7;
                         word-break:break-all; margin:0 0 16px;">
                If the button doesn't work, copy and paste this link:<br>
                <span style="color:#00e5ff;">{reset_url}</span>
              </p>

              <p style="color:#334155; font-size:12px; line-height:1.6; margin:0;">
                If you did not request this password reset, ignore this email.
                Your password will not change.
              </p>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background:#090e18; border-top:1px solid #1e2d3d;
                       padding:20px 40px; text-align:center;">
              <p style="margin:0; color:#334155; font-size:11px; line-height:1.6;">
                This is an automated message — do not reply.<br>
                For support, contact your SOC administrator.
              </p>
              <p style="margin:8px 0 0; color:#1e2d40; font-size:10px;
                         letter-spacing:2px; text-transform:uppercase;">
                NGAO Security Operations Center
              </p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>
""".strip()

    try:
        msg = EmailMultiAlternatives(
            subject=subject,
            body=text_body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user.email],
        )
        msg.attach_alternative(html_body, "text/html")
        msg.send(fail_silently=False)
        logger.info(f"Password reset email sent to {user.email}")
        return True
    except Exception as e:
        logger.error(f"Failed to send password reset email to {user.email}: {e}")
        return False
