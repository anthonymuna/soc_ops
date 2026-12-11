import os
from pathlib import Path
from datetime import timedelta
import dj_database_url

BASE_DIR = Path(__file__).resolve().parent.parent

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}

SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "FATAL: SECRET_KEY environment variable is not set. "
        "Generate one with: python -c \"from django.core.management.utils import "
        "get_random_secret_key; print(get_random_secret_key())\""
    )

DEBUG = os.getenv("DEBUG", "False").lower() == "true"
if DEBUG:
    import warnings
    warnings.warn("WARNING: DEBUG=True is active. Never deploy with DEBUG=True.")

ALLOWED_HOSTS = os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    'jazzmin',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',
    'corsheaders',
    'apps.auth_app',
    'apps.alerts',
    'apps.reports',
    'apps.config',
    'apps.brain',
    'apps.hunt',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'ngao_api.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'ngao_api.wsgi.application'

DATABASES = {
    'default': dj_database_url.config(
        default=os.getenv('DATABASE_URL', 'postgres://ngao_soc:changeme@postgres:5432/ngao_soc'),
        conn_max_age=600
    )
}

AUTH_USER_MODEL = 'auth_app.SOCUser'

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True
STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

CORS_ALLOW_ALL_ORIGINS = True

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ),
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.ScopedRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'login':          '10/minute',
        'register':       '1000/hour',
        'password_reset': '1000/hour',
        'password_reset_verify': '10/minute',
    }
}

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(hours=8),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
}

ML_SERVICE_URL = os.getenv("ML_SERVICE_URL", "http://ml_service:8000")
BRAIN_SERVICE_URL = os.getenv("BRAIN_SERVICE_URL", "http://ngao_brain:9000")
ES_HOST = os.getenv("ES_HOST", "http://elasticsearch:9200")

QWEN_BASE_URL = os.getenv("QWEN_BASE_URL", "https://10.101.7.72/v1")
QWEN_API_KEY  = os.getenv("QWEN_API_KEY", "")
QWEN_MODEL    = os.getenv("QWEN_MODEL", "Qwen/Qwen2.5-3B-Instruct")

if not QWEN_API_KEY:
    import warnings
    warnings.warn("QWEN_API_KEY not set — AI features will fail")

# Email configuration – Gmail SMTP (defaults can be overridden via env vars)
def env_bool(name, default=False):
    value = os.getenv(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}

EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
EMAIL_HOST = os.getenv('EMAIL_HOST', 'smtp.gmail.com')
# Use SSL (port 465) by default; TLS (port 587) can be chosen by setting EMAIL_USE_SSL=False
EMAIL_PORT = int(os.getenv('EMAIL_PORT', 465))
EMAIL_USE_SSL = env_bool('EMAIL_USE_SSL', True)
# If SSL is disabled, enable TLS
EMAIL_USE_TLS = not EMAIL_USE_SSL and env_bool('EMAIL_USE_TLS', True)
# Gmail credentials (app password without spaces)
EMAIL_HOST_USER = os.getenv('EMAIL_HOST_USER', 'ngaosoc24@gmail.com')
EMAIL_HOST_PASSWORD = os.getenv('EMAIL_HOST_PASSWORD', '')
EMAIL_TIMEOUT = int(os.getenv('EMAIL_TIMEOUT', 15))
# Default from address used by the email helper functions
DEFAULT_FROM_EMAIL = os.getenv('DEFAULT_FROM_EMAIL', 'NGAO SOC <ngaosoc24@gmail.com>')
APP_BASE_URL = os.getenv('APP_BASE_URL', 'http://10.8.0.1')
ES_INDEX_PREFIX = os.getenv("ES_INDEX_PREFIX", "ngao")
ES_ALERT_INDEX   = f"{ES_INDEX_PREFIX}-ml-alerts"
ES_LOG_INDEX     = f"{ES_INDEX_PREFIX}-logs-*"
ES_BLOCK_INDEX   = f"{ES_INDEX_PREFIX}-blocks"
ES_FEEDBACK_INDEX = f"{ES_INDEX_PREFIX}-feedback"
ES_TRIAGE_INDEX  = f"{ES_INDEX_PREFIX}-triage"
ES_CAMPAIGN_INDEX = f"{ES_INDEX_PREFIX}-campaigns"
ES_AGENT_INDEX = f"{ES_INDEX_PREFIX}-wazuh-agents"
INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN", "")

JAZZMIN_SETTINGS = {
    "site_title": "NGAO SOC Admin",
    "site_header": "NGAO SOC",
    "site_brand": "NGAO SOC Platform",
    "welcome_sign": "Welcome to NGAO SOC Administration",
    "search_model": ["auth.User", "auth_app.SOCUser"],
    "show_ui_builder": False,
}

JAZZMIN_UI_TWEAKS = {
    "theme": "materia",
    "dark_mode_theme": "darkly",
}
