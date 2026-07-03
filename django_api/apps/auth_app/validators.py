import re
from django.core.exceptions import ValidationError

def validate_password_complexity(password, user=None):
    if len(password) < 8 or len(password) > 12:
        raise ValidationError("Password must be between 8 and 12 characters long.")
    
    if not re.search(r'[A-Z]', password):
        raise ValidationError("Password must contain at least one uppercase letter.")
        
    if not re.search(r'[a-z]', password):
        raise ValidationError("Password must contain at least one lowercase letter.")
        
    if not re.search(r'\d', password):
        raise ValidationError("Password must contain at least one number.")
        
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        raise ValidationError("Password must contain at least one special character.")
        
    if user and user.check_password(password):
        raise ValidationError("New password cannot match your previous password.")
        
    return True
