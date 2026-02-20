import base64
import hashlib
import hmac
import os
import secrets
import time
import re
from typing import Optional


def get_secret_key() -> str:
    secret = os.getenv('APP_SECRET_KEY', '').strip()
    if not secret or secret == 'change-me-in-production':
        raise RuntimeError('APP_SECRET_KEY must be set to a strong secret in environment')
    return secret


def hash_password(password: str) -> str:
    """Hash password using PBKDF2 with 150,000 iterations."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 150_000)
    return f'pbkdf2$150000${salt}${digest.hex()}'


def verify_password(password: str, stored: str) -> bool:
    """Verify password against stored hash."""
    try:
        _, iterations, salt, hashed = stored.split('$', 3)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), int(iterations))
        return hmac.compare_digest(digest.hex(), hashed)
    except Exception:
        return False


def validate_password_strength(password: str) -> tuple[bool, list[str]]:
    """
    Validate password strength.
    Returns (is_valid, list_of_errors)
    """
    errors = []
    
    if len(password) < 8:
        errors.append('كلمة المرور يجب أن تكون 8 أحرف على الأقل')
    
    if len(password) > 128:
        errors.append('كلمة المرور طويلة جداً')
    
    if not re.search(r'[a-z]', password):
        errors.append('يجب أن تحتوي على حرف صغير')
    
    if not re.search(r'[A-Z]', password):
        errors.append('يجب أن تحتوي على حرف كبير')
    
    if not re.search(r'\d', password):
        errors.append('يجب أن تحتوي على رقم')
    
    # Check for common passwords
    common_passwords = ['password', '12345678', 'qwerty', 'admin123', 'letmein']
    if password.lower() in common_passwords:
        errors.append('كلمة المرور شائعة جداً')
    
    return len(errors) == 0, errors


def create_session_token(user_id: int, user_type: str, ttl: int = 60 * 60 * 24 * 7) -> str:
    """Create a signed session token."""
    exp = int(time.time()) + ttl
    nonce = secrets.token_hex(8)
    payload = f'{user_id}:{user_type}:{exp}:{nonce}'
    sig = hmac.new(get_secret_key().encode(), payload.encode(), hashlib.sha256).hexdigest()
    token = f'{payload}:{sig}'
    return base64.urlsafe_b64encode(token.encode()).decode()


def verify_session_token(token: str) -> Optional[dict]:
    """Verify and decode a session token."""
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        parts = raw.rsplit(':', 4)
        if len(parts) != 5:
            return None
        
        user_id, user_type, exp, nonce, sig = parts
        payload = f'{user_id}:{user_type}:{exp}:{nonce}'
        expected = hmac.new(get_secret_key().encode(), payload.encode(), hashlib.sha256).hexdigest()
        
        if not hmac.compare_digest(sig, expected):
            return None
        
        if int(exp) < int(time.time()):
            return None
        
        return {'user_id': int(user_id), 'user_type': user_type}
    except Exception:
        return None


def generate_random_token(length: int = 32) -> str:
    """Generate a random URL-safe token."""
    return secrets.token_urlsafe(length)


def hash_token(token: str) -> str:
    """Hash a token for storage."""
    return hashlib.sha256(token.encode()).hexdigest()


def create_otp(length: int = 6) -> str:
    """Generate a numeric OTP."""
    return ''.join([str(secrets.randbelow(10)) for _ in range(length)])


def hash_otp(otp: str, salt: str = None) -> str:
    """Hash OTP for storage."""
    if salt is None:
        salt = secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac('sha256', otp.encode(), salt.encode(), 10000)
    return f'{salt}${digest.hex()}'


def verify_otp(otp: str, stored: str) -> bool:
    """Verify OTP against stored hash."""
    try:
        salt, hashed = stored.split('$', 1)
        digest = hashlib.pbkdf2_hmac('sha256', otp.encode(), salt.encode(), 10000)
        return hmac.compare_digest(digest.hex(), hashed)
    except Exception:
        return False


def create_api_key() -> tuple[str, str]:
    """Create an API key. Returns (key, key_hash)."""
    key = f'hq_{secrets.token_urlsafe(32)}'
    key_hash = hash_token(key)
    return key, key_hash


def verify_api_key(key: str, stored_hash: str) -> bool:
    """Verify API key against stored hash."""
    return hmac.compare_digest(hash_token(key), stored_hash)


def sanitize_input(text: str) -> str:
    """Sanitize user input to prevent XSS."""
    if not text:
        return ''
    
    # Remove potentially dangerous characters
    dangerous_chars = ['<', '>', '"', "'", '&', '\x00']
    result = text
    for char in dangerous_chars:
        result = result.replace(char, '')
    
    return result.strip()


def validate_email(email: str) -> bool:
    """Validate email format."""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


def validate_phone(phone: str) -> bool:
    """Validate Egyptian phone number."""
    # Egyptian phone numbers: +20 followed by 10 digits
    pattern = r'^(\+20|0)?1[0-2,5]\d{8}$'
    return bool(re.match(pattern, phone.replace(' ', '').replace('-', '')))


def mask_email(email: str) -> str:
    """Mask email for display (e.g., a***@example.com)."""
    if '@' not in email:
        return email
    
    local, domain = email.split('@', 1)
    if len(local) <= 2:
        masked_local = local[0] + '*'
    else:
        masked_local = local[0] + '*' * (len(local) - 2) + local[-1]
    
    return f'{masked_local}@{domain}'


def mask_phone(phone: str) -> str:
    """Mask phone for display (e.g., ***-***-1234)."""
    digits = ''.join(filter(str.isdigit, phone))
    if len(digits) < 4:
        return '*' * len(digits)
    return '*' * (len(digits) - 4) + digits[-4:]


def generate_csrf_token() -> str:
    """Generate a CSRF token."""
    return secrets.token_urlsafe(32)


def create_signed_url(path: str, expires_in: int = 3600) -> str:
    """Create a signed URL for temporary access."""
    exp = int(time.time()) + expires_in
    payload = f'{path}:{exp}'
    sig = hmac.new(get_secret_key().encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
    return f'{path}?exp={exp}&sig={sig}'


def verify_signed_url(path: str, exp: int, sig: str) -> bool:
    """Verify a signed URL."""
    if exp < int(time.time()):
        return False
    
    payload = f'{path}:{exp}'
    expected = hmac.new(get_secret_key().encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
    return hmac.compare_digest(sig, expected)
