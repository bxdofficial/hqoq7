import json
import os
import secrets
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from typing import Literal

from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from pydantic import BaseModel, Field

from app.db import init_db, get_conn
from app.auth import hash_password, verify_password, create_session_token, verify_session_token, get_secret_key

app = FastAPI(title='Hoqouqi Python Edition', docs_url=None, redoc_url=None)


# =====================================================
# Security Headers Middleware
# =====================================================
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""
    
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        
        # Content Security Policy
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com https://fonts.googleapis.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: https:; "
            "connect-src 'self' https://generativelanguage.googleapis.com; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
        
        response.headers['Content-Security-Policy'] = csp
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        
        # HSTS - only in production
        if os.getenv('APP_COOKIE_SECURE', 'true').lower() == 'true':
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        
        return response


# Add security middleware
app.add_middleware(SecurityHeadersMiddleware)

app.mount('/static', StaticFiles(directory='static'), name='static')
templates = Jinja2Templates(directory='templates')

RATE_BUCKETS: dict[str, deque] = defaultdict(deque)
LOGIN_WINDOW_SECONDS = 60
LOGIN_MAX_ATTEMPTS = 8

# Updated AI Policy - More restrictive and clear disclaimers
AI_DEFAULT_POLICY = [
    'أنت مساعد توجيهي عام فقط، ولست محامياً ولا تقدم استشارات قانونية.',
    'قدّم معلومات توعوية عامة فقط ولا تقدم أي رأي قانوني أو تحليل لأي قضية.',
    'في كل رد، ذكّر المستخدم بوضوح أن هذه معلومات عامة وليست استشارة قانونية.',
    'لا تقدم توقعات عن نتائج القضايا أو تقييمات للموقف القانوني.',
    'وجّه المستخدم دائماً لاستشارة محامٍ مرخص من نقابة المحامين المصرية.',
    'لا تطلب أو تناقش تفاصيل حساسة عن أي قضية أو نزاع.',
    'احمِ خصوصية المستخدم ولا تخزن أو تتذكر معلومات شخصية.',
]


def is_secure_cookie_enabled() -> bool:
    return os.getenv('APP_COOKIE_SECURE', 'true').lower() == 'true'


def _client_ip(request: Request) -> str:
    return request.headers.get('x-forwarded-for', request.client.host if request.client else 'unknown').split(',')[0].strip()


def _check_rate_limit(key: str, limit: int = LOGIN_MAX_ATTEMPTS, window_s: int = LOGIN_WINDOW_SECONDS) -> None:
    now = time.time()
    q = RATE_BUCKETS[key]
    while q and q[0] < now - window_s:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail='Too many requests, please try again later')
    q.append(now)


def issue_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf(request: Request, form_token: str) -> None:
    cookie_token = request.cookies.get('hq_csrf')
    if not cookie_token or not form_token or cookie_token != form_token:
        raise HTTPException(status_code=403, detail='CSRF validation failed')


def current_user(request: Request):
    token = request.cookies.get('hq_session')
    if not token:
        return None
    return verify_session_token(token)


def require_user(request: Request, allowed=None):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail='Authentication required')
    if allowed and user['user_type'] not in allowed:
        raise HTTPException(status_code=403, detail='Forbidden')
    return user


def log_action(actor_user_id: int | None, action: str, target_type: str | None = None, target_id: int | None = None, metadata: dict | None = None):
    with get_conn() as conn:
        conn.execute(
            'INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata) VALUES (?, ?, ?, ?, ?)',
            (actor_user_id, action, target_type, target_id, json.dumps(metadata or {}, ensure_ascii=False)),
        )


def is_case_participant(conn, case_id: int, user_id: int) -> bool:
    case = conn.execute('SELECT client_user_id, lawyer_user_id FROM cases WHERE id = ?', (case_id,)).fetchone()
    if not case:
        return False
    return user_id in {case['client_user_id'], case['lawyer_user_id']}


def _render_with_csrf(template_name: str, request: Request, context: dict | None = None):
    payload = {'request': request}
    if context:
        payload.update(context)
    csrf_token = issue_csrf_token()
    payload['csrf_token'] = csrf_token
    response = templates.TemplateResponse(template_name, payload)
    response.set_cookie('hq_csrf', csrf_token, httponly=True, samesite='lax', secure=is_secure_cookie_enabled(), max_age=3600)
    return response


class CaseCreatePayload(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    case_type: str = Field(min_length=2, max_length=80)
    description: str = Field(min_length=10, max_length=5000)
    client_user_id: int | None = None


class CaseAssignPayload(BaseModel):
    lawyer_user_id: int


class CaseStatusPayload(BaseModel):
    status: Literal['pending', 'accepted', 'rejected', 'in_progress', 'completed', 'cancelled']


class LawyerReviewPayload(BaseModel):
    decision: Literal['approved', 'rejected']
    notes: str | None = Field(default=None, max_length=1000)


class PaymentCreatePayload(BaseModel):
    case_id: int
    amount: float = Field(gt=0)


class PaymentActionPayload(BaseModel):
    transaction_ref: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=1000)


class MessagePayload(BaseModel):
    case_id: int
    receiver_user_id: int
    content: str = Field(min_length=1, max_length=3000)


class AIAssistPayload(BaseModel):
    question: str = Field(min_length=5, max_length=3000)
    policy_rules: list[str] | None = None


@app.on_event('startup')
def startup() -> None:
    get_secret_key()
    init_db()


@app.get('/', response_class=HTMLResponse)
def home(request: Request):
    user = current_user(request)
    return templates.TemplateResponse('index.html', {'request': request, 'user': user})


@app.get('/register', response_class=HTMLResponse)
def register_page(request: Request):
    return _render_with_csrf('register.html', request)


@app.post('/register')
def register(
    request: Request,
    csrf_token: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(...),
    user_type: str = Form(...),
    bar_registration_number: str = Form(''),
):
    verify_csrf(request, csrf_token)
    _check_rate_limit(f"register:{_client_ip(request)}", limit=5, window_s=60)

    if user_type not in {'client', 'lawyer'}:
        raise HTTPException(status_code=400, detail='Invalid user type')

    if len(password) < 8:
        raise HTTPException(status_code=400, detail='Password must be at least 8 characters')

    with get_conn() as conn:
        exists = conn.execute('SELECT id FROM users WHERE email = ?', (email.strip().lower(),)).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail='Email already exists')

        cur = conn.execute(
            'INSERT INTO users (email, password_hash, user_type, full_name) VALUES (?, ?, ?, ?)',
            (email.strip().lower(), hash_password(password), user_type, full_name.strip()),
        )
        user_id = cur.lastrowid

        if user_type == 'lawyer':
            conn.execute(
                'INSERT INTO lawyers (user_id, bar_registration_number) VALUES (?, ?)',
                (user_id, bar_registration_number.strip()),
            )
            conn.execute(
                'INSERT INTO lawyer_verification_requests (lawyer_user_id, bar_registration_number) VALUES (?, ?)',
                (user_id, bar_registration_number.strip() or 'PENDING'),
            )

    log_action(user_id, 'user.registered', 'user', user_id, {'user_type': user_type})
    return RedirectResponse('/login', status_code=303)


@app.get('/login', response_class=HTMLResponse)
def login_page(request: Request):
    return _render_with_csrf('login.html', request)


@app.post('/login')
def login(
    request: Request,
    csrf_token: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
):
    verify_csrf(request, csrf_token)
    _check_rate_limit(f"login:{_client_ip(request)}")

    with get_conn() as conn:
        user = conn.execute('SELECT * FROM users WHERE email = ? AND is_active = 1', (email.strip().lower(),)).fetchone()

    if not user or not verify_password(password, user['password_hash']):
        raise HTTPException(status_code=401, detail='Invalid credentials')

    token = create_session_token(user['id'], user['user_type'])
    response = RedirectResponse('/dashboard', status_code=303)
    response.set_cookie(
        'hq_session',
        token,
        httponly=True,
        samesite='lax',
        secure=is_secure_cookie_enabled(),
        max_age=60 * 60 * 24 * 7,
    )
    log_action(user['id'], 'user.login', 'user', user['id'])
    return response


@app.get('/logout')
def logout(request: Request):
    user = current_user(request)
    response = RedirectResponse('/', status_code=303)
    response.delete_cookie('hq_session')
    response.delete_cookie('hq_csrf')
    if user:
        log_action(user['user_id'], 'user.logout', 'user', user['user_id'])
    return response


@app.get('/dashboard', response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    with get_conn() as conn:
        me = conn.execute('SELECT id, full_name, email, user_type, is_verified FROM users WHERE id = ?', (user['user_id'],)).fetchone()
        cases = conn.execute(
            'SELECT * FROM cases WHERE client_user_id = ? OR lawyer_user_id = ? ORDER BY id DESC LIMIT 20',
            (user['user_id'], user['user_id']),
        ).fetchall()
    return templates.TemplateResponse('dashboard.html', {'request': request, 'user': dict(me), 'cases': [dict(x) for x in cases]})


@app.get('/search', response_class=HTMLResponse)
def search_page(request: Request):
    with get_conn() as conn:
        lawyers = conn.execute(
            '''
            SELECT u.id, u.full_name, l.bar_registration_number, l.min_consultation_fee, l.city, l.governorate, u.is_verified
            FROM users u JOIN lawyers l ON l.user_id = u.id
            WHERE u.user_type = 'lawyer' AND u.is_active = 1
            ORDER BY u.is_verified DESC, u.id DESC
            '''
        ).fetchall()
    return templates.TemplateResponse('search.html', {'request': request, 'lawyers': [dict(x) for x in lawyers], 'user': current_user(request)})


@app.get('/api/health')
def api_health():
    return {
        'success': True,
        'service': 'hoqouqi-python',
        'status': 'healthy',
        'secure_cookie': is_secure_cookie_enabled(),
    }


@app.get('/api/config/health')
def config_health(request: Request):
    user = require_user(request, ['admin'])
    return {
        'success': True,
        'data': {
            'cookie_secure': is_secure_cookie_enabled(),
            'db_path': os.getenv('APP_DB_PATH', 'hoqouqi.db'),
            'ai_configured': bool(os.getenv('GEMINI_API_KEY')),
            'secret_loaded': bool(get_secret_key()),
            'viewer': user,
        },
    }


@app.post('/api/cases')
def create_case(request: Request, payload: CaseCreatePayload):
    user = require_user(request, ['client', 'admin'])

    client_user_id = payload.client_user_id or user['user_id']
    if user['user_type'] == 'client' and client_user_id != user['user_id']:
        raise HTTPException(status_code=403, detail='Forbidden')

    with get_conn() as conn:
        cur = conn.execute(
            'INSERT INTO cases (client_user_id, title, case_type, description) VALUES (?, ?, ?, ?)',
            (client_user_id, payload.title.strip(), payload.case_type.strip(), payload.description.strip()),
        )
        case_id = cur.lastrowid
        row = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()

    log_action(user['user_id'], 'case.created', 'case', case_id)
    return JSONResponse({'success': True, 'data': dict(row)}, status_code=201)


@app.get('/api/cases')
def list_cases(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    with get_conn() as conn:
        if user['user_type'] == 'admin':
            rows = conn.execute('SELECT * FROM cases ORDER BY id DESC LIMIT 100').fetchall()
        else:
            rows = conn.execute(
                'SELECT * FROM cases WHERE client_user_id = ? OR lawyer_user_id = ? ORDER BY id DESC LIMIT 100',
                (user['user_id'], user['user_id']),
            ).fetchall()
    return {'success': True, 'data': [dict(x) for x in rows]}


@app.post('/api/cases/{case_id}/assign')
def assign_case(request: Request, case_id: int, payload: CaseAssignPayload):
    user = require_user(request, ['admin'])
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        lawyer = conn.execute('SELECT id, user_type, is_active, is_verified FROM users WHERE id = ?', (payload.lawyer_user_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')
        if not lawyer or lawyer['user_type'] != 'lawyer' or lawyer['is_active'] != 1:
            raise HTTPException(status_code=400, detail='Invalid lawyer')

        conn.execute('UPDATE cases SET lawyer_user_id = ?, status = ? WHERE id = ?', (payload.lawyer_user_id, 'accepted', case_id))

    log_action(user['user_id'], 'case.assigned', 'case', case_id, {'lawyer_user_id': payload.lawyer_user_id})
    return {'success': True, 'message': 'Case assigned'}


@app.post('/api/cases/{case_id}/status')
def update_case_status(request: Request, case_id: int, payload: CaseStatusPayload):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')

        if user['user_type'] != 'admin' and user['user_id'] not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=403, detail='Forbidden')

        conn.execute('UPDATE cases SET status = ? WHERE id = ?', (payload.status, case_id))

    log_action(user['user_id'], 'case.status_updated', 'case', case_id, {'status': payload.status})
    return {'success': True, 'message': 'Case status updated'}


@app.post('/api/payments')
def create_payment(request: Request, payload: PaymentCreatePayload):
    user = require_user(request, ['client', 'admin'])
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (payload.case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')
        if user['user_type'] == 'client' and case['client_user_id'] != user['user_id']:
            raise HTTPException(status_code=403, detail='Forbidden')
        if not case['lawyer_user_id']:
            raise HTTPException(status_code=400, detail='Assign a lawyer before creating payment')

        cur = conn.execute(
            'INSERT INTO payments (case_id, client_user_id, lawyer_user_id, amount, status, escrow_status) VALUES (?, ?, ?, ?, ?, ?)',
            (payload.case_id, case['client_user_id'], case['lawyer_user_id'], payload.amount, 'pending', 'held'),
        )
        payment_id = cur.lastrowid
        payment = conn.execute('SELECT * FROM payments WHERE id = ?', (payment_id,)).fetchone()

    log_action(user['user_id'], 'payment.created', 'payment', payment_id, {'case_id': payload.case_id})
    return JSONResponse({'success': True, 'data': dict(payment)}, status_code=201)


@app.get('/api/payments')
def list_payments(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    with get_conn() as conn:
        if user['user_type'] == 'admin':
            rows = conn.execute('SELECT * FROM payments ORDER BY id DESC LIMIT 100').fetchall()
        elif user['user_type'] == 'client':
            rows = conn.execute('SELECT * FROM payments WHERE client_user_id = ? ORDER BY id DESC LIMIT 100', (user['user_id'],)).fetchall()
        else:
            rows = conn.execute('SELECT * FROM payments WHERE lawyer_user_id = ? ORDER BY id DESC LIMIT 100', (user['user_id'],)).fetchall()
    return {'success': True, 'data': [dict(x) for x in rows]}


@app.post('/api/payments/{payment_id}/process')
def process_payment(request: Request, payment_id: int, payload: PaymentActionPayload):
    user = require_user(request, ['admin'])
    with get_conn() as conn:
        payment = conn.execute('SELECT * FROM payments WHERE id = ?', (payment_id,)).fetchone()
        if not payment:
            raise HTTPException(status_code=404, detail='Payment not found')

        txn_ref = payload.transaction_ref or f'TXN-{payment_id}-{int(time.time())}'
        conn.execute(
            'UPDATE payments SET status = ?, transaction_ref = ?, notes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
            ('paid', txn_ref, payload.notes, payment_id),
        )

    log_action(user['user_id'], 'payment.processed', 'payment', payment_id, {'transaction_ref': payload.transaction_ref})
    return {'success': True, 'message': 'Payment processed'}


@app.post('/api/payments/{payment_id}/release')
def release_payment(request: Request, payment_id: int, payload: PaymentActionPayload):
    user = require_user(request, ['admin'])
    with get_conn() as conn:
        payment = conn.execute('SELECT * FROM payments WHERE id = ?', (payment_id,)).fetchone()
        if not payment:
            raise HTTPException(status_code=404, detail='Payment not found')
        if payment['status'] != 'paid':
            raise HTTPException(status_code=400, detail='Only paid payments can be released')

        conn.execute(
            'UPDATE payments SET escrow_status = ?, notes = COALESCE(?, notes), updated_at = CURRENT_TIMESTAMP WHERE id = ?',
            ('released', payload.notes, payment_id),
        )

    log_action(user['user_id'], 'payment.released', 'payment', payment_id)
    return {'success': True, 'message': 'Payment released to lawyer'}


@app.post('/api/payments/{payment_id}/refund')
def refund_payment(request: Request, payment_id: int, payload: PaymentActionPayload):
    user = require_user(request, ['admin'])
    with get_conn() as conn:
        payment = conn.execute('SELECT * FROM payments WHERE id = ?', (payment_id,)).fetchone()
        if not payment:
            raise HTTPException(status_code=404, detail='Payment not found')

        conn.execute(
            'UPDATE payments SET status = ?, escrow_status = ?, notes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
            ('refunded', 'returned', payload.notes, payment_id),
        )

    log_action(user['user_id'], 'payment.refunded', 'payment', payment_id)
    return {'success': True, 'message': 'Payment refunded'}


@app.post('/api/messages')
def send_message(request: Request, payload: MessagePayload):
    user = require_user(request, ['client', 'lawyer', 'admin'])

    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (payload.case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')

        if user['user_type'] != 'admin' and user['user_id'] not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=403, detail='Only case participants can send messages')

        if user['user_type'] != 'admin' and payload.receiver_user_id not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=400, detail='Receiver must be case participant')

        cur = conn.execute(
            'INSERT INTO messages (case_id, sender_user_id, receiver_user_id, content) VALUES (?, ?, ?, ?)',
            (payload.case_id, user['user_id'], payload.receiver_user_id, payload.content.strip()),
        )
        msg_id = cur.lastrowid

    log_action(user['user_id'], 'message.sent', 'message', msg_id, {'case_id': payload.case_id})
    return JSONResponse({'success': True, 'data': {'message_id': msg_id}}, status_code=201)


@app.get('/api/messages/{case_id}')
def list_messages(request: Request, case_id: int):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    with get_conn() as conn:
        if user['user_type'] != 'admin' and not is_case_participant(conn, case_id, user['user_id']):
            raise HTTPException(status_code=403, detail='Forbidden')
        rows = conn.execute(
            'SELECT * FROM messages WHERE case_id = ? ORDER BY id ASC LIMIT 500',
            (case_id,),
        ).fetchall()
    return {'success': True, 'data': [dict(x) for x in rows]}


@app.get('/api/admin/lawyer-verifications')
def list_verifications(request: Request, status: str = 'submitted'):
    require_user(request, ['admin'])
    with get_conn() as conn:
        rows = conn.execute(
            '''
            SELECT vr.*, u.full_name, u.email
            FROM lawyer_verification_requests vr
            JOIN users u ON u.id = vr.lawyer_user_id
            WHERE vr.status = ?
            ORDER BY vr.id ASC
            ''',
            (status,),
        ).fetchall()
    return {'success': True, 'data': [dict(x) for x in rows]}


@app.post('/api/admin/lawyer-verifications/{request_id}/review')
def review_verification(request: Request, request_id: int, payload: LawyerReviewPayload):
    admin = require_user(request, ['admin'])

    with get_conn() as conn:
        req = conn.execute('SELECT * FROM lawyer_verification_requests WHERE id = ?', (request_id,)).fetchone()
        if not req:
            raise HTTPException(status_code=404, detail='Request not found')

        conn.execute(
            '''
            UPDATE lawyer_verification_requests
            SET status = ?, review_notes = ?, reviewed_by_user_id = ?, reviewed_at = CURRENT_TIMESTAMP
            WHERE id = ?
            ''',
            (payload.decision, payload.notes, admin['user_id'], request_id),
        )
        verified = 1 if payload.decision == 'approved' else 0
        conn.execute('UPDATE users SET is_verified = ? WHERE id = ?', (verified, req['lawyer_user_id']))

    log_action(admin['user_id'], 'lawyer.verification.reviewed', 'verification_request', request_id, {'decision': payload.decision})
    return {'success': True, 'message': 'Review saved'}


@app.get('/api/admin/overview')
def admin_overview(request: Request):
    require_user(request, ['admin'])
    with get_conn() as conn:
        users = conn.execute('SELECT user_type, COUNT(*) c FROM users GROUP BY user_type').fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
        open_cases = conn.execute("SELECT COUNT(*) c FROM cases WHERE status IN ('pending','accepted','in_progress')").fetchone()['c']
        pending_payments = conn.execute("SELECT COUNT(*) c FROM payments WHERE status IN ('pending','paid') AND escrow_status = 'held'").fetchone()['c']
    return {
        'success': True,
        'data': {
            'users_by_type': {row['user_type']: row['c'] for row in users},
            'pending_verifications': pending_verifications,
            'open_cases': open_cases,
            'pending_payments_in_escrow': pending_payments,
        },
    }


@app.get('/api/admin/audit-logs')
def admin_audit_logs(request: Request, limit: int = 100):
    require_user(request, ['admin'])
    safe_limit = min(max(limit, 1), 500)
    with get_conn() as conn:
        rows = conn.execute(
            'SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?',
            (safe_limit,),
        ).fetchall()
    return {'success': True, 'data': [dict(x) for x in rows]}


def _load_ai_policy_rules(extra_rules: list[str] | None) -> list[str]:
    env_rules = [x.strip() for x in os.getenv('AI_POLICY_RULES', '').split('\n') if x.strip()]
    merged = AI_DEFAULT_POLICY + env_rules + (extra_rules or [])
    # de-duplicate while preserving order
    seen = set()
    result = []
    for rule in merged:
        if rule not in seen:
            seen.add(rule)
            result.append(rule)
    return result[:20]


def _generate_ai_text(question: str, policy_rules: list[str]) -> str:
    api_key = os.getenv('GEMINI_API_KEY', '').strip()
    model = os.getenv('GEMINI_MODEL', 'gemini-1.5-flash')

    if not api_key:
        return (
            'تنبيه: هذه معلومات عامة وليست استشارة قانونية نهائية. '
            'لا يوجد مفتاح AI مفعّل حالياً، لذا تم تطبيق إرشاد قائم على اللوائح المحددة فقط.\n\n'
            + '\n'.join([f'- {r}' for r in policy_rules])
            + '\n\nسؤالك: '
            + question
        )

    policy_block = '\n'.join([f'{i+1}) {r}' for i, r in enumerate(policy_rules)])
    prompt = (
        'أنت مساعد امتثال قانوني داخل منصة حقوقي في مصر. '\
        'التزم بالقواعد التالية حرفياً ولا تخرج عنها:\n'
        f'{policy_block}\n\n'
        'أجب بالعربية الفصحى المختصرة. '\
        'أي طلب رأي قانوني نهائي أو توقع حكم: ارفض بلطف ووجّه المستخدم لمحامٍ مرخص.\n\n'
        f'سؤال المستخدم: {question}'
    )

    body = {
        'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
        'generationConfig': {'temperature': 0.2, 'maxOutputTokens': 500},
    }

    req = urllib.request.Request(
        url=f'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}',
        data=json.dumps(body).encode('utf-8'),
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            payload = json.loads(response.read().decode('utf-8'))
            candidates = payload.get('candidates', [])
            if not candidates:
                raise RuntimeError('No candidates from AI provider')
            text = candidates[0].get('content', {}).get('parts', [{}])[0].get('text', '').strip()
            if not text:
                raise RuntimeError('Empty AI response')
            return text
    except (urllib.error.URLError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
        return (
            'تعذّر الوصول إلى مزود الذكاء الاصطناعي الآن. '\
            'هذه إرشادات عامة وفق سياسة المنصة فقط:\n'
            + '\n'.join([f'- {r}' for r in policy_rules])
            + f'\n\nتفاصيل فنية: {str(exc)}'
        )


@app.post('/api/ai/assist')
def ai_assist(request: Request, payload: AIAssistPayload):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    _check_rate_limit(f"ai:{user['user_id']}", limit=20, window_s=60)

    policy_rules = _load_ai_policy_rules(payload.policy_rules)
    answer = _generate_ai_text(payload.question, policy_rules)

    if 'ليست استشارة' not in answer:
        answer = f'تنبيه: هذه المعلومات عامة وليست استشارة قانونية نهائية.\n\n{answer}'

    log_action(user['user_id'], 'ai.assist.used', 'ai', None, {'question_length': len(payload.question), 'rules_count': len(policy_rules)})
    return {'success': True, 'data': {'answer': answer, 'policy_rules': policy_rules}}


# =====================================================
# New Page Routes
# =====================================================

@app.get('/cases/new', response_class=HTMLResponse)
def new_case_page(request: Request, lawyer_id: int = None):
    user = require_user(request, ['client', 'admin'])
    lawyer = None
    if lawyer_id:
        with get_conn() as conn:
            lawyer = conn.execute('SELECT * FROM users WHERE id = ? AND user_type = ?', (lawyer_id, 'lawyer')).fetchone()
            if lawyer:
                lawyer = dict(lawyer)
    return _render_with_csrf('case_new.html', request, {'lawyer': lawyer, 'lawyer_id': lawyer_id})


@app.post('/cases/new')
def create_case_form(
    request: Request,
    csrf_token: str = Form(...),
    title: str = Form(...),
    case_type: str = Form(...),
    description: str = Form(...),
    lawyer_id: int = Form(None),
):
    verify_csrf(request, csrf_token)
    user = require_user(request, ['client', 'admin'])
    
    with get_conn() as conn:
        cur = conn.execute(
            'INSERT INTO cases (client_user_id, lawyer_user_id, title, case_type, description, status) VALUES (?, ?, ?, ?, ?, ?)',
            (user['user_id'], lawyer_id, title.strip(), case_type.strip(), description.strip(), 'pending'),
        )
        case_id = cur.lastrowid
    
    log_action(user['user_id'], 'case.created', 'case', case_id)
    return RedirectResponse(f'/cases/{case_id}', status_code=303)


@app.get('/cases/{case_id}', response_class=HTMLResponse)
def case_detail_page(request: Request, case_id: int):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')
        
        if user['user_type'] != 'admin' and user['user_id'] not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=403, detail='Forbidden')
        
        client = conn.execute('SELECT * FROM users WHERE id = ?', (case['client_user_id'],)).fetchone()
        lawyer = None
        if case['lawyer_user_id']:
            lawyer = conn.execute('SELECT * FROM users WHERE id = ?', (case['lawyer_user_id'],)).fetchone()
        
        payments = conn.execute('SELECT * FROM payments WHERE case_id = ? ORDER BY id DESC', (case_id,)).fetchall()
        has_payment = len(payments) > 0
    
    return templates.TemplateResponse('case_detail.html', {
        'request': request,
        'user': user,
        'case': dict(case),
        'client': dict(client) if client else None,
        'lawyer': dict(lawyer) if lawyer else None,
        'payments': [dict(p) for p in payments],
        'has_payment': has_payment,
    })


@app.get('/cases/{case_id}/messages', response_class=HTMLResponse)
def case_messages_page(request: Request, case_id: int):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')
        
        if user['user_type'] != 'admin' and user['user_id'] not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=403, detail='Forbidden')
        
        messages = conn.execute('SELECT * FROM messages WHERE case_id = ? ORDER BY id ASC', (case_id,)).fetchall()
        
        # Determine other party
        if user['user_id'] == case['client_user_id']:
            other_party_id = case['lawyer_user_id']
        else:
            other_party_id = case['client_user_id']
        
        other_party = None
        if other_party_id:
            other_party = conn.execute('SELECT * FROM users WHERE id = ?', (other_party_id,)).fetchone()
    
    return _render_with_csrf('messages.html', request, {
        'case': dict(case),
        'messages': [dict(m) for m in messages],
        'other_party': dict(other_party) if other_party else None,
        'other_party_id': other_party_id,
        'current_user_id': user['user_id'],
    })


@app.get('/lawyers/{lawyer_id}', response_class=HTMLResponse)
def lawyer_profile_page(request: Request, lawyer_id: int):
    with get_conn() as conn:
        lawyer = conn.execute('SELECT * FROM users WHERE id = ? AND user_type = ?', (lawyer_id, 'lawyer')).fetchone()
        if not lawyer:
            raise HTTPException(status_code=404, detail='Lawyer not found')
        
        lawyer_data = conn.execute('SELECT * FROM lawyers WHERE user_id = ?', (lawyer_id,)).fetchone()
    
    return templates.TemplateResponse('lawyer_profile.html', {
        'request': request,
        'user': current_user(request),
        'lawyer': dict(lawyer),
        'lawyer_data': dict(lawyer_data) if lawyer_data else None,
    })


@app.get('/ai-assistant', response_class=HTMLResponse)
def ai_assistant_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    return _render_with_csrf('ai_assistant.html', request, {'user': user})


@app.get('/payments', response_class=HTMLResponse)
def payments_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        if user['user_type'] == 'admin':
            payments = conn.execute('SELECT * FROM payments ORDER BY id DESC LIMIT 100').fetchall()
        elif user['user_type'] == 'client':
            payments = conn.execute('SELECT * FROM payments WHERE client_user_id = ? ORDER BY id DESC', (user['user_id'],)).fetchall()
        else:
            payments = conn.execute('SELECT * FROM payments WHERE lawyer_user_id = ? ORDER BY id DESC', (user['user_id'],)).fetchall()
        
        payments_list = [dict(p) for p in payments]
        
        total_pending = sum(1 for p in payments_list if p['status'] == 'pending')
        total_paid = sum(1 for p in payments_list if p['status'] == 'paid')
        total_held = sum(1 for p in payments_list if p['escrow_status'] == 'held')
        total_amount = sum(p['amount'] for p in payments_list)
    
    return templates.TemplateResponse('payments.html', {
        'request': request,
        'user': user,
        'payments': payments_list,
        'total_pending': total_pending,
        'total_paid': total_paid,
        'total_held': total_held,
        'total_amount': total_amount,
    })


@app.get('/profile', response_class=HTMLResponse)
def profile_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        profile = conn.execute('SELECT * FROM users WHERE id = ?', (user['user_id'],)).fetchone()
        
        lawyer_data = None
        if user['user_type'] == 'lawyer':
            lawyer_data = conn.execute('SELECT * FROM lawyers WHERE user_id = ?', (user['user_id'],)).fetchone()
        
        cases_count = conn.execute(
            'SELECT COUNT(*) c FROM cases WHERE client_user_id = ? OR lawyer_user_id = ?',
            (user['user_id'], user['user_id'])
        ).fetchone()['c']
        
        payments_count = conn.execute(
            'SELECT COUNT(*) c FROM payments WHERE client_user_id = ? OR lawyer_user_id = ?',
            (user['user_id'], user['user_id'])
        ).fetchone()['c']
    
    return _render_with_csrf('profile.html', request, {
        'profile': dict(profile),
        'lawyer_data': dict(lawyer_data) if lawyer_data else None,
        'cases_count': cases_count,
        'payments_count': payments_count,
    })


@app.post('/profile/update')
def update_profile(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    import json as json_lib
    body = json_lib.loads(request._body.decode() if hasattr(request, '_body') else '{}')
    
    with get_conn() as conn:
        # Update user info
        if 'full_name' in body:
            conn.execute('UPDATE users SET full_name = ? WHERE id = ?', (body['full_name'].strip(), user['user_id']))
        
        # Update lawyer info
        if user['user_type'] == 'lawyer':
            updates = []
            params = []
            for field in ['bio', 'governorate', 'city', 'min_consultation_fee']:
                if field in body:
                    updates.append(f'{field} = ?')
                    params.append(body[field])
            
            if updates:
                params.append(user['user_id'])
                conn.execute(f"UPDATE lawyers SET {', '.join(updates)} WHERE user_id = ?", params)
    
    log_action(user['user_id'], 'profile.updated', 'user', user['user_id'])
    return {'success': True, 'message': 'Profile updated'}


@app.get('/admin', response_class=HTMLResponse)
def admin_page(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        users = conn.execute('SELECT user_type, COUNT(*) c FROM users GROUP BY user_type').fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
        open_cases = conn.execute("SELECT COUNT(*) c FROM cases WHERE status IN ('pending','accepted','in_progress')").fetchone()['c']
        pending_payments = conn.execute("SELECT COUNT(*) c FROM payments WHERE status IN ('pending','paid') AND escrow_status = 'held'").fetchone()['c']
    
    overview = {
        'users_by_type': {row['user_type']: row['c'] for row in users},
        'pending_verifications': pending_verifications,
        'open_cases': open_cases,
        'pending_payments_in_escrow': pending_payments,
    }
    
    return templates.TemplateResponse('admin.html', {
        'request': request,
        'user': user,
        'active_tab': 'overview',
        'overview': overview,
        'pending_verifications': pending_verifications,
    })


@app.get('/admin/verifications', response_class=HTMLResponse)
def admin_verifications_page(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        verifications = conn.execute(
            '''
            SELECT vr.*, u.full_name, u.email
            FROM lawyer_verification_requests vr
            JOIN users u ON u.id = vr.lawyer_user_id
            ORDER BY 
                CASE WHEN vr.status IN ('submitted', 'under_review') THEN 0 ELSE 1 END,
                vr.id DESC
            '''
        ).fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
    
    return templates.TemplateResponse('admin.html', {
        'request': request,
        'user': user,
        'active_tab': 'verifications',
        'verifications': [dict(v) for v in verifications],
        'pending_verifications': pending_verifications,
    })


@app.get('/admin/cases', response_class=HTMLResponse)
def admin_cases_page(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        cases = conn.execute(
            '''
            SELECT c.*, 
                   client.full_name as client_name,
                   lawyer.full_name as lawyer_name
            FROM cases c
            LEFT JOIN users client ON c.client_user_id = client.id
            LEFT JOIN users lawyer ON c.lawyer_user_id = lawyer.id
            ORDER BY c.id DESC
            LIMIT 100
            '''
        ).fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
    
    return templates.TemplateResponse('admin.html', {
        'request': request,
        'user': user,
        'active_tab': 'cases',
        'cases': [dict(c) for c in cases],
        'pending_verifications': pending_verifications,
    })


@app.get('/admin/payments', response_class=HTMLResponse)
def admin_payments_page(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        payments = conn.execute('SELECT * FROM payments ORDER BY id DESC LIMIT 100').fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
    
    return templates.TemplateResponse('admin.html', {
        'request': request,
        'user': user,
        'active_tab': 'payments',
        'payments': [dict(p) for p in payments],
        'pending_verifications': pending_verifications,
    })


@app.get('/admin/audit-logs', response_class=HTMLResponse)
def admin_audit_logs_page(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        audit_logs = conn.execute('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200').fetchall()
        pending_verifications = conn.execute("SELECT COUNT(*) c FROM lawyer_verification_requests WHERE status IN ('submitted','under_review')").fetchone()['c']
    
    return templates.TemplateResponse('admin.html', {
        'request': request,
        'user': user,
        'active_tab': 'audit',
        'audit_logs': [dict(log) for log in audit_logs],
        'pending_verifications': pending_verifications,
    })


# =====================================================
# New Page Routes - Extended
# =====================================================

@app.get('/pricing', response_class=HTMLResponse)
def pricing_page(request: Request):
    return templates.TemplateResponse('pricing.html', {'request': request, 'user': current_user(request)})


@app.get('/terms', response_class=HTMLResponse)
def terms_page(request: Request):
    return templates.TemplateResponse('terms.html', {'request': request, 'user': current_user(request)})


@app.get('/privacy', response_class=HTMLResponse)
def privacy_page(request: Request):
    return templates.TemplateResponse('privacy.html', {'request': request, 'user': current_user(request)})


@app.get('/refund-policy', response_class=HTMLResponse)
def refund_policy_page(request: Request):
    return templates.TemplateResponse('refund_policy.html', {'request': request, 'user': current_user(request)})


@app.get('/contact', response_class=HTMLResponse)
def contact_page(request: Request):
    return _render_with_csrf('contact.html', request, {'user': current_user(request)})


@app.get('/faq', response_class=HTMLResponse)
def faq_page(request: Request):
    with get_conn() as conn:
        faqs = conn.execute('SELECT * FROM faqs WHERE is_active = 1 ORDER BY display_order, id').fetchall()
    return templates.TemplateResponse('faq.html', {'request': request, 'user': current_user(request), 'faqs': [dict(f) for f in faqs]})


@app.get('/appointments', response_class=HTMLResponse)
def appointments_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        appointments = conn.execute('''
            SELECT a.*, client.full_name as client_name, lawyer.full_name as lawyer_name
            FROM appointments a
            JOIN users client ON a.client_user_id = client.id
            JOIN users lawyer ON a.lawyer_user_id = lawyer.id
            WHERE a.client_user_id = ? OR a.lawyer_user_id = ?
            ORDER BY a.start_datetime DESC
        ''', (user['user_id'], user['user_id'])).fetchall()
        
        # Count by status
        status_counts = conn.execute('''
            SELECT status, COUNT(*) as c FROM appointments
            WHERE client_user_id = ? OR lawyer_user_id = ?
            GROUP BY status
        ''', (user['user_id'], user['user_id'])).fetchall()
        
        counts = {row['status']: row['c'] for row in status_counts}
    
    return templates.TemplateResponse('appointments.html', {
        'request': request,
        'user': user,
        'appointments': [dict(a) for a in appointments],
        'upcoming_count': counts.get('confirmed', 0) + counts.get('pending', 0),
        'completed_count': counts.get('completed', 0),
        'cancelled_count': counts.get('cancelled', 0),
        'pending_count': counts.get('pending', 0),
    })


@app.get('/documents', response_class=HTMLResponse)
def documents_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        documents = conn.execute('''
            SELECT * FROM documents
            WHERE user_id = ?
            ORDER BY created_at DESC
        ''', (user['user_id'],)).fetchall()
        
        cases = conn.execute('''
            SELECT id, title FROM cases
            WHERE client_user_id = ? OR lawyer_user_id = ?
            ORDER BY id DESC
        ''', (user['user_id'], user['user_id'])).fetchall()
        
        # Count by type
        total = len(documents)
        docs_count = sum(1 for d in documents if d['mime_type'] and ('pdf' in d['mime_type'] or 'word' in d['mime_type'] or 'document' in d['mime_type']))
        images_count = sum(1 for d in documents if d['mime_type'] and 'image' in d['mime_type'])
        total_size = sum(d['file_size'] or 0 for d in documents)
        
    return templates.TemplateResponse('documents.html', {
        'request': request,
        'user': user,
        'documents': [dict(d) for d in documents],
        'cases': [dict(c) for c in cases],
        'total_documents': total,
        'documents_count': docs_count,
        'images_count': images_count,
        'storage_used': f'{total_size / (1024 * 1024):.1f} MB' if total_size > 0 else '0 MB',
    })


@app.get('/notifications', response_class=HTMLResponse)
def notifications_page(request: Request):
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        notifications = conn.execute('''
            SELECT * FROM notifications
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT 100
        ''', (user['user_id'],)).fetchall()
        
        unread_count = conn.execute('''
            SELECT COUNT(*) as c FROM notifications
            WHERE user_id = ? AND is_read = 0
        ''', (user['user_id'],)).fetchone()['c']
    
    return templates.TemplateResponse('notifications.html', {
        'request': request,
        'user': user,
        'notifications': [dict(n) for n in notifications],
        'unread_count': unread_count,
        'has_more': len(notifications) >= 100,
    })


@app.get('/lawyers/{lawyer_id}/reviews', response_class=HTMLResponse)
def lawyer_reviews_page(request: Request, lawyer_id: int):
    with get_conn() as conn:
        lawyer = conn.execute('''
            SELECT u.*, l.governorate, l.city, l.is_verified, l.rating_average, l.rating_count
            FROM users u
            JOIN lawyers l ON l.user_id = u.id
            WHERE u.id = ? AND u.user_type = 'lawyer'
        ''', (lawyer_id,)).fetchone()
        
        if not lawyer:
            raise HTTPException(status_code=404, detail='Lawyer not found')
        
        reviews = conn.execute('''
            SELECT r.*,
                CASE WHEN r.is_anonymous = 1 THEN 'مجهول' ELSE u.full_name END as reviewer_name
            FROM reviews r
            JOIN users u ON r.reviewer_user_id = u.id
            WHERE r.lawyer_user_id = ? AND r.is_public = 1
            ORDER BY r.created_at DESC
        ''', (lawyer_id,)).fetchall()
        
        # Rating distribution
        distribution = conn.execute('''
            SELECT rating, COUNT(*) as c FROM reviews
            WHERE lawyer_user_id = ? AND is_public = 1
            GROUP BY rating
        ''', (lawyer_id,)).fetchall()
        
        rating_dist = {i: 0 for i in range(1, 6)}
        for row in distribution:
            rating_dist[row['rating']] = row['c']
        
        # Check if current user can review
        user = current_user(request)
        can_review = False
        if user and user['user_type'] == 'client':
            existing = conn.execute('''
                SELECT id FROM cases
                WHERE client_user_id = ? AND lawyer_user_id = ? AND status = 'completed'
            ''', (user['user_id'], lawyer_id)).fetchone()
            can_review = existing is not None
    
    return templates.TemplateResponse('reviews.html', {
        'request': request,
        'user': current_user(request),
        'lawyer': dict(lawyer),
        'reviews': [dict(r) for r in reviews],
        'rating_average': lawyer['rating_average'] or 0,
        'rating_count': lawyer['rating_count'] or 0,
        'rating_distribution': rating_dist,
        'can_review': can_review,
    })


# =====================================================
# New API Endpoints - Extended
# =====================================================

@app.get('/api/notifications')
def api_list_notifications(request: Request, page: int = 1, unread_only: bool = False):
    user = require_user(request)
    per_page = 20
    
    with get_conn() as conn:
        query = 'SELECT * FROM notifications WHERE user_id = ?'
        params = [user['user_id']]
        
        if unread_only:
            query += ' AND is_read = 0'
        
        query += ' ORDER BY created_at DESC LIMIT ? OFFSET ?'
        params.extend([per_page, (page - 1) * per_page])
        
        rows = conn.execute(query, params).fetchall()
        
        count = conn.execute(
            'SELECT COUNT(*) as c FROM notifications WHERE user_id = ?',
            (user['user_id'],)
        ).fetchone()['c']
    
    return {
        'success': True,
        'data': [dict(row) for row in rows],
        'total': count,
        'page': page,
        'per_page': per_page,
    }


@app.post('/api/notifications/{notification_id}/read')
def api_mark_notification_read(request: Request, notification_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        conn.execute('''
            UPDATE notifications SET is_read = 1, read_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ?
        ''', (notification_id, user['user_id']))
    
    return {'success': True}


@app.post('/api/notifications/read-all')
def api_mark_all_notifications_read(request: Request):
    user = require_user(request)
    
    with get_conn() as conn:
        conn.execute('''
            UPDATE notifications SET is_read = 1, read_at = CURRENT_TIMESTAMP
            WHERE user_id = ? AND is_read = 0
        ''', (user['user_id'],))
    
    return {'success': True}


@app.delete('/api/notifications/{notification_id}')
def api_delete_notification(request: Request, notification_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        conn.execute('DELETE FROM notifications WHERE id = ? AND user_id = ?', (notification_id, user['user_id']))
    
    return {'success': True}


@app.get('/api/appointments')
def api_list_appointments(request: Request, status: str = None, upcoming: bool = False):
    user = require_user(request)
    
    with get_conn() as conn:
        query = '''
            SELECT a.*, client.full_name as client_name, lawyer.full_name as lawyer_name
            FROM appointments a
            JOIN users client ON a.client_user_id = client.id
            JOIN users lawyer ON a.lawyer_user_id = lawyer.id
            WHERE (a.client_user_id = ? OR a.lawyer_user_id = ?)
        '''
        params = [user['user_id'], user['user_id']]
        
        if status:
            query += ' AND a.status = ?'
            params.append(status)
        
        if upcoming:
            query += ' AND a.start_datetime >= datetime("now")'
        
        query += ' ORDER BY a.start_datetime ASC LIMIT 100'
        
        rows = conn.execute(query, params).fetchall()
    
    return {'success': True, 'data': [dict(row) for row in rows]}


@app.post('/api/appointments/{appointment_id}/confirm')
def api_confirm_appointment(request: Request, appointment_id: int):
    user = require_user(request, ['lawyer', 'admin'])
    
    with get_conn() as conn:
        appointment = conn.execute('SELECT * FROM appointments WHERE id = ?', (appointment_id,)).fetchone()
        
        if not appointment:
            raise HTTPException(status_code=404, detail='Appointment not found')
        
        if user['user_type'] != 'admin' and appointment['lawyer_user_id'] != user['user_id']:
            raise HTTPException(status_code=403, detail='Forbidden')
        
        conn.execute('''
            UPDATE appointments SET status = 'confirmed', updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (appointment_id,))
    
    log_action(user['user_id'], 'appointment.confirmed', 'appointment', appointment_id)
    return {'success': True}


@app.post('/api/appointments/{appointment_id}/cancel')
def api_cancel_appointment(request: Request, appointment_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        appointment = conn.execute('SELECT * FROM appointments WHERE id = ?', (appointment_id,)).fetchone()
        
        if not appointment:
            raise HTTPException(status_code=404, detail='Appointment not found')
        
        if user['user_type'] != 'admin' and user['user_id'] not in (appointment['client_user_id'], appointment['lawyer_user_id']):
            raise HTTPException(status_code=403, detail='Forbidden')
        
        conn.execute('''
            UPDATE appointments SET status = 'cancelled', cancelled_by = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (user['user_id'], appointment_id))
    
    log_action(user['user_id'], 'appointment.cancelled', 'appointment', appointment_id)
    return {'success': True}


@app.get('/api/reviews')
def api_list_reviews(request: Request, lawyer_id: int, page: int = 1):
    per_page = 20
    
    with get_conn() as conn:
        rows = conn.execute('''
            SELECT r.*,
                CASE WHEN r.is_anonymous = 1 THEN 'مجهول' ELSE u.full_name END as reviewer_name
            FROM reviews r
            JOIN users u ON r.reviewer_user_id = u.id
            WHERE r.lawyer_user_id = ? AND r.is_public = 1
            ORDER BY r.created_at DESC
            LIMIT ? OFFSET ?
        ''', (lawyer_id, per_page, (page - 1) * per_page)).fetchall()
        
        count = conn.execute(
            'SELECT COUNT(*) as c FROM reviews WHERE lawyer_user_id = ? AND is_public = 1',
            (lawyer_id,)
        ).fetchone()['c']
    
    return {
        'success': True,
        'data': [dict(row) for row in rows],
        'total': count,
        'page': page,
    }


class ReviewCreatePayload(BaseModel):
    lawyer_user_id: int | None = None
    rating: int = Field(ge=1, le=5)
    title: str | None = Field(default=None, max_length=200)
    content: str = Field(min_length=10, max_length=2000)
    pros: str | None = Field(default=None, max_length=500)
    cons: str | None = Field(default=None, max_length=500)
    is_anonymous: bool = False


@app.post('/api/reviews')
def api_create_review(request: Request, payload: ReviewCreatePayload):
    user = require_user(request, ['client'])
    
    with get_conn() as conn:
        # Check existing review
        existing = conn.execute('''
            SELECT id FROM reviews WHERE reviewer_user_id = ? AND lawyer_user_id = ?
        ''', (user['user_id'], payload.lawyer_user_id)).fetchone()
        
        if existing:
            raise HTTPException(status_code=400, detail='لقد قمت بتقييم هذا المحامي مسبقاً')
        
        cursor = conn.execute('''
            INSERT INTO reviews (reviewer_user_id, lawyer_user_id, rating, title, content, pros, cons, is_anonymous)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            user['user_id'], payload.lawyer_user_id, payload.rating,
            payload.title, payload.content, payload.pros, payload.cons,
            int(payload.is_anonymous)
        ))
        
        # Update lawyer rating
        avg = conn.execute('''
            SELECT AVG(rating) as avg_rating, COUNT(*) as count FROM reviews
            WHERE lawyer_user_id = ? AND is_public = 1
        ''', (payload.lawyer_user_id,)).fetchone()
        
        conn.execute('''
            UPDATE lawyers SET rating_average = ?, rating_count = ?
            WHERE user_id = ?
        ''', (avg['avg_rating'], avg['count'], payload.lawyer_user_id))
    
    log_action(user['user_id'], 'review.created', 'review', cursor.lastrowid)
    return JSONResponse({'success': True}, status_code=201)


@app.post('/api/reviews/{review_id}/helpful')
def api_mark_review_helpful(request: Request, review_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        existing = conn.execute('''
            SELECT id FROM review_helpful WHERE review_id = ? AND user_id = ?
        ''', (review_id, user['user_id'])).fetchone()
        
        if existing:
            conn.execute('DELETE FROM review_helpful WHERE id = ?', (existing['id'],))
        else:
            conn.execute('''
                INSERT INTO review_helpful (review_id, user_id, is_helpful)
                VALUES (?, ?, 1)
            ''', (review_id, user['user_id']))
        
        count = conn.execute('''
            SELECT COUNT(*) as c FROM review_helpful WHERE review_id = ? AND is_helpful = 1
        ''', (review_id,)).fetchone()['c']
        
        conn.execute('UPDATE reviews SET helpful_count = ? WHERE id = ?', (count, review_id))
    
    return {'success': True, 'helpful_count': count}


@app.get('/api/favorites')
def api_list_favorites(request: Request):
    user = require_user(request)
    
    with get_conn() as conn:
        rows = conn.execute('''
            SELECT f.*, u.full_name, l.governorate, l.city, l.min_consultation_fee, l.rating_average, l.is_verified
            FROM favorites f
            JOIN users u ON f.lawyer_user_id = u.id
            JOIN lawyers l ON l.user_id = u.id
            WHERE f.user_id = ?
            ORDER BY f.created_at DESC
        ''', (user['user_id'],)).fetchall()
    
    return {'success': True, 'data': [dict(row) for row in rows]}


@app.post('/api/favorites/{lawyer_id}')
def api_add_favorite(request: Request, lawyer_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        existing = conn.execute('''
            SELECT id FROM favorites WHERE user_id = ? AND lawyer_user_id = ?
        ''', (user['user_id'], lawyer_id)).fetchone()
        
        if existing:
            raise HTTPException(status_code=400, detail='المحامي موجود بالفعل في المفضلة')
        
        conn.execute('''
            INSERT INTO favorites (user_id, lawyer_user_id) VALUES (?, ?)
        ''', (user['user_id'], lawyer_id))
    
    return {'success': True}


@app.delete('/api/favorites/{lawyer_id}')
def api_remove_favorite(request: Request, lawyer_id: int):
    user = require_user(request)
    
    with get_conn() as conn:
        conn.execute('''
            DELETE FROM favorites WHERE user_id = ? AND lawyer_user_id = ?
        ''', (user['user_id'], lawyer_id))
    
    return {'success': True}


@app.get('/api/search/lawyers')
def api_search_lawyers(
    request: Request,
    q: str = '',
    governorate: str = None,
    city: str = None,
    min_fee: float = None,
    max_fee: float = None,
    verified: bool = False,
    page: int = 1,
):
    per_page = 20
    
    with get_conn() as conn:
        query = '''
            SELECT u.id, u.full_name, u.is_verified,
                l.bar_registration_number, l.governorate, l.city, l.bio,
                l.min_consultation_fee, l.rating_average, l.rating_count
            FROM users u
            JOIN lawyers l ON l.user_id = u.id
            WHERE u.user_type = 'lawyer' AND u.is_active = 1
        '''
        params = []
        
        if q:
            query += ' AND (u.full_name LIKE ? OR l.bio LIKE ?)'
            params.extend([f'%{q}%', f'%{q}%'])
        
        if governorate:
            query += ' AND l.governorate = ?'
            params.append(governorate)
        
        if city:
            query += ' AND l.city = ?'
            params.append(city)
        
        if min_fee is not None:
            query += ' AND l.min_consultation_fee >= ?'
            params.append(min_fee)
        
        if max_fee is not None:
            query += ' AND l.min_consultation_fee <= ?'
            params.append(max_fee)
        
        if verified:
            query += ' AND l.is_verified = 1'
        
        # Count
        count_query = query.replace(
            'SELECT u.id, u.full_name, u.is_verified,',
            'SELECT COUNT(*) as c FROM users u JOIN lawyers l ON l.user_id = u.id WHERE'
        ).split('WHERE')[0] + 'WHERE' + query.split('WHERE')[1]
        
        count = conn.execute(f'SELECT COUNT(*) as c FROM ({query})', params).fetchone()['c']
        
        query += ' ORDER BY l.is_verified DESC, l.rating_average DESC LIMIT ? OFFSET ?'
        params.extend([per_page, (page - 1) * per_page])
        
        rows = conn.execute(query, params).fetchall()
    
    return {
        'success': True,
        'data': [dict(row) for row in rows],
        'total': count,
        'page': page,
        'per_page': per_page,
        'pages': (count + per_page - 1) // per_page,
    }


@app.get('/api/statistics')
def api_statistics(request: Request):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        # Users
        users = conn.execute('SELECT user_type, COUNT(*) as c FROM users WHERE is_active = 1 GROUP BY user_type').fetchall()
        
        # Cases
        cases = conn.execute('SELECT status, COUNT(*) as c FROM cases GROUP BY status').fetchall()
        
        # Payments
        payments = conn.execute('''
            SELECT 
                SUM(CASE WHEN status = 'paid' THEN amount ELSE 0 END) as total_paid,
                SUM(CASE WHEN status = 'pending' THEN amount ELSE 0 END) as total_pending,
                COUNT(*) as count
            FROM payments
        ''').fetchone()
        
        # Recent activity
        recent = conn.execute('''
            SELECT action, COUNT(*) as c FROM audit_logs
            WHERE created_at >= datetime('now', '-7 days')
            GROUP BY action
            ORDER BY c DESC
            LIMIT 10
        ''').fetchall()
    
    return {
        'success': True,
        'data': {
            'users': {row['user_type']: row['c'] for row in users},
            'cases': {row['status']: row['c'] for row in cases},
            'payments': {
                'total_paid': payments['total_paid'] or 0,
                'total_pending': payments['total_pending'] or 0,
                'count': payments['count'],
            },
            'recent_activity': [dict(row) for row in recent],
        }
    }


# =====================================================
# PWA Routes
# =====================================================

@app.get('/manifest.json')
def manifest():
    return FileResponse('static/manifest.json', media_type='application/json')


@app.get('/sw.js')
def service_worker():
    return FileResponse('static/sw.js', media_type='application/javascript')


@app.get('/offline.html')
def offline():
    return FileResponse('static/offline.html', media_type='text/html')


# =====================================================
# Payment Routes
# =====================================================

@app.post('/api/payments/stripe/create')
def create_stripe_payment(request: Request, payload: dict):
    from app.payments import get_payment_gateway
    
    user = require_user(request, ['client', 'admin'])
    
    gateway = get_payment_gateway('stripe')
    result = gateway.create_payment(
        amount=payload['amount'],
        currency=payload.get('currency', 'EGP'),
        description=payload.get('description', 'حقوقي - دفع'),
        metadata={'user_id': user['user_id'], 'case_id': payload.get('case_id')}
    )
    
    if result.success:
        return {'success': True, 'data': result.raw_response}
    else:
        raise HTTPException(status_code=400, detail=result.error_message)


@app.post('/api/payments/paypal/create')
def create_paypal_payment(request: Request, payload: dict):
    from app.payments import get_payment_gateway
    
    user = require_user(request, ['client', 'admin'])
    
    gateway = get_payment_gateway('paypal')
    result = gateway.create_payment(
        amount=payload['amount'],
        currency=payload.get('currency', 'USD'),
        description=payload.get('description', 'Hoqouqi Payment'),
        metadata={
            'user_id': user['user_id'],
            'case_id': payload.get('case_id'),
            'return_url': payload.get('return_url', '/payments/success'),
            'cancel_url': payload.get('cancel_url', '/payments/cancel'),
        }
    )
    
    if result.success:
        return {'success': True, 'data': {'redirect_url': result.redirect_url, 'order_id': result.transaction_id}}
    else:
        raise HTTPException(status_code=400, detail=result.error_message)


@app.post('/api/payments/fawry/create')
def create_fawry_payment(request: Request, payload: dict):
    from app.payments import get_payment_gateway
    
    user = require_user(request, ['client', 'admin'])
    
    with get_conn() as conn:
        user_data = conn.execute('SELECT * FROM users WHERE id = ?', (user['user_id'],)).fetchone()
    
    gateway = get_payment_gateway('fawry')
    result = gateway.create_payment(
        amount=payload['amount'],
        currency='EGP',
        description=payload.get('description', 'حقوقي - دفع'),
        metadata={
            'user_id': user['user_id'],
            'case_id': payload.get('case_id'),
            'customer_email': user_data['email'],
            'customer_mobile': user_data.get('phone', ''),
            'return_url': payload.get('return_url', '/payments/success'),
        }
    )
    
    if result.success:
        return {'success': True, 'data': result.raw_response}
    else:
        raise HTTPException(status_code=400, detail=result.error_message)


@app.get('/api/payments/available-gateways')
def get_available_payment_gateways():
    from app.payments import get_available_gateways
    return {'success': True, 'data': get_available_gateways()}


# =====================================================
# OAuth Routes
# =====================================================

@app.get('/auth/{provider}')
def oauth_start(request: Request, provider: str):
    from app.oauth import get_oauth_provider, OAuthStateManager
    
    try:
        oauth = get_oauth_provider(provider)
        state = OAuthStateManager.create_state({'provider': provider})
        redirect_uri = f"{request.base_url}auth/{provider}/callback"
        auth_url = oauth.get_authorization_url(redirect_uri, state)
        return RedirectResponse(auth_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get('/auth/{provider}/callback')
def oauth_callback(request: Request, provider: str, code: str = None, state: str = None, error: str = None):
    from app.oauth import get_oauth_provider, OAuthStateManager, link_oauth_account, find_user_by_oauth
    
    if error:
        return templates.TemplateResponse('oauth_error.html', {'request': request, 'error': error})
    
    state_data = OAuthStateManager.verify_state(state)
    if not state_data:
        raise HTTPException(status_code=400, detail='Invalid state')
    
    try:
        oauth = get_oauth_provider(provider)
        redirect_uri = f"{request.base_url}auth/{provider}/callback"
        
        tokens = oauth.exchange_code(code, redirect_uri)
        oauth_user = oauth.get_user_info(tokens['access_token'])
        
        with get_conn() as conn:
            # Check if user exists
            existing_user = find_user_by_oauth(provider, oauth_user.provider_user_id, conn)
            
            if existing_user:
                # Login existing user
                token = create_session_token(existing_user['id'], existing_user['user_type'])
            else:
                # Check if email exists
                email_user = conn.execute('SELECT * FROM users WHERE email = ?', (oauth_user.email.lower(),)).fetchone()
                
                if email_user:
                    # Link OAuth to existing account
                    link_oauth_account(email_user['id'], oauth_user, conn)
                    token = create_session_token(email_user['id'], email_user['user_type'])
                else:
                    # Create new user
                    cur = conn.execute(
                        'INSERT INTO users (email, password_hash, user_type, full_name, avatar_url, is_email_verified) VALUES (?, ?, ?, ?, ?, ?)',
                        (oauth_user.email.lower(), '', 'client', oauth_user.name, oauth_user.picture, 1)
                    )
                    user_id = cur.lastrowid
                    link_oauth_account(user_id, oauth_user, conn)
                    token = create_session_token(user_id, 'client')
        
        response = RedirectResponse('/dashboard', status_code=303)
        response.set_cookie('hq_session', token, httponly=True, samesite='lax', secure=is_secure_cookie_enabled(), max_age=60*60*24*7)
        return response
        
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get('/api/auth/providers')
def get_oauth_providers():
    from app.oauth import get_available_providers
    return {'success': True, 'data': get_available_providers()}


# =====================================================
# SMS Routes
# =====================================================

@app.post('/api/sms/send-otp')
def send_otp(request: Request, payload: dict):
    from app.sms import get_sms_gateway, OTPManager, send_templated_sms
    
    phone = payload.get('phone')
    if not phone:
        raise HTTPException(status_code=400, detail='Phone number required')
    
    otp = OTPManager.generate_otp(phone)
    result = send_templated_sms('verification', phone, otp=otp)
    
    if result.success:
        return {'success': True, 'message': 'تم إرسال رمز التحقق'}
    else:
        raise HTTPException(status_code=500, detail=result.error_message)


@app.post('/api/sms/verify-otp')
def verify_otp(request: Request, payload: dict):
    from app.sms import OTPManager
    
    phone = payload.get('phone')
    otp = payload.get('otp')
    
    if not phone or not otp:
        raise HTTPException(status_code=400, detail='Phone and OTP required')
    
    if OTPManager.verify_otp(phone, otp):
        return {'success': True, 'message': 'تم التحقق بنجاح'}
    else:
        raise HTTPException(status_code=400, detail='رمز التحقق غير صحيح أو منتهي الصلاحية')


# =====================================================
# Reports Routes
# =====================================================

@app.get('/api/reports/case/{case_id}/pdf')
def generate_case_pdf(request: Request, case_id: int):
    from app.reports import generate_case_report
    from fastapi.responses import Response
    
    user = require_user(request, ['client', 'lawyer', 'admin'])
    
    with get_conn() as conn:
        case = conn.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail='Case not found')
        
        if user['user_type'] != 'admin' and user['user_id'] not in {case['client_user_id'], case['lawyer_user_id']}:
            raise HTTPException(status_code=403, detail='Forbidden')
        
        client = conn.execute('SELECT * FROM users WHERE id = ?', (case['client_user_id'],)).fetchone()
        lawyer = None
        if case['lawyer_user_id']:
            lawyer = conn.execute('SELECT * FROM users WHERE id = ?', (case['lawyer_user_id'],)).fetchone()
        
        messages = conn.execute('SELECT * FROM messages WHERE case_id = ? ORDER BY id ASC', (case_id,)).fetchall()
        payments = conn.execute('SELECT * FROM payments WHERE case_id = ? ORDER BY id DESC', (case_id,)).fetchall()
    
    pdf_content = generate_case_report(
        dict(case),
        dict(client) if client else {},
        dict(lawyer) if lawyer else {},
        [dict(m) for m in messages],
        [dict(p) for p in payments]
    )
    
    # Check if it's HTML (fallback) or PDF
    content_type = 'application/pdf' if pdf_content[:4] == b'%PDF' else 'text/html; charset=utf-8'
    
    return Response(
        content=pdf_content,
        media_type=content_type,
        headers={
            'Content-Disposition': f'attachment; filename="case_{case_id}_report.{"pdf" if content_type == "application/pdf" else "html"}"'
        }
    )


@app.get('/api/reports/analytics')
def get_analytics_report(request: Request, period: str = 'month'):
    user = require_user(request, ['admin'])
    
    with get_conn() as conn:
        # Total users
        total_users = conn.execute('SELECT COUNT(*) as c FROM users WHERE is_active = 1').fetchone()['c']
        clients = conn.execute("SELECT COUNT(*) as c FROM users WHERE user_type = 'client' AND is_active = 1").fetchone()['c']
        lawyers = conn.execute("SELECT COUNT(*) as c FROM users WHERE user_type = 'lawyer' AND is_active = 1").fetchone()['c']
        
        # Cases
        total_cases = conn.execute('SELECT COUNT(*) as c FROM cases').fetchone()['c']
        pending_cases = conn.execute("SELECT COUNT(*) as c FROM cases WHERE status = 'pending'").fetchone()['c']
        in_progress_cases = conn.execute("SELECT COUNT(*) as c FROM cases WHERE status = 'in_progress'").fetchone()['c']
        completed_cases = conn.execute("SELECT COUNT(*) as c FROM cases WHERE status = 'completed'").fetchone()['c']
        cancelled_cases = conn.execute("SELECT COUNT(*) as c FROM cases WHERE status = 'cancelled'").fetchone()['c']
        
        # Revenue
        total_revenue = conn.execute("SELECT SUM(amount) as total FROM payments WHERE status = 'paid'").fetchone()['total'] or 0
    
    return {
        'success': True,
        'data': {
            'total_users': total_users,
            'clients': clients,
            'clients_percentage': round(clients / total_users * 100, 1) if total_users > 0 else 0,
            'lawyers': lawyers,
            'lawyers_percentage': round(lawyers / total_users * 100, 1) if total_users > 0 else 0,
            'total_cases': total_cases,
            'pending_cases': pending_cases,
            'in_progress_cases': in_progress_cases,
            'completed_cases': completed_cases,
            'cancelled_cases': cancelled_cases,
            'total_revenue': total_revenue,
        }
    }


# =====================================================
# Subscriptions Routes  
# =====================================================

@app.get('/api/subscriptions/plans')
def get_subscription_plans():
    with get_conn() as conn:
        plans = conn.execute('SELECT * FROM subscription_plans WHERE is_active = 1 ORDER BY display_order').fetchall()
    return {'success': True, 'data': [dict(p) for p in plans]}


@app.get('/api/subscriptions/my')
def get_my_subscription(request: Request):
    user = require_user(request)
    
    with get_conn() as conn:
        subscription = conn.execute('''
            SELECT s.*, p.name as plan_name, p.features
            FROM subscriptions s
            JOIN subscription_plans p ON s.plan_id = p.id
            WHERE s.user_id = ? AND s.status = 'active'
            ORDER BY s.id DESC
            LIMIT 1
        ''', (user['user_id'],)).fetchone()
    
    return {'success': True, 'data': dict(subscription) if subscription else None}
