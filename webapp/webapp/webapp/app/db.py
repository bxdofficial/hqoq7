import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.getenv('APP_DB_PATH', 'hoqouqi.db')

SCHEMA = '''
-- =====================================================
-- Users & Authentication
-- =====================================================
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  user_type TEXT NOT NULL CHECK (user_type IN ('client','lawyer','admin')),
  full_name TEXT NOT NULL,
  phone TEXT,
  avatar_url TEXT,
  is_verified INTEGER DEFAULT 0,
  is_active INTEGER DEFAULT 1,
  is_email_verified INTEGER DEFAULT 0,
  is_phone_verified INTEGER DEFAULT 0,
  two_factor_enabled INTEGER DEFAULT 0,
  two_factor_secret TEXT,
  last_login_at DATETIME,
  last_login_ip TEXT,
  failed_login_attempts INTEGER DEFAULT 0,
  locked_until DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  is_active INTEGER DEFAULT 1,
  expires_at DATETIME NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  success INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  used INTEGER DEFAULT 0,
  expires_at DATETIME NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS email_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  used INTEGER DEFAULT 0,
  expires_at DATETIME NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS phone_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  phone TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  used INTEGER DEFAULT 0,
  expires_at DATETIME NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- =====================================================
-- Lawyers
-- =====================================================
CREATE TABLE IF NOT EXISTS lawyers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER UNIQUE NOT NULL,
  bar_registration_number TEXT UNIQUE,
  bar_level TEXT,
  governorate TEXT,
  city TEXT,
  address TEXT,
  bio TEXT,
  experience_years INTEGER DEFAULT 0,
  min_consultation_fee INTEGER DEFAULT 400,
  hourly_rate INTEGER,
  accepts_online INTEGER DEFAULT 1,
  accepts_in_person INTEGER DEFAULT 1,
  is_verified INTEGER DEFAULT 0,
  verification_date DATETIME,
  rating_average REAL DEFAULT 0,
  rating_count INTEGER DEFAULT 0,
  cases_completed INTEGER DEFAULT 0,
  response_time_hours INTEGER DEFAULT 24,
  languages TEXT DEFAULT 'العربية',
  education TEXT,
  certifications TEXT,
  awards TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS lawyer_specializations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lawyer_id INTEGER NOT NULL,
  specialization_id INTEGER NOT NULL,
  is_primary INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (lawyer_id) REFERENCES lawyers(id) ON DELETE CASCADE,
  FOREIGN KEY (specialization_id) REFERENCES specializations(id) ON DELETE CASCADE,
  UNIQUE(lawyer_id, specialization_id)
);

CREATE TABLE IF NOT EXISTS specializations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  name_en TEXT,
  description TEXT,
  icon TEXT,
  is_active INTEGER DEFAULT 1,
  display_order INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS lawyer_availability (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lawyer_id INTEGER NOT NULL,
  day_of_week INTEGER NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  is_available INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (lawyer_id) REFERENCES lawyers(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS lawyer_holidays (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lawyer_id INTEGER NOT NULL,
  date DATE NOT NULL,
  reason TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (lawyer_id) REFERENCES lawyers(id) ON DELETE CASCADE
);

-- =====================================================
-- Cases
-- =====================================================
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_user_id INTEGER NOT NULL,
  lawyer_user_id INTEGER,
  title TEXT NOT NULL,
  case_type TEXT NOT NULL,
  case_number TEXT,
  court_name TEXT,
  description TEXT NOT NULL,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','accepted','rejected','in_progress','completed','cancelled','on_hold')),
  priority TEXT DEFAULT 'normal' CHECK (priority IN ('low','normal','high','urgent')),
  estimated_completion DATE,
  actual_completion DATE,
  budget_min REAL,
  budget_max REAL,
  is_confidential INTEGER DEFAULT 0,
  tags TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (client_user_id) REFERENCES users(id),
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_updates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  update_type TEXT NOT NULL,
  title TEXT NOT NULL,
  content TEXT,
  is_internal INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  assigned_to INTEGER,
  title TEXT NOT NULL,
  description TEXT,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','in_progress','completed','cancelled')),
  priority TEXT DEFAULT 'normal',
  due_date DATETIME,
  completed_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
  FOREIGN KEY (assigned_to) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  content TEXT NOT NULL,
  is_private INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- =====================================================
-- Appointments
-- =====================================================
CREATE TABLE IF NOT EXISTS appointments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_user_id INTEGER NOT NULL,
  lawyer_user_id INTEGER NOT NULL,
  case_id INTEGER,
  title TEXT NOT NULL,
  description TEXT,
  appointment_type TEXT DEFAULT 'consultation' CHECK (appointment_type IN ('consultation','meeting','court_date','follow_up','other')),
  meeting_type TEXT DEFAULT 'online' CHECK (meeting_type IN ('online','in_person','phone')),
  meeting_link TEXT,
  location TEXT,
  start_datetime DATETIME NOT NULL,
  end_datetime DATETIME NOT NULL,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','confirmed','cancelled','completed','no_show')),
  cancellation_reason TEXT,
  cancelled_by INTEGER,
  reminder_sent INTEGER DEFAULT 0,
  notes TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (client_user_id) REFERENCES users(id),
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id),
  FOREIGN KEY (case_id) REFERENCES cases(id)
);

-- =====================================================
-- Documents & Files
-- =====================================================
CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  case_id INTEGER,
  title TEXT NOT NULL,
  description TEXT,
  document_type TEXT,
  file_path TEXT NOT NULL,
  file_name TEXT NOT NULL,
  file_size INTEGER,
  mime_type TEXT,
  is_template INTEGER DEFAULT 0,
  is_confidential INTEGER DEFAULT 0,
  version INTEGER DEFAULT 1,
  parent_document_id INTEGER,
  tags TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (case_id) REFERENCES cases(id),
  FOREIGN KEY (parent_document_id) REFERENCES documents(id)
);

CREATE TABLE IF NOT EXISTS document_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT,
  category TEXT,
  content TEXT NOT NULL,
  variables TEXT,
  is_active INTEGER DEFAULT 1,
  usage_count INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- Payments & Billing
-- =====================================================
CREATE TABLE IF NOT EXISTS payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  client_user_id INTEGER NOT NULL,
  lawyer_user_id INTEGER NOT NULL,
  amount REAL NOT NULL,
  currency TEXT DEFAULT 'EGP',
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','paid','failed','refunded','partially_refunded')),
  escrow_status TEXT DEFAULT 'held' CHECK (escrow_status IN ('held','released','returned','disputed')),
  payment_method TEXT,
  transaction_ref TEXT UNIQUE,
  gateway_response TEXT,
  notes TEXT,
  paid_at DATETIME,
  released_at DATETIME,
  refunded_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (case_id) REFERENCES cases(id),
  FOREIGN KEY (client_user_id) REFERENCES users(id),
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS invoices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  invoice_number TEXT UNIQUE NOT NULL,
  user_id INTEGER NOT NULL,
  case_id INTEGER,
  payment_id INTEGER,
  subtotal REAL NOT NULL,
  tax_amount REAL DEFAULT 0,
  discount_amount REAL DEFAULT 0,
  total_amount REAL NOT NULL,
  currency TEXT DEFAULT 'EGP',
  status TEXT DEFAULT 'draft' CHECK (status IN ('draft','sent','paid','overdue','cancelled')),
  due_date DATE,
  paid_date DATE,
  notes TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (case_id) REFERENCES cases(id),
  FOREIGN KEY (payment_id) REFERENCES payments(id)
);

CREATE TABLE IF NOT EXISTS invoice_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  invoice_id INTEGER NOT NULL,
  description TEXT NOT NULL,
  quantity REAL DEFAULT 1,
  unit_price REAL NOT NULL,
  total_price REAL NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (invoice_id) REFERENCES invoices(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  plan_id INTEGER NOT NULL,
  status TEXT DEFAULT 'active' CHECK (status IN ('active','cancelled','expired','paused')),
  start_date DATE NOT NULL,
  end_date DATE,
  cancelled_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (plan_id) REFERENCES subscription_plans(id)
);

CREATE TABLE IF NOT EXISTS subscription_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  name_en TEXT,
  description TEXT,
  price_monthly REAL NOT NULL,
  price_yearly REAL,
  features TEXT,
  max_cases INTEGER,
  max_documents INTEGER,
  max_storage_mb INTEGER,
  is_active INTEGER DEFAULT 1,
  display_order INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS coupons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  description TEXT,
  discount_type TEXT DEFAULT 'percentage' CHECK (discount_type IN ('percentage','fixed')),
  discount_value REAL NOT NULL,
  max_uses INTEGER,
  used_count INTEGER DEFAULT 0,
  min_amount REAL,
  valid_from DATE,
  valid_until DATE,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- Messages & Communications
-- =====================================================
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  sender_user_id INTEGER NOT NULL,
  receiver_user_id INTEGER NOT NULL,
  content TEXT NOT NULL,
  message_type TEXT DEFAULT 'text' CHECK (message_type IN ('text','file','image','audio','video','system')),
  attachment_url TEXT,
  is_read INTEGER DEFAULT 0,
  read_at DATETIME,
  is_deleted_by_sender INTEGER DEFAULT 0,
  is_deleted_by_receiver INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (case_id) REFERENCES cases(id),
  FOREIGN KEY (sender_user_id) REFERENCES users(id),
  FOREIGN KEY (receiver_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  notification_type TEXT DEFAULT 'info' CHECK (notification_type IN ('info','success','warning','error','case','payment','message','appointment','system')),
  reference_type TEXT,
  reference_id INTEGER,
  action_url TEXT,
  is_read INTEGER DEFAULT 0,
  read_at DATETIME,
  is_email_sent INTEGER DEFAULT 0,
  is_push_sent INTEGER DEFAULT 0,
  is_sms_sent INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- =====================================================
-- Reviews & Ratings
-- =====================================================
CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reviewer_user_id INTEGER NOT NULL,
  lawyer_user_id INTEGER NOT NULL,
  case_id INTEGER,
  rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
  title TEXT,
  content TEXT,
  pros TEXT,
  cons TEXT,
  is_verified INTEGER DEFAULT 0,
  is_public INTEGER DEFAULT 1,
  is_anonymous INTEGER DEFAULT 0,
  helpful_count INTEGER DEFAULT 0,
  response TEXT,
  response_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (reviewer_user_id) REFERENCES users(id),
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id),
  FOREIGN KEY (case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS review_helpful (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  review_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  is_helpful INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (review_id) REFERENCES reviews(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id),
  UNIQUE(review_id, user_id)
);

-- =====================================================
-- Favorites & Comparisons
-- =====================================================
CREATE TABLE IF NOT EXISTS favorites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  lawyer_user_id INTEGER NOT NULL,
  notes TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id),
  UNIQUE(user_id, lawyer_user_id)
);

-- =====================================================
-- Lawyer Verification
-- =====================================================
CREATE TABLE IF NOT EXISTS lawyer_verification_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lawyer_user_id INTEGER NOT NULL,
  bar_registration_number TEXT NOT NULL,
  id_document_url TEXT,
  bar_card_url TEXT,
  additional_documents TEXT,
  status TEXT DEFAULT 'submitted' CHECK (status IN ('submitted','under_review','approved','rejected','pending_info')),
  review_notes TEXT,
  rejection_reason TEXT,
  reviewed_by_user_id INTEGER,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  reviewed_at DATETIME,
  FOREIGN KEY (lawyer_user_id) REFERENCES users(id),
  FOREIGN KEY (reviewed_by_user_id) REFERENCES users(id)
);

-- =====================================================
-- Audit & Logs
-- =====================================================
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id INTEGER,
  old_values TEXT,
  new_values TEXT,
  metadata TEXT,
  ip_address TEXT,
  user_agent TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (actor_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS activity_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  activity_type TEXT NOT NULL,
  description TEXT,
  metadata TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS error_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  error_type TEXT NOT NULL,
  error_message TEXT NOT NULL,
  stack_trace TEXT,
  request_url TEXT,
  request_method TEXT,
  request_body TEXT,
  user_id INTEGER,
  ip_address TEXT,
  user_agent TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- Settings & Configuration
-- =====================================================
CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT UNIQUE NOT NULL,
  value TEXT,
  value_type TEXT DEFAULT 'string' CHECK (value_type IN ('string','number','boolean','json')),
  description TEXT,
  is_public INTEGER DEFAULT 0,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS user_settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  key TEXT NOT NULL,
  value TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE(user_id, key)
);

CREATE TABLE IF NOT EXISTS email_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  subject TEXT NOT NULL,
  body_html TEXT NOT NULL,
  body_text TEXT,
  variables TEXT,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sms_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  content TEXT NOT NULL,
  variables TEXT,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- API & Integrations
-- =====================================================
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  permissions TEXT,
  rate_limit INTEGER DEFAULT 1000,
  is_active INTEGER DEFAULT 1,
  last_used_at DATETIME,
  expires_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  url TEXT NOT NULL,
  events TEXT NOT NULL,
  secret_hash TEXT,
  is_active INTEGER DEFAULT 1,
  last_triggered_at DATETIME,
  failure_count INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webhook_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  payload TEXT,
  response_status INTEGER,
  response_body TEXT,
  success INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
);

-- =====================================================
-- Content & Blog
-- =====================================================
CREATE TABLE IF NOT EXISTS blog_posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  author_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  excerpt TEXT,
  content TEXT NOT NULL,
  featured_image TEXT,
  category TEXT,
  tags TEXT,
  status TEXT DEFAULT 'draft' CHECK (status IN ('draft','published','archived')),
  views_count INTEGER DEFAULT 0,
  published_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (author_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS faqs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question TEXT NOT NULL,
  answer TEXT NOT NULL,
  category TEXT,
  display_order INTEGER DEFAULT 0,
  is_active INTEGER DEFAULT 1,
  views_count INTEGER DEFAULT 0,
  helpful_count INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS pages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  content TEXT NOT NULL,
  meta_title TEXT,
  meta_description TEXT,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- Reports & Analytics
-- =====================================================
CREATE TABLE IF NOT EXISTS report_definitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT,
  query_template TEXT NOT NULL,
  parameters TEXT,
  output_format TEXT DEFAULT 'table',
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scheduled_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  schedule_type TEXT NOT NULL CHECK (schedule_type IN ('daily','weekly','monthly')),
  schedule_day INTEGER,
  schedule_time TEXT,
  email_recipients TEXT,
  last_run_at DATETIME,
  next_run_at DATETIME,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (report_id) REFERENCES report_definitions(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- =====================================================
-- Legal Resources
-- =====================================================
CREATE TABLE IF NOT EXISTS legal_articles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  category TEXT,
  law_reference TEXT,
  is_active INTEGER DEFAULT 1,
  views_count INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS court_fees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  court_type TEXT NOT NULL,
  case_type TEXT NOT NULL,
  fee_description TEXT NOT NULL,
  amount REAL NOT NULL,
  is_percentage INTEGER DEFAULT 0,
  percentage_of TEXT,
  min_amount REAL,
  max_amount REAL,
  effective_date DATE,
  is_active INTEGER DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

''';


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript(SCHEMA)
        
        # Create indexes
        indexes = [
            'CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)',
            'CREATE INDEX IF NOT EXISTS idx_users_type ON users(user_type)',
            'CREATE INDEX IF NOT EXISTS idx_users_active ON users(is_active)',
            'CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)',
            'CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash)',
            'CREATE INDEX IF NOT EXISTS idx_lawyers_user ON lawyers(user_id)',
            'CREATE INDEX IF NOT EXISTS idx_lawyers_verified ON lawyers(is_verified)',
            'CREATE INDEX IF NOT EXISTS idx_lawyers_governorate ON lawyers(governorate)',
            'CREATE INDEX IF NOT EXISTS idx_cases_client ON cases(client_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_cases_lawyer ON cases(lawyer_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status)',
            'CREATE INDEX IF NOT EXISTS idx_cases_type ON cases(case_type)',
            'CREATE INDEX IF NOT EXISTS idx_appointments_client ON appointments(client_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_appointments_lawyer ON appointments(lawyer_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_appointments_datetime ON appointments(start_datetime)',
            'CREATE INDEX IF NOT EXISTS idx_appointments_status ON appointments(status)',
            'CREATE INDEX IF NOT EXISTS idx_documents_user ON documents(user_id)',
            'CREATE INDEX IF NOT EXISTS idx_documents_case ON documents(case_id)',
            'CREATE INDEX IF NOT EXISTS idx_payments_case ON payments(case_id)',
            'CREATE INDEX IF NOT EXISTS idx_payments_client ON payments(client_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_payments_status ON payments(status)',
            'CREATE INDEX IF NOT EXISTS idx_messages_case ON messages(case_id)',
            'CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id)',
            'CREATE INDEX IF NOT EXISTS idx_notifications_read ON notifications(is_read)',
            'CREATE INDEX IF NOT EXISTS idx_reviews_lawyer ON reviews(lawyer_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_reviews_rating ON reviews(rating)',
            'CREATE INDEX IF NOT EXISTS idx_favorites_user ON favorites(user_id)',
            'CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_user_id)',
            'CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)',
            'CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_logs(target_type, target_id)',
            'CREATE INDEX IF NOT EXISTS idx_verification_status ON lawyer_verification_requests(status)',
            'CREATE INDEX IF NOT EXISTS idx_blog_slug ON blog_posts(slug)',
            'CREATE INDEX IF NOT EXISTS idx_blog_status ON blog_posts(status)',
        ]
        
        for idx in indexes:
            try:
                conn.execute(idx)
            except:
                pass
        
        # Insert default specializations
        specializations = [
            ('مدني', 'Civil', 'القضايا المدنية العامة', '⚖️'),
            ('جنائي', 'Criminal', 'القضايا الجنائية', '🔒'),
            ('أحوال شخصية', 'Family', 'قضايا الأسرة والزواج والطلاق', '👨‍👩‍👧'),
            ('تجاري', 'Commercial', 'القضايا التجارية والشركات', '💼'),
            ('عمالي', 'Labor', 'قضايا العمل والعمال', '👷'),
            ('عقاري', 'Real Estate', 'قضايا العقارات والإيجارات', '🏠'),
            ('إداري', 'Administrative', 'القضايا الإدارية', '📋'),
            ('ضريبي', 'Tax', 'القضايا الضريبية', '💰'),
            ('ملكية فكرية', 'IP', 'براءات الاختراع والعلامات التجارية', '💡'),
            ('بنكي', 'Banking', 'القضايا البنكية والمالية', '🏦'),
            ('تأمين', 'Insurance', 'قضايا التأمين', '🛡️'),
            ('بحري', 'Maritime', 'القانون البحري', '🚢'),
            ('دولي', 'International', 'القانون الدولي', '🌍'),
            ('بيئي', 'Environmental', 'القانون البيئي', '🌱'),
            ('رياضي', 'Sports', 'القانون الرياضي', '⚽'),
        ]
        
        for spec in specializations:
            try:
                conn.execute(
                    'INSERT OR IGNORE INTO specializations (name, name_en, description, icon) VALUES (?, ?, ?, ?)',
                    spec
                )
            except:
                pass
        
        # Insert default settings
        default_settings = [
            ('site_name', 'حقوقي', 'string', 'اسم الموقع', 1),
            ('site_description', 'منصة قانونية مصرية احترافية', 'string', 'وصف الموقع', 1),
            ('contact_email', 'support@hoqouqi.com', 'string', 'البريد الإلكتروني للتواصل', 1),
            ('contact_phone', '+20 123 456 7890', 'string', 'رقم الهاتف للتواصل', 1),
            ('min_consultation_fee', '200', 'number', 'الحد الأدنى لرسوم الاستشارة', 0),
            ('platform_commission', '10', 'number', 'عمولة المنصة %', 0),
            ('max_file_size_mb', '10', 'number', 'الحد الأقصى لحجم الملف', 0),
            ('allowed_file_types', 'pdf,doc,docx,jpg,jpeg,png', 'string', 'أنواع الملفات المسموحة', 0),
            ('maintenance_mode', 'false', 'boolean', 'وضع الصيانة', 0),
            ('registration_enabled', 'true', 'boolean', 'تفعيل التسجيل', 0),
        ]
        
        for setting in default_settings:
            try:
                conn.execute(
                    'INSERT OR IGNORE INTO settings (key, value, value_type, description, is_public) VALUES (?, ?, ?, ?, ?)',
                    setting
                )
            except:
                pass
        
        # Insert default email templates
        email_templates = [
            ('welcome', 'مرحباً بك في حقوقي', '<h1>مرحباً {{name}}</h1><p>شكراً لانضمامك إلى منصة حقوقي.</p>', 'name'),
            ('email_verification', 'تأكيد البريد الإلكتروني', '<h1>تأكيد بريدك</h1><p>رابط التأكيد: {{link}}</p>', 'name,link'),
            ('password_reset', 'إعادة تعيين كلمة المرور', '<h1>إعادة تعيين كلمة المرور</h1><p>رابط الإعادة: {{link}}</p>', 'name,link'),
            ('case_created', 'تم إنشاء قضية جديدة', '<h1>قضية جديدة</h1><p>تم إنشاء قضية: {{case_title}}</p>', 'name,case_title'),
            ('case_assigned', 'تم تعيين محامي لقضيتك', '<h1>تعيين محامي</h1><p>تم تعيين {{lawyer_name}} لقضيتك.</p>', 'name,lawyer_name'),
            ('payment_received', 'تم استلام الدفع', '<h1>شكراً للدفع</h1><p>تم استلام {{amount}} ج.م</p>', 'name,amount'),
            ('appointment_reminder', 'تذكير بموعد', '<h1>تذكير</h1><p>لديك موعد في {{datetime}}</p>', 'name,datetime'),
            ('new_message', 'رسالة جديدة', '<h1>رسالة جديدة</h1><p>لديك رسالة من {{sender}}</p>', 'name,sender'),
        ]
        
        for template in email_templates:
            try:
                conn.execute(
                    'INSERT OR IGNORE INTO email_templates (name, subject, body_html, variables) VALUES (?, ?, ?, ?)',
                    template
                )
            except:
                pass
        
        # Insert default FAQs
        faqs = [
            ('كيف يمكنني التسجيل في المنصة؟', 'يمكنك التسجيل من خلال الضغط على زر "إنشاء حساب" في أعلى الصفحة واختيار نوع حسابك (عميل أو محامي).', 'عام'),
            ('كيف أبحث عن محامي مناسب؟', 'اذهب إلى صفحة "البحث عن محامي" واستخدم الفلاتر للبحث حسب التخصص والموقع والتقييم.', 'عام'),
            ('ما هي طرق الدفع المتاحة؟', 'نقبل الدفع عبر البطاقات الائتمانية وفوري وباي موب وغيرها من وسائل الدفع الإلكتروني.', 'الدفع'),
            ('هل معلوماتي آمنة؟', 'نعم، نستخدم أحدث تقنيات التشفير لحماية بياناتك ومعلوماتك الشخصية.', 'الأمان'),
            ('كيف يتم توثيق المحامين؟', 'نتحقق من رقم القيد بنقابة المحامين والمستندات الرسمية قبل توثيق أي محامي.', 'المحامين'),
        ]
        
        for faq in faqs:
            try:
                conn.execute(
                    'INSERT OR IGNORE INTO faqs (question, answer, category) VALUES (?, ?, ?)',
                    faq
                )
            except:
                pass
        
        conn.commit()


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
