/**
 * حقوقي - JavaScript Application Core
 * Professional Legal Platform for Egypt
 * Version 2.0.0
 */

// =====================================================
// App Configuration
// =====================================================
const App = {
  version: '2.0.0',
  apiBase: '/api',
  wsUrl: null,
  socket: null,
  user: null,
  notifications: [],
  unreadCount: 0,
};

// =====================================================
// Toast Notifications System
// =====================================================
const Toast = {
  container: null,
  
  init() {
    this.container = document.getElementById('toast-container');
    if (!this.container) {
      this.container = document.createElement('div');
      this.container.id = 'toast-container';
      this.container.className = 'toast-container';
      document.body.appendChild(this.container);
    }
  },
  
  show(message, type = 'info', duration = 4000) {
    if (!this.container) this.init();
    
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    
    const icons = {
      success: 'check-circle',
      error: 'x-circle',
      warning: 'alert-triangle',
      info: 'info'
    };
    
    const colors = {
      success: 'var(--color-success-500)',
      error: 'var(--color-error-500)',
      warning: 'var(--color-warning-500)',
      info: 'var(--color-info-500)'
    };
    
    toast.innerHTML = `
      <i data-lucide="${icons[type] || 'info'}" style="width:20px;height:20px;color:${colors[type]}"></i>
      <span style="flex:1">${message}</span>
      <button onclick="Toast.dismiss(this.parentElement)" style="background:none;border:none;cursor:pointer;padding:4px;">
        <i data-lucide="x" style="width:16px;height:16px;color:var(--text-muted)"></i>
      </button>
    `;
    
    this.container.appendChild(toast);
    lucide.createIcons({ icons: lucide.icons, nameAttr: 'data-lucide' });
    
    // Auto dismiss
    setTimeout(() => this.dismiss(toast), duration);
    
    return toast;
  },
  
  dismiss(toast) {
    if (!toast || !toast.parentElement) return;
    toast.style.animation = 'toastSlideOut 0.3s ease forwards';
    setTimeout(() => toast.remove(), 300);
  },
  
  success(message, duration) { return this.show(message, 'success', duration); },
  error(message, duration) { return this.show(message, 'error', duration); },
  warning(message, duration) { return this.show(message, 'warning', duration); },
  info(message, duration) { return this.show(message, 'info', duration); }
};

// Global shorthand
const showToast = (message, type) => Toast.show(message, type);

// =====================================================
// API Request Helper
// =====================================================
const API = {
  async request(endpoint, options = {}) {
    const url = endpoint.startsWith('http') ? endpoint : `${App.apiBase}${endpoint}`;
    
    const defaultOptions = {
      headers: {
        'Content-Type': 'application/json',
      },
      credentials: 'same-origin'
    };
    
    const config = { ...defaultOptions, ...options };
    
    if (config.body && typeof config.body === 'object') {
      config.body = JSON.stringify(config.body);
    }
    
    try {
      const response = await fetch(url, config);
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.detail || data.message || 'حدث خطأ في الطلب');
      }
      
      return data;
    } catch (error) {
      if (error.name === 'TypeError') {
        Toast.error('خطأ في الاتصال بالخادم');
      } else {
        Toast.error(error.message);
      }
      throw error;
    }
  },
  
  get(endpoint) {
    return this.request(endpoint, { method: 'GET' });
  },
  
  post(endpoint, body) {
    return this.request(endpoint, { method: 'POST', body });
  },
  
  put(endpoint, body) {
    return this.request(endpoint, { method: 'PUT', body });
  },
  
  delete(endpoint) {
    return this.request(endpoint, { method: 'DELETE' });
  }
};

// Global shorthand
const apiRequest = API.request.bind(API);

// =====================================================
// WebSocket Manager
// =====================================================
const WebSocketManager = {
  socket: null,
  reconnectAttempts: 0,
  maxReconnectAttempts: 5,
  reconnectDelay: 3000,
  handlers: {},
  
  connect() {
    if (this.socket?.readyState === WebSocket.OPEN) return;
    
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    
    try {
      this.socket = new WebSocket(wsUrl);
      
      this.socket.onopen = () => {
        console.log('WebSocket connected');
        this.reconnectAttempts = 0;
        this.trigger('connected');
      };
      
      this.socket.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          this.handleMessage(data);
        } catch (e) {
          console.error('Failed to parse WebSocket message:', e);
        }
      };
      
      this.socket.onclose = () => {
        console.log('WebSocket disconnected');
        this.trigger('disconnected');
        this.attemptReconnect();
      };
      
      this.socket.onerror = (error) => {
        console.error('WebSocket error:', error);
        this.trigger('error', error);
      };
    } catch (error) {
      console.error('Failed to create WebSocket:', error);
    }
  },
  
  handleMessage(data) {
    const { type, payload } = data;
    
    switch (type) {
      case 'notification':
        Notifications.add(payload);
        break;
      case 'message':
        this.trigger('message', payload);
        break;
      case 'case_update':
        this.trigger('case_update', payload);
        break;
      case 'payment_update':
        this.trigger('payment_update', payload);
        break;
      default:
        this.trigger(type, payload);
    }
  },
  
  attemptReconnect() {
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.log('Max reconnect attempts reached');
      return;
    }
    
    this.reconnectAttempts++;
    const delay = this.reconnectDelay * this.reconnectAttempts;
    
    console.log(`Attempting to reconnect in ${delay}ms...`);
    setTimeout(() => this.connect(), delay);
  },
  
  send(type, payload) {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify({ type, payload }));
    }
  },
  
  on(event, handler) {
    if (!this.handlers[event]) {
      this.handlers[event] = [];
    }
    this.handlers[event].push(handler);
  },
  
  off(event, handler) {
    if (this.handlers[event]) {
      this.handlers[event] = this.handlers[event].filter(h => h !== handler);
    }
  },
  
  trigger(event, data) {
    if (this.handlers[event]) {
      this.handlers[event].forEach(handler => handler(data));
    }
  },
  
  disconnect() {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }
};

// =====================================================
// Push Notifications
// =====================================================
const PushNotifications = {
  async init() {
    if (!('Notification' in window)) {
      console.log('This browser does not support notifications');
      return false;
    }
    
    if (Notification.permission === 'granted') {
      return true;
    }
    
    if (Notification.permission !== 'denied') {
      const permission = await Notification.requestPermission();
      return permission === 'granted';
    }
    
    return false;
  },
  
  async show(title, options = {}) {
    const hasPermission = await this.init();
    if (!hasPermission) return;
    
    const defaultOptions = {
      icon: '/static/icons/icon-192.png',
      badge: '/static/icons/badge-72.png',
      vibrate: [200, 100, 200],
      tag: 'hoqouqi-notification',
      renotify: true,
      ...options
    };
    
    if ('serviceWorker' in navigator && navigator.serviceWorker.controller) {
      navigator.serviceWorker.controller.postMessage({
        type: 'SHOW_NOTIFICATION',
        title,
        options: defaultOptions
      });
    } else {
      new Notification(title, defaultOptions);
    }
  },
  
  async subscribeToPush() {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      return null;
    }
    
    try {
      const registration = await navigator.serviceWorker.ready;
      const subscription = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: this.urlBase64ToUint8Array(window.VAPID_PUBLIC_KEY)
      });
      
      // Send subscription to server
      await API.post('/notifications/subscribe', { subscription });
      
      return subscription;
    } catch (error) {
      console.error('Failed to subscribe to push:', error);
      return null;
    }
  },
  
  urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - base64String.length % 4) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = window.atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }
};

// =====================================================
// Notifications Manager
// =====================================================
const Notifications = {
  items: [],
  unreadCount: 0,
  
  async load() {
    try {
      const response = await API.get('/notifications');
      this.items = response.data || [];
      this.unreadCount = this.items.filter(n => !n.is_read).length;
      this.updateBadge();
    } catch (error) {
      console.error('Failed to load notifications:', error);
    }
  },
  
  add(notification) {
    this.items.unshift(notification);
    if (!notification.is_read) {
      this.unreadCount++;
      this.updateBadge();
      
      // Show push notification
      PushNotifications.show(notification.title, {
        body: notification.content,
        data: { url: notification.action_url }
      });
      
      // Show toast
      Toast.info(notification.title);
    }
    
    this.trigger('new', notification);
  },
  
  async markAsRead(id) {
    try {
      await API.post(`/notifications/${id}/read`);
      const notification = this.items.find(n => n.id === id);
      if (notification && !notification.is_read) {
        notification.is_read = true;
        this.unreadCount = Math.max(0, this.unreadCount - 1);
        this.updateBadge();
      }
    } catch (error) {
      console.error('Failed to mark notification as read:', error);
    }
  },
  
  async markAllAsRead() {
    try {
      await API.post('/notifications/read-all');
      this.items.forEach(n => n.is_read = true);
      this.unreadCount = 0;
      this.updateBadge();
    } catch (error) {
      console.error('Failed to mark all as read:', error);
    }
  },
  
  updateBadge() {
    const badges = document.querySelectorAll('.notification-badge');
    badges.forEach(badge => {
      if (this.unreadCount > 0) {
        badge.textContent = this.unreadCount > 99 ? '99+' : this.unreadCount;
        badge.style.display = 'flex';
      } else {
        badge.style.display = 'none';
      }
    });
  },
  
  handlers: {},
  
  on(event, handler) {
    if (!this.handlers[event]) this.handlers[event] = [];
    this.handlers[event].push(handler);
  },
  
  trigger(event, data) {
    if (this.handlers[event]) {
      this.handlers[event].forEach(h => h(data));
    }
  }
};

// =====================================================
// Form Utilities
// =====================================================
const Forms = {
  init() {
    // User type toggle for registration
    this.initUserTypeToggle();
    
    // Character counters
    this.initCharacterCounters();
    
    // Form validation
    this.initValidation();
    
    // Auto-save drafts
    this.initAutoSave();
  },
  
  initUserTypeToggle() {
    const typeSelect = document.getElementById('user_type');
    const barField = document.getElementById('bar-field');
    const barInput = document.getElementById('bar_registration_number');
    
    if (typeSelect && barField) {
      const toggle = () => {
        const isLawyer = typeSelect.value === 'lawyer';
        barField.classList.toggle('hidden', !isLawyer);
        if (barInput) barInput.required = isLawyer;
      };
      typeSelect.addEventListener('change', toggle);
      toggle();
    }
  },
  
  initCharacterCounters() {
    document.querySelectorAll('textarea[maxlength], input[maxlength]').forEach(el => {
      const maxLength = el.getAttribute('maxlength');
      const counterId = `${el.id}-count`;
      let counter = document.getElementById(counterId) || el.nextElementSibling?.querySelector('.char-count');
      
      if (!counter) {
        counter = document.createElement('span');
        counter.className = 'form-help';
        counter.style.textAlign = 'left';
        el.parentNode.appendChild(counter);
      }
      
      const updateCount = () => {
        counter.textContent = `${el.value.length}/${maxLength}`;
      };
      
      el.addEventListener('input', updateCount);
      updateCount();
    });
  },
  
  initValidation() {
    document.querySelectorAll('form').forEach(form => {
      form.addEventListener('submit', (e) => {
        const invalidInputs = form.querySelectorAll(':invalid');
        if (invalidInputs.length > 0) {
          e.preventDefault();
          invalidInputs[0].focus();
          Toast.warning('يرجى ملء جميع الحقول المطلوبة بشكل صحيح');
        }
      });
      
      form.querySelectorAll('input, select, textarea').forEach(input => {
        input.addEventListener('invalid', (e) => {
          e.preventDefault();
          input.classList.add('is-invalid');
        });
        
        input.addEventListener('input', () => {
          input.classList.remove('is-invalid');
          if (input.checkValidity()) {
            input.classList.add('is-valid');
          }
        });
      });
    });
  },
  
  initAutoSave() {
    const autosaveForms = document.querySelectorAll('[data-autosave]');
    
    autosaveForms.forEach(form => {
      const key = form.dataset.autosave;
      
      // Load saved data
      const saved = localStorage.getItem(`draft_${key}`);
      if (saved) {
        try {
          const data = JSON.parse(saved);
          Object.entries(data).forEach(([name, value]) => {
            const input = form.querySelector(`[name="${name}"]`);
            if (input) input.value = value;
          });
        } catch (e) {}
      }
      
      // Save on input
      const debouncedSave = debounce(() => {
        const formData = new FormData(form);
        const data = Object.fromEntries(formData.entries());
        localStorage.setItem(`draft_${key}`, JSON.stringify(data));
      }, 1000);
      
      form.addEventListener('input', debouncedSave);
      
      // Clear on submit
      form.addEventListener('submit', () => {
        localStorage.removeItem(`draft_${key}`);
      });
    });
  }
};

// =====================================================
// Modal Manager
// =====================================================
const Modal = {
  open(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.add('active');
      document.body.style.overflow = 'hidden';
      
      // Focus first input
      const firstInput = modal.querySelector('input, textarea, select, button');
      if (firstInput) firstInput.focus();
    }
  },
  
  close(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.remove('active');
      document.body.style.overflow = '';
    }
  },
  
  init() {
    // Close on overlay click
    document.addEventListener('click', (e) => {
      if (e.target.classList.contains('modal-overlay')) {
        e.target.classList.remove('active');
        document.body.style.overflow = '';
      }
    });
    
    // Close on Escape key
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const activeModal = document.querySelector('.modal-overlay.active');
        if (activeModal) {
          activeModal.classList.remove('active');
          document.body.style.overflow = '';
        }
      }
    });
  }
};

// Global shortcuts
const openModal = Modal.open.bind(Modal);
const closeModal = Modal.close.bind(Modal);

// =====================================================
// Tabs Manager
// =====================================================
const Tabs = {
  init() {
    document.querySelectorAll('.tabs').forEach(container => {
      const tabs = container.querySelectorAll('.tab');
      const tabGroup = container.dataset.tabGroup || 'default';
      const panels = document.querySelectorAll(`[data-tab-panel][data-tab-group="${tabGroup}"]`);
      
      tabs.forEach(tab => {
        tab.addEventListener('click', () => {
          // Update active tab
          tabs.forEach(t => t.classList.remove('active'));
          tab.classList.add('active');
          
          // Update panels
          panels.forEach(panel => {
            panel.classList.toggle('hidden', panel.dataset.tabPanel !== tab.dataset.tab);
          });
        });
      });
    });
  }
};

// =====================================================
// Utilities
// =====================================================
function debounce(func, wait) {
  let timeout;
  return function executedFunction(...args) {
    const later = () => {
      clearTimeout(timeout);
      func(...args);
    };
    clearTimeout(timeout);
    timeout = setTimeout(later, wait);
  };
}

function throttle(func, limit) {
  let inThrottle;
  return function(...args) {
    if (!inThrottle) {
      func.apply(this, args);
      inThrottle = true;
      setTimeout(() => inThrottle = false, limit);
    }
  };
}

// Date formatting (Arabic)
function formatDate(dateString) {
  if (!dateString) return '-';
  const date = new Date(dateString);
  return date.toLocaleDateString('ar-EG', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });
}

function formatDateTime(dateString) {
  if (!dateString) return '-';
  const date = new Date(dateString);
  return date.toLocaleDateString('ar-EG', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function timeAgo(dateString) {
  if (!dateString) return '-';
  
  const date = new Date(dateString);
  const now = new Date();
  const seconds = Math.floor((now - date) / 1000);
  
  const intervals = [
    { label: 'سنة', plural: 'سنوات', seconds: 31536000 },
    { label: 'شهر', plural: 'أشهر', seconds: 2592000 },
    { label: 'أسبوع', plural: 'أسابيع', seconds: 604800 },
    { label: 'يوم', plural: 'أيام', seconds: 86400 },
    { label: 'ساعة', plural: 'ساعات', seconds: 3600 },
    { label: 'دقيقة', plural: 'دقائق', seconds: 60 },
  ];
  
  for (const interval of intervals) {
    const count = Math.floor(seconds / interval.seconds);
    if (count >= 1) {
      const label = count > 2 && count < 11 ? interval.plural : interval.label;
      return `منذ ${count} ${label}`;
    }
  }
  
  return 'الآن';
}

// Number formatting
function formatCurrency(amount, currency = 'EGP') {
  return new Intl.NumberFormat('ar-EG', {
    style: 'currency',
    currency,
    minimumFractionDigits: 0,
  }).format(amount);
}

function formatNumber(number) {
  return new Intl.NumberFormat('ar-EG').format(number);
}

// Loading state
function showLoading(element) {
  if (!element) return;
  
  element.classList.add('loading');
  element.disabled = true;
  element.dataset.originalContent = element.innerHTML;
  element.innerHTML = '<span class="spinner spinner-sm"></span>';
}

function hideLoading(element) {
  if (!element) return;
  
  element.classList.remove('loading');
  element.disabled = false;
  if (element.dataset.originalContent) {
    element.innerHTML = element.dataset.originalContent;
    delete element.dataset.originalContent;
    lucide.createIcons();
  }
}

// Clipboard
async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    Toast.success('تم النسخ بنجاح');
    return true;
  } catch (err) {
    Toast.error('فشل النسخ');
    return false;
  }
}

// Scroll
function scrollToTop() {
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function scrollToElement(element) {
  if (typeof element === 'string') {
    element = document.querySelector(element);
  }
  if (element) {
    element.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

// =====================================================
// Payment Integration Helpers
// =====================================================
const Payments = {
  // Stripe
  async initStripe(publicKey) {
    if (!window.Stripe) {
      await this.loadScript('https://js.stripe.com/v3/');
    }
    return window.Stripe(publicKey);
  },
  
  // PayPal
  async initPayPal(clientId) {
    if (!window.paypal) {
      await this.loadScript(`https://www.paypal.com/sdk/js?client-id=${clientId}&currency=USD`);
    }
    return window.paypal;
  },
  
  // Fawry (Egypt)
  async initFawry() {
    // Fawry integration placeholder
    console.log('Fawry initialized');
  },
  
  loadScript(src) {
    return new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = src;
      script.onload = resolve;
      script.onerror = reject;
      document.head.appendChild(script);
    });
  }
};

// =====================================================
// OAuth Integration
// =====================================================
const OAuth = {
  popup: null,
  
  login(provider) {
    const width = 500;
    const height = 600;
    const left = (window.innerWidth - width) / 2;
    const top = (window.innerHeight - height) / 2;
    
    this.popup = window.open(
      `/auth/${provider}`,
      `${provider}_login`,
      `width=${width},height=${height},left=${left},top=${top}`
    );
    
    window.addEventListener('message', this.handleMessage.bind(this), false);
  },
  
  handleMessage(event) {
    if (event.origin !== window.location.origin) return;
    
    if (event.data.type === 'oauth_success') {
      if (this.popup) this.popup.close();
      Toast.success('تم تسجيل الدخول بنجاح');
      window.location.href = '/dashboard';
    } else if (event.data.type === 'oauth_error') {
      if (this.popup) this.popup.close();
      Toast.error(event.data.message || 'فشل تسجيل الدخول');
    }
  }
};

// =====================================================
// Initialize Application
// =====================================================
document.addEventListener('DOMContentLoaded', () => {
  // Initialize components
  Toast.init();
  Modal.init();
  Tabs.init();
  Forms.init();
  
  // Initialize Lucide icons
  if (typeof lucide !== 'undefined') {
    lucide.createIcons();
  }
  
  // Initialize WebSocket for authenticated users
  const userElement = document.querySelector('[data-user-id]');
  if (userElement) {
    App.user = {
      id: userElement.dataset.userId,
      type: userElement.dataset.userType
    };
    
    // Connect WebSocket
    WebSocketManager.connect();
    
    // Load notifications
    Notifications.load();
    
    // Initialize push notifications
    PushNotifications.init();
  }
  
  // Lazy load images
  if ('IntersectionObserver' in window) {
    const imageObserver = new IntersectionObserver((entries, observer) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          const img = entry.target;
          img.src = img.dataset.src;
          img.classList.remove('lazy');
          observer.unobserve(img);
        }
      });
    });
    
    document.querySelectorAll('img.lazy').forEach(img => {
      imageObserver.observe(img);
    });
  }
  
  // Add smooth scroll to anchor links
  document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', function(e) {
      const targetId = this.getAttribute('href');
      if (targetId === '#') return;
      
      const target = document.querySelector(targetId);
      if (target) {
        e.preventDefault();
        scrollToElement(target);
      }
    });
  });
  
  console.log(`حقوقي v${App.version} - تم التحميل بنجاح`);
});

// Re-initialize icons after dynamic content load
window.refreshIcons = function() {
  if (typeof lucide !== 'undefined') {
    lucide.createIcons();
  }
};

// =====================================================
// Export for global use
// =====================================================
window.App = App;
window.Toast = Toast;
window.API = API;
window.WebSocketManager = WebSocketManager;
window.PushNotifications = PushNotifications;
window.Notifications = Notifications;
window.Modal = Modal;
window.Tabs = Tabs;
window.OAuth = OAuth;
window.Payments = Payments;

// Legacy compatibility
window.showToast = showToast;
window.openModal = openModal;
window.closeModal = closeModal;
window.apiRequest = apiRequest;
window.formatDate = formatDate;
window.formatDateTime = formatDateTime;
window.timeAgo = timeAgo;
window.formatCurrency = formatCurrency;
window.formatNumber = formatNumber;
window.showLoading = showLoading;
window.hideLoading = hideLoading;
window.copyToClipboard = copyToClipboard;
window.debounce = debounce;
window.throttle = throttle;

// =====================================================
// Error Handling
// =====================================================
window.addEventListener('error', (e) => {
  console.error('JavaScript Error:', e.error);
});

window.addEventListener('unhandledrejection', (e) => {
  console.error('Unhandled Promise Rejection:', e.reason);
});
