require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');
const db = require('./db');
const { validateDateRange, notFoundHandler, errorHandler } = require('./errorHandler');
const { authLimiter, txLimiter, apiLimiter } = require('./rateLimiter');

const app = express();
app.disable('x-powered-by');

const PORT = process.env.PORT || 8888;
const IS_PRODUCTION = process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);
const DEFAULT_DEV_JWT = 'dong_bank_jwt_secret_super_secure_key_2026';
const HAS_STRONG_JWT_SECRET = Boolean(
  process.env.JWT_SECRET &&
  process.env.JWT_SECRET !== DEFAULT_DEV_JWT &&
  process.env.JWT_SECRET.length >= 16
);
const JWT_SECRET = process.env.JWT_SECRET || DEFAULT_DEV_JWT;
const JWT_RESET_SECRET = process.env.JWT_RESET_SECRET || `${JWT_SECRET}::password_reset_v1`;
const ROOT_DIR = path.join(__dirname, '..');

// Pre-computed dummy bcrypt hash to normalize login response timing for non-existent emails
const DUMMY_BCRYPT_HASH = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 12);

// Server-side JTI revocation store (invalidates JWTs immediately on logout)
const revokedTokens = new Map(); // jti -> expiresAtMs
const revokeCleanup = setInterval(() => {
  const now = Date.now();
  for (const [jti, expMs] of revokedTokens.entries()) {
    if (expMs <= now) revokedTokens.delete(jti);
  }
}, 10 * 60 * 1000);
if (revokeCleanup.unref) revokeCleanup.unref();

function revokeToken(decoded) {
  if (!decoded || !decoded.jti) return;
  const expMs = decoded.exp ? decoded.exp * 1000 : Date.now() + 24 * 60 * 60 * 1000;
  revokedTokens.set(decoded.jti, expMs);
}

function isTokenRevoked(jti) {
  if (!jti) return false;
  const expMs = revokedTokens.get(jti);
  if (!expMs) return false;
  if (expMs <= Date.now()) {
    revokedTokens.delete(jti);
    return false;
  }
  return true;
}

// Per-account failed login lockout (5 consecutive failures -> 15 min temporary lock)
const LOGIN_LOCK_MAX_ATTEMPTS = 5;
const LOGIN_LOCK_WINDOW_MS = 15 * 60 * 1000;
const loginFailures = new Map(); // normEmail -> { count, lockedUntil, lastAttemptAt }
const lockoutCleanup = setInterval(() => {
  const now = Date.now();
  for (const [email, rec] of loginFailures.entries()) {
    if (now - rec.lastAttemptAt > LOGIN_LOCK_WINDOW_MS && (!rec.lockedUntil || rec.lockedUntil <= now)) {
      loginFailures.delete(email);
    }
  }
}, 5 * 60 * 1000);
if (lockoutCleanup.unref) lockoutCleanup.unref();

function getAccountLockRemainingSec(normEmail) {
  const rec = loginFailures.get(normEmail);
  if (!rec || !rec.lockedUntil) return 0;
  const diff = rec.lockedUntil - Date.now();
  if (diff <= 0) {
    loginFailures.delete(normEmail);
    return 0;
  }
  return Math.ceil(diff / 1000);
}

function recordFailedLogin(normEmail) {
  const now = Date.now();
  const prev = loginFailures.get(normEmail);
  const count = prev && (now - prev.lastAttemptAt < LOGIN_LOCK_WINDOW_MS) ? prev.count + 1 : 1;
  const lockedUntil = count >= LOGIN_LOCK_MAX_ATTEMPTS ? now + LOGIN_LOCK_WINDOW_MS : 0;
  loginFailures.set(normEmail, { count, lockedUntil, lastAttemptAt: now });
}

function clearFailedLogins(normEmail) {
  loginFailures.delete(normEmail);
}

// Kiểm tra bảo mật JWT Secret trên môi trường Production
if (IS_PRODUCTION && !HAS_STRONG_JWT_SECRET) {
  console.error('⚠️ CẢNH BÁO BẢO MẬT: Cần thiết lập biến môi trường JWT_SECRET (tối thiểu 16 ký tự, khác khóa mặc định) trên Production!');
}

const allowedOrigins = process.env.CORS_ORIGIN 
  ? process.env.CORS_ORIGIN.split(',').map(s => s.trim())
  : null;

// Hàm kiểm tra Whitelist CORS đồng bộ giữa Vercel Frontend và Backend
function isOriginAllowed(origin) {
  if (!origin) return true; // Cho phép requests cùng nguồn hoặc server-to-server
  if (allowedOrigins && (allowedOrigins.includes('*') || allowedOrigins.includes(origin))) return true;
  // Hỗ trợ toàn bộ domain Vercel (Production và Preview Deployments)
  if (/^https:\/\/([a-zA-Z0-9_-]+\.)*vercel\.app$/.test(origin)) return true;
  // Hỗ trợ môi trường phát triển cục bộ
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
  return false;
}

// Middlewares - Cấp quyền kết nối API & Database an toàn
app.use(cors({
  origin: (origin, callback) => {
    if (isOriginAllowed(origin)) {
      return callback(null, true);
    }
    callback(new Error('Chính sách bảo mật CORS từ chối nguồn truy cập này'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'Accept']
}));

// Banking Security Headers & Fetch Metadata Isolation
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), microphone=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy', "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");

  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  if (isHttps || IS_PRODUCTION) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Vary', 'Origin, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');

    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      const fetchSite = req.get('Sec-Fetch-Site');
      const reqOrigin = req.get('Origin');
      if (fetchSite === 'cross-site' && (!reqOrigin || !isOriginAllowed(reqOrigin))) {
        return res.status(403).json({ success: false, message: 'Yêu cầu liên trang (Cross-Site) không được phép' });
      }
    }
  }
  next();
});

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));

// Sẵn sàng kết nối cơ sở dữ liệu (tương thích cả Localhost và Vercel Serverless Function)
let dbInitPromise = null;
function ensureDbInit() {
  if (!dbInitPromise) {
    dbInitPromise = db.initPg().catch(err => {
      console.warn('⚠️ Lỗi kết nối DB:', err.message);
    });
  }
  return dbInitPromise;
}

app.use(async (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    await ensureDbInit();
  }
  next();
});

// Phục vụ an toàn thư viện tĩnh trong /vendor (GSAP, Three, Vue)
app.use('/vendor', express.static(path.join(ROOT_DIR, 'vendor'), {
  dotfiles: 'deny',
  index: false,
  maxAge: '7d'
}));

// Chỉ cho phép truy cập danh sách file Frontend công khai (Chặn tuyệt đối lộ /data/db.json, /server/*, .env, package.json)
const PUBLIC_FRONTEND_FILES = new Map([
  ['/', 'index.html'],
  ['/index.html', 'index.html'],
  ['/app', 'app.html'],
  ['/app.html', 'app.html'],
  ['/lucian-uxui.css', 'lucian-uxui.css'],
  ['/apple-design.css', 'apple-design.css']
]);

app.get(['/', '/index.html', '/app', '/app.html', '/lucian-uxui.css', '/apple-design.css'], (req, res, next) => {
  const fileName = PUBLIC_FRONTEND_FILES.get(req.path);
  if (!fileName) return next();
  res.sendFile(path.join(ROOT_DIR, fileName));
});

app.use((req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  if (/^\/(data|server|database|scratch|\.agents|\.claude|\.git)(\/|$)/i.test(req.path) ||
      /\.(json|sql|env|md|lock)$/i.test(req.path)) {
    return res.status(403).json({ success: false, message: 'Truy cập tài nguyên nội bộ bị từ chối vì lý do bảo mật' });
  }
  next();
});

// Rate Limiter bảo vệ toàn diện các endpoint /api/
app.use('/api/', apiLimiter);

// Authentication Middleware (Kiểm tra chữ ký HS256, chống Token Confusion & từ chối token đã đăng xuất)
function authMiddleware(req, res, next) {
  if (IS_PRODUCTION && !HAS_STRONG_JWT_SECRET) {
    return res.status(503).json({ success: false, message: 'Hệ thống đang bảo trì cấu hình bảo mật.' });
  }

  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Vui lòng đăng nhập để tiếp tục' });
  }

  const token = authHeader.split(' ')[1];
  if (!token || token.length > 2048) {
    return res.status(401).json({ success: false, message: 'Mã phiên đăng nhập không hợp lệ' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    if (!decoded || !decoded.id || decoded.type !== 'access' || isTokenRevoked(decoded.jti)) {
      return res.status(401).json({ success: false, message: 'Phiên đăng nhập đã hết hiệu lực, vui lòng đăng nhập lại' });
    }
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({
      success: false,
      message: err.name === 'TokenExpiredError'
        ? 'Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại'
        : 'Phiên đăng nhập không hợp lệ hoặc đã bị thay đổi'
    });
  }
}

// Data Validation & XSS Prevention Helpers
function sanitizeInput(str) {
  if (typeof str !== 'string') return '';
  return str.trim()
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

function validateAmount(amount) {
  const num = Number(amount);
  if (isNaN(num) || !isFinite(num) || num <= 0 || num > 100000000000) {
    return null;
  }
  return num;
}

function validateDate(dateStr) {
  if (!dateStr || typeof dateStr !== 'string') return null;
  const match = dateStr.match(/^\d{4}-\d{2}-\d{2}$/);
  if (!match) return null;
  const todayStr = new Date().toISOString().slice(0, 10);
  if (dateStr > todayStr) return null; // Reject future dates
  return dateStr;
}

// ==================== AUTHENTICATION ROUTES ====================

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const BLOCKED_LEGACY_DEMO_EMAILS = new Set(['demo@dongbank.vn']);
const COMMON_WEAK_PASSWORDS = new Set([
  'password', 'password123', '12345678', '123456789', '1234567890',
  'qwerty123', 'admin123', 'abc12345', 'iloveyou1', 'fintrack123'
]);

function validateStrongPassword(password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return 'Mật khẩu phải từ 8 đến 128 ký tự';
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return 'Mật khẩu cần có ít nhất 1 chữ cái và 1 chữ số';
  }
  if (COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    return 'Mật khẩu quá phổ biến, vui lòng chọn mật khẩu mạnh hơn';
  }
  return null;
}

// POST /api/auth/register
app.post('/api/auth/register', authLimiter, async (req, res, next) => {
  try {
    if (IS_PRODUCTION && !HAS_STRONG_JWT_SECRET) {
      return res.status(503).json({ success: false, message: 'Hệ thống đang bảo trì cấu hình bảo mật.' });
    }

    const { email, password, fullName, phone } = req.body || {};
    if (!email || !password || !fullName) {
      return res.status(400).json({ success: false, message: 'Vui lòng điền đầy đủ họ tên, email và mật khẩu' });
    }

    const normEmail = String(email).trim().toLowerCase();
    if (!EMAIL_REGEX.test(normEmail) || normEmail.length > 150) {
      return res.status(400).json({ success: false, message: 'Định dạng email không hợp lệ' });
    }

    if (BLOCKED_LEGACY_DEMO_EMAILS.has(normEmail)) {
      return res.status(400).json({ success: false, message: 'Email này không thể sử dụng. Vui lòng đăng ký bằng email cá nhân của bạn' });
    }

    const pwError = validateStrongPassword(password);
    if (pwError) {
      return res.status(400).json({ success: false, message: pwError });
    }

    const cleanFullName = sanitizeInput(fullName).slice(0, 80);
    if (cleanFullName.length < 2) {
      return res.status(400).json({ success: false, message: 'Họ và tên phải có ít nhất 2 ký tự hợp lệ' });
    }

    const cleanPhone = phone ? sanitizeInput(String(phone)).slice(0, 20) : '';

    const existing = await db.findUserByEmail(normEmail);
    if (existing) {
      return res.status(409).json({ success: false, message: 'Email này đã được đăng ký tài khoản' });
    }

    const user = await db.createUser({ email: normEmail, password, fullName: cleanFullName, phone: cleanPhone });
    const token = jwt.sign(
      { id: user.id, email: user.email, name: user.full_name, type: 'access', jti: crypto.randomUUID() },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '24h' }
    );

    res.status(201).json({
      success: true,
      message: 'Đăng ký tài khoản FinTrack thành công!',
      token,
      user
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ success: false, message: 'Lỗi máy chủ khi đăng ký tài khoản' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', authLimiter, async (req, res, next) => {
  try {
    if (IS_PRODUCTION && !HAS_STRONG_JWT_SECRET) {
      return res.status(503).json({ success: false, message: 'Hệ thống đang bảo trì cấu hình bảo mật.' });
    }

    const { email, password } = req.body || {};
    if (!email || !password || typeof password !== 'string' || password.length > 128) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập email và mật khẩu hợp lệ' });
    }

    const normEmail = String(email).trim().toLowerCase();
    if (BLOCKED_LEGACY_DEMO_EMAILS.has(normEmail)) {
      return res.status(403).json({ success: false, message: 'Tài khoản dùng thử đã bị khóa vì lý do bảo mật. Vui lòng tạo tài khoản mới.' });
    }

    const lockRemaining = getAccountLockRemainingSec(normEmail);
    if (lockRemaining > 0) {
      res.setHeader('Retry-After', lockRemaining);
      return res.status(429).json({
        success: false,
        message: `Tài khoản tạm khóa do nhập sai nhiều lần. Vui lòng thử lại sau ${Math.ceil(lockRemaining / 60)} phút.`
      });
    }

    const user = await db.findUserByEmail(normEmail);
    if (!user) {
      // Constant-time mitigation against email enumeration
      await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
      recordFailedLogin(normEmail);
      return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác' });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      recordFailedLogin(normEmail);
      return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác' });
    }

    clearFailedLogins(normEmail);

    const token = jwt.sign(
      { id: user.id, email: user.email, name: user.full_name, type: 'access', jti: crypto.randomUUID() },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '24h' }
    );
    const { password_hash, ...safeUser } = user;

    res.json({
      success: true,
      message: 'Đăng nhập thành công!',
      token,
      user: safeUser
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ success: false, message: 'Lỗi máy chủ khi đăng nhập' });
  }
});

// POST /api/auth/logout (Thu hồi JTI phía server + xóa bộ nhớ phiên làm việc)
app.post('/api/auth/logout', (req, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    try {
      const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
      revokeToken(decoded);
    } catch (_) {
      // Token already invalid/expired
    }
  }
  res.setHeader('Clear-Site-Data', '"cache", "cookies"');
  res.json({ success: true, message: 'Đã đăng xuất và thu hồi phiên làm việc an toàn' });
});

// POST /api/auth/forgot-password (Yêu cầu khôi phục mật khẩu)
app.post('/api/auth/forgot-password', authLimiter, async (req, res, next) => {
  try {
    const { email } = req.body || {};
    if (!email || !EMAIL_REGEX.test(String(email).trim())) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập địa chỉ email hợp lệ' });
    }

    const user = await db.findUserByEmail(String(email).trim().toLowerCase());
    if (!user) {
      // Không tiết lộ email có tồn tại hay không (bảo mật chống dò tìm tài khoản)
      return res.json({
        success: true,
        message: 'Nếu email này tồn tại trong hệ thống, chúng tôi đã gửi hướng dẫn khôi phục mật khẩu.'
      });
    }

    // Tạo mã reset tạm thời dùng khóa tách biệt JWT_RESET_SECRET (Không thể dùng làm Bearer Access Token)
    const resetToken = jwt.sign(
      { id: user.id, type: 'password_reset' },
      JWT_RESET_SECRET,
      { algorithm: 'HS256', expiresIn: '1h' }
    );

    await db.savePasswordResetToken(user.id, resetToken);

    res.json({
      success: true,
      message: 'Nếu email này tồn tại trong hệ thống, chúng tôi đã gửi hướng dẫn khôi phục mật khẩu.'
    });
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ success: false, message: 'Lỗi máy chủ khi xử lý khôi phục mật khẩu' });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const user = await db.findUserById(req.user.id);
    if (!user) {
      return res.status(404).json({ success: false, message: 'Không tìm thấy người dùng' });
    }
    res.json({ success: true, user });
  } catch (err) {
    console.error('Me error:', err);
    res.status(500).json({ success: false, message: 'Lỗi xác thực người dùng' });
  }
});

// ==================== TRANSACTIONS ROUTES ====================

// GET /api/transactions/indexes (Kiểm tra & Báo cáo hiệu năng chỉ mục Database Indexing)
app.get('/api/transactions/indexes', authMiddleware, async (req, res) => {
  try {
    const report = await db.getIndexPerformance(req.user.id);
    res.json({ success: true, ...report });
  } catch (err) {
    console.error('Get indexes error:', err);
    res.status(500).json({ success: false, message: 'Lỗi truy vấn thông tin chỉ mục', error: err.message });
  }
});

// GET /api/transactions (Lấy lịch sử giao dịch + Bộ lọc)
app.get('/api/transactions', authMiddleware, validateDateRange, async (req, res, next) => {
  try {
    const { startDate, endDate, type, category, search, limit } = req.query;

    const transactions = await db.getTransactions(req.user.id, {
      startDate,
      endDate,
      type,
      category,
      search: sanitizeInput(search),
      limit: limit ? Math.min(1000, Math.max(1, parseInt(limit, 10))) : 100
    });
    res.json({ success: true, count: transactions.length, transactions });
  } catch (err) {
    next(err);
  }
});

// POST /api/transactions (Nhập liệu thủ công thu / chi mới)
app.post('/api/transactions', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const { name, amount, type, category, date, note } = req.body;

    // Validate name
    const cleanName = sanitizeInput(name);
    if (!cleanName || cleanName.length > 150) {
      return res.status(400).json({
        success: false,
        message: 'Vui lòng nhập tên giao dịch hợp lệ (không để trống, tối đa 150 ký tự)'
      });
    }

    // Validate amount
    const validAmount = validateAmount(amount);
    if (!validAmount) {
      return res.status(400).json({
        success: false,
        message: 'Số tiền không hợp lệ (phải là số dương lớn hơn 0 và không vượt quá 100 tỷ đồng)'
      });
    }

    // Validate category
    const cleanCategory = sanitizeInput(category);
    if (!cleanCategory) {
      return res.status(400).json({ success: false, message: 'Vui lòng chọn danh mục chi tiêu/thu nhập' });
    }

    // Validate type
    const normalizedType = (type === 'income' || type === 'in') ? 'income' : 'expense';

    // Validate date: reject future transactions
    const todayStr = new Date().toISOString().slice(0, 10);
    const validDate = date || todayStr;
    if (validDate > todayStr) {
      return res.status(400).json({
        success: false,
        message: 'Ngày giao dịch không thể là ngày trong tương lai'
      });
    }

    // If expense, check current balance
    if (normalizedType === 'expense') {
      const user = await db.findUserById(req.user.id);
      const currentBal = user ? Number(user.balance) : 0;
      if (currentBal < validAmount) {
        return res.status(400).json({
          success: false,
          message: `Số dư tài khoản không đủ để chi tiêu (cần ${validAmount.toLocaleString('vi-VN')}₫, hiện có ${currentBal.toLocaleString('vi-VN')}₫)`
        });
      }
    }

    const cleanNote = sanitizeInput(note).slice(0, 500);

    const tx = await db.addTransaction(req.user.id, {
      name: cleanName,
      amount: validAmount,
      type: normalizedType,
      category: cleanCategory,
      date: validDate,
      note: cleanNote
    });

    const user = await db.findUserById(req.user.id);

    res.status(201).json({
      success: true,
      message: 'Ghi nhận giao dịch thành công!',
      transaction: tx,
      newBalance: user ? user.balance : undefined
    });
  } catch (err) {
    console.error('Create transaction error:', err);
    res.status(500).json({ success: false, message: 'Lỗi ghi nhận giao dịch: ' + err.message });
  }
});

// DELETE /api/transactions/:id
app.delete('/api/transactions/:id', authMiddleware, async (req, res) => {
  try {
    const ok = await db.deleteTransaction(req.user.id, req.params.id);
    if (!ok) {
      return res.status(404).json({ success: false, message: 'Không tìm thấy giao dịch hoặc đã bị xóa' });
    }
    const user = await db.findUserById(req.user.id);
    res.json({ success: true, message: 'Đã xóa giao dịch!', newBalance: user ? user.balance : undefined });
  } catch (err) {
    console.error('Delete transaction error:', err);
    res.status(500).json({ success: false, message: 'Lỗi khi xóa giao dịch' });
  }
});

// ==================== BÁO CÁO & PHÂN TÍCH TÀI CHÍNH ====================

// GET /api/analytics/summary (Thẻ tổng thu nhập, tổng chi tiêu, số dư, số giao dịch)
app.get('/api/analytics/summary', authMiddleware, validateDateRange, async (req, res, next) => {
  try {
    const { startDate, endDate } = req.query;
    const summary = await db.getSummary(req.user.id, { startDate, endDate });
    res.json({ success: true, summary });
  } catch (err) {
    next(err);
  }
});

// GET /api/analytics/categories (Biểu đồ tròn Pie/Donut Chart theo danh mục)
app.get('/api/analytics/categories', authMiddleware, validateDateRange, async (req, res, next) => {
  try {
    const { startDate, endDate } = req.query;
    const breakdown = await db.getCategoryBreakdown(req.user.id, { startDate, endDate });
    res.json({ success: true, ...breakdown });
  } catch (err) {
    next(err);
  }
});

// GET /api/analytics/cashflow (Biểu đồ cột Bar Chart biến động thu - chi)
app.get('/api/analytics/cashflow', authMiddleware, async (req, res) => {
  try {
    const cashflow = await db.getCashflowTrend(req.user.id);
    res.json({ success: true, trend: cashflow });
  } catch (err) {
    console.error('Cashflow error:', err);
    res.status(500).json({ success: false, message: 'Lỗi tải biểu đồ dòng tiền' });
  }
});

// GET /api/budget/allocation & /api/budget/rule-50-30-20 (Chiến lược phân bổ tài chính thông minh thực tế)
const budgetHandler = async (req, res) => {
  try {
    const { strategy, income, needs, wants, savings, emergencyBufferState, bufferState } = req.query;
    const ruleData = await db.getWealthAllocation(req.user.id, {
      strategy: strategy || null,
      customIncome: income ? parseFloat(income) : null,
      customNeeds: needs ? parseFloat(needs) : null,
      customWants: wants ? parseFloat(wants) : null,
      customSavings: savings ? parseFloat(savings) : null,
      emergencyBufferState: emergencyBufferState || bufferState || 'overflow'
    });
    res.json({ success: true, rule: ruleData, allocation: ruleData });
  } catch (err) {
    console.error('Wealth allocation error:', err);
    res.status(500).json({ success: false, message: 'Lỗi tính toán phân bổ ngân sách: ' + err.message });
  }
};
app.get('/api/budget/allocation', authMiddleware, budgetHandler);
app.get('/api/budget/rule-50-30-20', authMiddleware, budgetHandler);

// POST /api/budget/auto-sweep (Lưu và kích hoạt cấu hình Auto-Sweep)
app.post('/api/budget/auto-sweep', authMiddleware, async (req, res) => {
  try {
    const config = req.body || {};
    const result = await db.saveAutoSweepConfig(req.user.id, config);
    res.json({
      success: true,
      message: 'Đã kích hoạt thành công cơ chế Tự động Phân bổ Auto-Sweep cho tài khoản!',
      config: result
    });
  } catch (err) {
    console.error('Auto-sweep error:', err);
    res.status(500).json({ success: false, message: 'Lỗi thiết lập Auto-Sweep: ' + err.message });
  }
});

// GET /api/budget/auto-sweep (Lấy trạng thái Auto-Sweep)
app.get('/api/budget/auto-sweep', authMiddleware, async (req, res) => {
  try {
    const config = await db.getAutoSweepConfig(req.user.id);
    res.json({ success: true, config });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Lỗi truy xuất trạng thái Auto-Sweep' });
  }
});


// GET /api/jars (Danh sách hũ mục tiêu)
app.get('/api/jars', authMiddleware, async (req, res) => {
  try {
    const jars = await db.getGoalJars(req.user.id);
    res.json({ success: true, jars });
  } catch (err) {
    console.error('Get jars error:', err);
    res.status(500).json({ success: false, message: 'Lỗi tải danh sách hũ tài chính' });
  }
});

// POST /api/jars (Tạo mới hũ mục tiêu tiết kiệm)
app.post('/api/jars', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const { name, target_amount, current_amount, deadline, category, color, icon } = req.body;
    const cleanName = sanitizeInput(name);
    if (!cleanName || cleanName.length > 100) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập tên hũ mục tiêu hợp lệ (tối đa 100 ký tự)' });
    }
    const validTarget = validateAmount(target_amount);
    if (!validTarget) {
      return res.status(400).json({ success: false, message: 'Số tiền mục tiêu không hợp lệ (phải lớn hơn 0)' });
    }
    const validInitial = current_amount ? (validateAmount(current_amount) || 0) : 0;
    const jar = await db.createGoalJar(req.user.id, {
      name: cleanName,
      target_amount: validTarget,
      current_amount: validInitial,
      deadline: deadline || null,
      category: sanitizeInput(category) || 'general',
      color: color || '#10B981',
      icon: icon || 'shield'
    });
    res.status(201).json({ success: true, message: 'Đã tạo hũ tiết kiệm mới thành công!', jar });
  } catch (err) {
    next(err);
  }
});

// POST /api/jars/:id/deposit (Tích lũy / Nạp tiền vào hũ)
app.post('/api/jars/:id/deposit', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const { amount, note } = req.body;
    const validAmount = validateAmount(amount);
    if (!validAmount) {
      return res.status(400).json({ success: false, message: 'Số tiền tích lũy phải lớn hơn 0 và không vượt quá 100 tỷ đồng' });
    }
    const result = await db.depositGoalJar(req.user.id, req.params.id, validAmount, sanitizeInput(note));
    const user = await db.findUserById(req.user.id);
    res.json({
      success: true,
      message: `Đã tích lũy ${Number(validAmount).toLocaleString('vi-VN')}₫ vào "${result.jar.name}" thành công!`,
      jar: result.jar,
      newBalance: user ? user.balance : undefined,
      expGain: result.expGain,
      gamification: result.gameRes
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/jars/:id/withdraw (Rút tiền từ hũ về tài khoản chính)
app.post('/api/jars/:id/withdraw', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const { amount, note } = req.body;
    const validAmount = validateAmount(amount);
    if (!validAmount) {
      return res.status(400).json({ success: false, message: 'Số tiền rút phải lớn hơn 0 và không vượt quá 100 tỷ đồng' });
    }
    const result = await db.withdrawGoalJar(req.user.id, req.params.id, validAmount, sanitizeInput(note));
    const user = await db.findUserById(req.user.id);
    res.json({
      success: true,
      message: `Đã rút ${Number(validAmount).toLocaleString('vi-VN')}₫ từ "${result.jar.name}" về tài khoản chính!`,
      jar: result.jar,
      newBalance: user ? user.balance : undefined
    });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/jars/:id (Xóa hũ và hoàn trả số dư về tài khoản chính)
app.delete('/api/jars/:id', authMiddleware, async (req, res) => {
  try {
    const result = await db.deleteGoalJar(req.user.id, req.params.id);
    const user = await db.findUserById(req.user.id);
    res.json({
      success: true,
      message: result.refunded > 0
        ? `Đã xóa hũ và hoàn trả ${result.refunded.toLocaleString('vi-VN')}₫ về tài khoản chính!`
        : 'Đã xóa hũ tiết kiệm thành công!',
      newBalance: user ? user.balance : undefined
    });
  } catch (err) {
    console.error('Delete jar error:', err);
    res.status(400).json({ success: false, message: err.message || 'Lỗi xóa hũ tiết kiệm' });
  }
});

// ==================== HÓA ĐƠN & PHÍ CỐ ĐỊNH (RECURRING BILLS) ====================

// GET /api/bills (Danh sách hóa đơn định kỳ & countdown)
app.get('/api/bills', authMiddleware, async (req, res) => {
  try {
    const bills = await db.getRecurringBills(req.user.id);
    res.json({ success: true, bills });
  } catch (err) {
    console.error('Get bills error:', err);
    res.status(500).json({ success: false, message: 'Lỗi tải danh sách hóa đơn: ' + err.message });
  }
});

// POST /api/bills (Tạo mới khoản phí cố định)
app.post('/api/bills', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const { title, category, amount, billing_day, frequency, auto_create_tx } = req.body;
    const cleanTitle = sanitizeInput(title);
    if (!cleanTitle || cleanTitle.length > 150) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập tên khoản phí hợp lệ (tối đa 150 ký tự)' });
    }
    const validAmount = validateAmount(amount);
    if (!validAmount) {
      return res.status(400).json({ success: false, message: 'Số tiền hóa đơn không hợp lệ (phải lớn hơn 0)' });
    }
    const day = parseInt(billing_day, 10);
    if (isNaN(day) || day < 1 || day > 31) {
      return res.status(400).json({ success: false, message: 'Ngày thanh toán hàng tháng phải từ 1 đến 31' });
    }
    const bill = await db.addRecurringBill(req.user.id, {
      title: cleanTitle,
      category: sanitizeInput(category) || 'Hóa đơn',
      amount: validAmount,
      billing_day: day,
      frequency: frequency || 'monthly',
      auto_create_tx: auto_create_tx !== undefined ? Boolean(auto_create_tx) : true
    });
    res.status(201).json({ success: true, message: 'Đã thiết lập lịch nhắc phí cố định thành công!', bill });
  } catch (err) {
    next(err);
  }
});

// POST /api/bills/:id/pay (Thanh toán hóa đơn ngay & ghi nhận chi phí + EXP)
app.post('/api/bills/:id/pay', authMiddleware, txLimiter, async (req, res, next) => {
  try {
    const result = await db.payRecurringBill(req.user.id, req.params.id);
    const user = await db.findUserById(req.user.id);
    res.json({
      success: true,
      message: `Đã thanh toán thành công hóa đơn "${result.bill.title}"! (+50 EXP)`,
      bill: result.bill,
      transaction: result.transaction,
      gamification: result.gamification,
      newBalance: user ? user.balance : undefined
    });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/bills/:id (Hủy lịch nhắc hóa đơn)
app.delete('/api/bills/:id', authMiddleware, async (req, res) => {
  try {
    await db.deleteRecurringBill(req.user.id, req.params.id);
    res.json({ success: true, message: 'Đã hủy lịch nhắc phí cố định thành công!' });
  } catch (err) {
    console.error('Delete bill error:', err);
    res.status(400).json({ success: false, message: err.message || 'Lỗi xóa hóa đơn' });
  }
});

// ==================== GAME HÓA TÀI CHÍNH (GAMIFICATION - WEALTH TREE) ====================

// GET /api/gamification (Hồ sơ Vườn Thịnh Vượng & Streaks)
app.get('/api/gamification', authMiddleware, async (req, res) => {
  try {
    const profile = await db.getGamificationProfile(req.user.id);
    res.json({ success: true, profile });
  } catch (err) {
    console.error('Get gamification error:', err);
    res.status(500).json({ success: false, message: 'Lỗi tải hồ sơ Vườn Thịnh Vượng' });
  }
});

// POST /api/gamification/checkin (Tưới nước điểm danh hàng ngày hoặc tưới nước dinh dưỡng)
app.post('/api/gamification/checkin', authMiddleware, async (req, res) => {
  try {
    const { extraCare } = req.body || {};
    const result = await db.checkinGamification(req.user.id, { extraCare: Boolean(extraCare) });
    res.json(result);
  } catch (err) {
    console.error('Checkin gamification error:', err);
    res.status(500).json({ success: false, message: 'Lỗi điểm danh: ' + err.message });
  }
});

// POST /api/gamification/customize (Đổi tên vườn và loài cây skin)
app.post('/api/gamification/customize', authMiddleware, async (req, res) => {
  try {
    const { tree_name, plant_skin } = req.body || {};
    const profile = await db.customizeGamification(req.user.id, { tree_name, plant_skin });
    res.json({ success: true, message: 'Đã lưu tùy biến Vườn Thịnh Vượng thành công!', profile });
  } catch (err) {
    console.error('Customize gamification error:', err);
    res.status(500).json({ success: false, message: 'Lỗi lưu tùy biến: ' + err.message });
  }
});

// POST /api/gamification/simulate-streak (Mô phỏng thử nghiệm chuỗi kỷ luật & mất chuỗi)
app.post('/api/gamification/simulate-streak', authMiddleware, async (req, res) => {
  if (process.env.NODE_ENV === 'production' && !process.env.ENABLE_SANDBOX) {
    return res.status(403).json({ success: false, message: 'Tính năng Sandbox thử nghiệm đã bị vô hiệu hóa trên môi trường Production' });
  }
  try {
    const { action } = req.body || {};
    const result = await db.simulateGamificationStreak(req.user.id, action);
    res.json(result);
  } catch (err) {
    console.error('Simulate streak error:', err);
    res.status(500).json({ success: false, message: 'Lỗi mô phỏng chuỗi: ' + err.message });
  }
});

// ==================== DATABASE MANAGEMENT ROUTES ====================

function redactDbStatus(rawStatus) {
  if (!rawStatus || typeof rawStatus !== 'object') return { connected: false };
  const { user, error, ...safeStatus } = rawStatus;
  return safeStatus;
}

// GET /api/system/db-status (Trạng thái kết nối cơ sở dữ liệu hiện tại — đã ẩn thông tin nhạy cảm)
app.get('/api/system/db-status', async (req, res) => {
  try {
    const status = await db.getDbStatus();
    res.json({ success: true, status: redactDbStatus(status) });
  } catch (err) {
    console.error('DB Status error:', err);
    res.status(500).json({ success: false, message: 'Lỗi kiểm tra trạng thái database' });
  }
});

// Bảo mật cấp ngân hàng: Không tiếp nhận chuỗi kết nối Database từ Client.
// Mọi thông tin cấu hình được lưu trữ và mã hóa an toàn trong file .env trên Server.

// POST /api/system/seed-demo (Chỉ cho phép trên môi trường dev/sandbox)
app.post('/api/system/seed-demo', authMiddleware, txLimiter, async (req, res) => {
  if (IS_PRODUCTION && !process.env.ENABLE_SANDBOX) {
    return res.status(403).json({ success: false, message: 'Tính năng nạp dữ liệu mẫu bị tắt trên môi trường Production' });
  }
  try {
    const resSeed = await db.seedSampleData(req.user.id);
    res.json({
      success: true,
      message: `Đã nạp ${resSeed.count} giao dịch mẫu cho tài khoản của bạn!`,
      count: resSeed.count
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Lỗi nạp dữ liệu mẫu' });
  }
});

// POST /api/system/db-reset (Bắt buộc xác thực: Chỉ reset dữ liệu của chính người dùng đang đăng nhập)
app.post('/api/system/db-reset', authMiddleware, txLimiter, async (req, res) => {
  if (process.env.NODE_ENV === 'production' && !process.env.ENABLE_SANDBOX) {
    return res.status(403).json({ success: false, message: 'Tính năng Reset Database bị khóa trên môi trường Production' });
  }
  try {
    const result = await db.resetDatabase(req.user.id);
    res.json({
      success: true,
      message: result.message,
      result
    });
  } catch (err) {
    console.error('Reset DB error:', err);
    res.status(500).json({ success: false, message: 'Không thể đặt lại dữ liệu tài khoản' });
  }
});

// Health check
app.get('/api/health', async (req, res) => {
  const dbStatus = await db.getDbStatus();
  res.json({
    status: 'ONLINE',
    service: 'Đồng Bank API Backend',
    database: redactDbStatus(dbStatus),
    timestamp: new Date().toISOString()
  });
});

// Middleware xử lý 404 cho các route API không tồn tại
app.use(notFoundHandler);

// Middleware xử lý lỗi tập trung toàn hệ thống (CORS, JWT, Server Errors)
app.use(errorHandler);

// Start Server khi chạy local
async function start() {
  await ensureDbInit();
  app.listen(PORT, () => {
    console.log(`================================================================`);
    console.log(`🚀 Đồng Bank Server đang chạy trên cổng ${PORT}`);
    console.log(`🔗 Web Landing Page: http://localhost:${PORT}/index.html`);
    console.log(`🔗 Web Internet Banking: http://localhost:${PORT}/app.html`);
    console.log(`📡 API Health Check: http://localhost:${PORT}/api/health`);
    console.log(`================================================================`);
  });
}

if (process.env.NODE_ENV !== 'test' && !process.env.VERCEL) {
  start();
}

module.exports = app;



