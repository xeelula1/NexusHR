const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const path = require("path");
const { promisify } = require("util");

const scryptAsync = promisify(crypto.scrypt);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function openDatabase(filename) {
  try {
    const BetterSqlite3 = require("better-sqlite3");
    return new BetterSqlite3(filename);
  } catch (err) {
    if (
      err &&
      (err.code === "ERR_DLOPEN_FAILED" || err.code === "MODULE_NOT_FOUND")
    ) {
      const { DatabaseSync } = require("node:sqlite");
      return new DatabaseSync(filename);
    }
    throw err;
  }
}

// Cargar .env si existe (soporte nativo en Node 20.12+)
try {
  if (typeof process.loadEnvFile === "function") {
    process.loadEnvFile(path.join(__dirname, ".env"));
  }
} catch {
  // .env es opcional en desarrollo
}

const app = express();
const HOST = (process.env.HOST || "127.0.0.1").trim();
const PORT = Number.parseInt(process.env.PORT || "3000", 10);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("PORT inválido (debe estar entre 1 y 65535).");
}

const IS_PROD = process.env.NODE_ENV === "production";
const SESSION_COOKIE = IS_PROD ? "__Host-nexushr_session" : "nexushr_session";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_SESSIONS = 10000;

app.disable("x-powered-by");

if (process.env.TRUST_PROXY_HOPS) {
  const hops = Number.parseInt(process.env.TRUST_PROXY_HOPS, 10);
  if (Number.isInteger(hops) && hops > 0) {
    app.set("trust proxy", hops);
  }
}

function auditLog(event, meta = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), event, ...meta }));
}

// ── Cabeceras de seguridad HTTP ──────────────────────────────────────────────
app.use((req, res, next) => {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ];
  if (IS_PROD) csp.push("upgrade-insecure-requests");

  res.setHeader("Content-Security-Policy", csp.join("; "));
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Permissions-Policy",
    "geolocation=(), microphone=(), camera=()",
  );
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  if (IS_PROD) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
  }
  next();
});

if (IS_PROD) {
  app.use((req, res, next) => {
    if (!req.secure) {
      return res.status(403).json({ error: "HTTPS requerido." });
    }
    next();
  });
}

// ── CORS estricto ────────────────────────────────────────────────────────────
if (IS_PROD && !process.env.ALLOWED_ORIGINS) {
  throw new Error("ALLOWED_ORIGINS es obligatorio en producción.");
}

const allowedOrigins = (
  process.env.ALLOWED_ORIGINS ||
  `http://localhost:${PORT},http://127.0.0.1:${PORT}`
)
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean)
  .map((o) => {
    if (o === "*") throw new Error("ALLOWED_ORIGINS no puede contener '*'.");
    const parsed = new URL(o);
    if (IS_PROD && parsed.protocol !== "https:") {
      throw new Error(`Origen inseguro en producción: ${o}`);
    }
    return parsed.origin;
  });

app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      const err = new Error("Origen no permitido");
      err.status = 403;
      return cb(err);
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "X-Requested-With"],
  }),
);

// ── Límites de payload y caché ───────────────────────────────────────────────
app.use(express.json({ limit: "100kb" }));
app.use(express.urlencoded({ extended: true, limit: "100kb" }));
app.use(express.static(path.join(__dirname, "public")));

app.use("/api/", (req, res, next) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  next();
});

// ── Rate limiting acotado (FIFO + expiración) ────────────────────────────────
function createRateLimiter({ windowMs, max, message, keyGenerator }) {
  const hits = new Map();
  const MAX_ENTRIES = 10000;

  return (req, res, next) => {
    const now = Date.now();
    const key = keyGenerator
      ? keyGenerator(req)
      : req.ip || req.socket?.remoteAddress || "unknown";

    if (hits.size >= MAX_ENTRIES && !hits.has(key)) {
      for (const [k, entry] of hits) {
        if (entry.resetAt <= now) hits.delete(k);
      }
      while (hits.size >= MAX_ENTRIES) {
        const oldestKey = hits.keys().next().value;
        hits.delete(oldestKey);
      }
    }

    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }

    entry.count += 1;
    res.setHeader("X-RateLimit-Limit", String(max));
    res.setHeader(
      "X-RateLimit-Remaining",
      String(Math.max(0, max - entry.count)),
    );

    if (entry.count > max) {
      const retryAfterSec = Math.ceil((entry.resetAt - now) / 1000);
      res.setHeader("Retry-After", String(retryAfterSec));
      auditLog("rate_limit_exceeded", { path: req.path, method: req.method });
      return res.status(429).json({ error: message });
    }
    next();
  };
}

const apiLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: "Demasiadas solicitudes. Inténtalo más tarde.",
});

const loginIpLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message:
    "Demasiados intentos de inicio de sesión. Espera unos minutos e inténtalo de nuevo.",
});

const loginAccountLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message:
    "Demasiados intentos para esta cuenta. Espera unos minutos e inténtalo de nuevo.",
  keyGenerator: (req) =>
    `acct:${String(req.body?.email || "").trim().toLowerCase().slice(0, 254)}`,
});

app.use("/api/", apiLimiter);

// ── Helpers criptográficos (scrypt asíncrono versionado) ─────────────────────
function hashPasswordSync(plainPassword) {
  const salt = crypto.randomBytes(16).toString("hex");
  const { N, r, p } = SCRYPT_PARAMS;
  const derived = crypto
    .scryptSync(plainPassword, salt, 64, SCRYPT_PARAMS)
    .toString("hex");
  return `scrypt$${N}$${r}$${p}$${salt}$${derived}`;
}

async function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString("hex");
  const { N, r, p } = SCRYPT_PARAMS;
  const derived = (
    await scryptAsync(plainPassword, salt, 64, SCRYPT_PARAMS)
  ).toString("hex");
  return `scrypt$${N}$${r}$${p}$${salt}$${derived}`;
}

async function verifyPassword(plainPassword, storedHash) {
  if (typeof plainPassword !== "string" || typeof storedHash !== "string") {
    return false;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") {
    return false;
  }
  const [, nStr, rStr, pStr, salt, keyHex] = parts;
  const N = Number.parseInt(nStr, 10);
  const r = Number.parseInt(rStr, 10);
  const p = Number.parseInt(pStr, 10);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) {
    return false;
  }
  const derivedBuf = await scryptAsync(plainPassword, salt, 64, {
    N,
    r,
    p,
    maxmem: 128 * 1024 * 1024,
  });
  const storedBuf = Buffer.from(keyHex, "hex");
  if (derivedBuf.length !== storedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(derivedBuf, storedBuf);
}

const DUMMY_PASSWORD_HASH = hashPasswordSync(
  crypto.randomBytes(32).toString("hex"),
);

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

function maskSensitive(value) {
  if (!value) return null;
  const str = String(value).trim();
  return str.length <= 4 ? "••••" : `••••${str.slice(-4)}`;
}

// ── Parser aritmético determinista (sin eval ni Function, profundidad acotada)
function evaluateArithmetic(expression) {
  if (typeof expression !== "string" || expression.length > 256) {
    throw new Error("Expresión demasiado larga");
  }
  const MAX_DEPTH = 32;
  let depth = 0;
  let pos = 0;
  const src = expression.replace(/\s+/g, "");

  function peek() {
    return src[pos];
  }

  function parseExpression() {
    let left = parseTerm();
    while (peek() === "+" || peek() === "-") {
      const op = src[pos++];
      const right = parseTerm();
      left = op === "+" ? left + right : left - right;
    }
    return left;
  }

  function parseTerm() {
    let left = parseFactor();
    while (peek() === "*" || peek() === "/") {
      const op = src[pos++];
      const right = parseFactor();
      if (op === "/") {
        if (right === 0) throw new Error("División por cero");
        left /= right;
      } else {
        left *= right;
      }
    }
    return left;
  }

  function parseFactor() {
    if (++depth > MAX_DEPTH) throw new Error("Anidación máxima excedida");
    try {
      if (peek() === "+") {
        pos++;
        return parseFactor();
      }
      if (peek() === "-") {
        pos++;
        return -parseFactor();
      }
      if (peek() === "(") {
        pos++;
        const val = parseExpression();
        if (src[pos] !== ")") throw new Error("Paréntesis sin cerrar");
        pos++;
        return val;
      }
      return parseNumber();
    } finally {
      depth--;
    }
  }

  function parseNumber() {
    const start = pos;
    let hasDot = false;
    while (pos < src.length) {
      const ch = src[pos];
      if (ch >= "0" && ch <= "9") {
        pos++;
      } else if (ch === "." && !hasDot) {
        hasDot = true;
        pos++;
      } else {
        break;
      }
    }
    if (pos === start || (pos === start + 1 && src[start] === ".")) {
      throw new Error("Número esperado");
    }
    const num = Number(src.slice(start, pos));
    if (!Number.isFinite(num)) throw new Error("Número no finito");
    return num;
  }

  const result = parseExpression();
  if (pos !== src.length || !Number.isFinite(result)) {
    throw new Error("Sintaxis no válida");
  }
  return Math.round(result * 100) / 100;
}

// ── Database setup ───────────────────────────────────────────────────────────
const db = openDatabase(":memory:");

db.exec(`
  CREATE TABLE users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    email        TEXT UNIQUE NOT NULL,
    password     TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'employee',
    department   TEXT,
    salary       REAL,
    ssn          TEXT,
    bank_account TEXT,
    hire_date    TEXT,
    active       INTEGER DEFAULT 1
  );

  CREATE TABLE announcements (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    author_id  INTEGER,
    pinned     INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE leave_requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    start_date  TEXT,
    end_date    TEXT,
    reason      TEXT,
    status      TEXT DEFAULT 'pending',
    created_at  TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

function seedDemoData() {
  const insertUser = db.prepare(
    "INSERT INTO users (name, email, password, role, department, salary, ssn, bank_account, hire_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
  );

  const adminPass =
    process.env.SEED_ADMIN_PASSWORD || crypto.randomBytes(16).toString("base64url");
  const defaultPass =
    process.env.SEED_DEFAULT_PASSWORD || crypto.randomBytes(16).toString("base64url");

  const seedUsers = [
    ["Ana García", "ana@nexushr.com", adminPass, "admin", "Engineering", 95000, "123-45-6789", "ES91 2100 0418 4502 0005 1332", "2021-03-15"],
    ["Carlos López", "carlos@nexushr.com", defaultPass, "manager", "Sales", 72000, "234-56-7890", "ES80 2310 0001 1800 0001 2345", "2020-06-01"],
    ["María Martín", "maria@nexushr.com", defaultPass, "employee", "Marketing", 48000, "345-67-8901", "ES12 0049 1500 0523 1000 3456", "2022-09-12"],
    ["Jorge Ruiz", "jorge@nexushr.com", defaultPass, "employee", "Engineering", 52000, "456-78-9012", "ES31 0075 0899 0600 6000 4567", "2023-01-08"],
    ["Laura Sánchez", "laura@nexushr.com", defaultPass, "manager", "HR", 68000, "567-89-0123", "ES76 0049 0001 2110 3456 7890", "2019-11-20"],
    ["Tomás Ferreira", "tomas@nexushr.com", defaultPass, "employee", "Finance", 55000, "678-90-1234", "ES24 2038 9900 9960 0012 3456", "2022-02-14"],
  ];

  for (const [name, email, pwd, role, dept, salary, ssn, bank, hireDate] of seedUsers) {
    insertUser.run(name, email, hashPasswordSync(pwd), role, dept, salary, ssn, bank, hireDate);
  }

  const extraAdminEmail = (process.env.SEED_EXTRA_ADMIN_EMAIL || "").trim().toLowerCase();
  const extraAdminPass = process.env.SEED_EXTRA_ADMIN_PASSWORD || "";
  if (extraAdminEmail && extraAdminPass) {
    const extraAdminName = (process.env.SEED_EXTRA_ADMIN_NAME || "Admin Local").trim();
    insertUser.run(
      extraAdminName,
      extraAdminEmail,
      hashPasswordSync(extraAdminPass),
      "admin",
      "Administration",
      90000,
      "000-00-0000",
      "ES00 0000 0000 0000 0000 0000",
      new Date().toISOString().slice(0, 10),
    );
  }

  db.exec(`
    INSERT INTO announcements (title, body, author_id, pinned) VALUES
      ('Revisión salarial Q2 2026',        'Las revisiones salariales del segundo trimestre comenzarán el próximo lunes. Por favor preparad vuestros informes de desempeño antes del viernes.',          1, 1),
      ('Nuevo portal de vacaciones',        'A partir del 1 de mayo todas las solicitudes de vacaciones se gestionarán exclusivamente a través del nuevo módulo integrado en NexusHR.',                  5, 0),
      ('Formación obligatoria RGPD',        'Recordamos que la formación en protección de datos es obligatoria para todo el personal antes del 30 de abril. Acceso disponible en el área de formación.', 1, 0),
      ('Actualización plan de beneficios',  'El departamento de RRHH ha actualizado el catálogo de beneficios para 2026. Seguro médico ampliado y nuevas opciones de retribución flexible.',             5, 0);

    INSERT INTO leave_requests (user_id, start_date, end_date, reason, status) VALUES
      (3, '2026-04-21', '2026-04-25', 'Vacaciones personales', 'approved'),
      (4, '2026-05-02', '2026-05-06', 'Asuntos familiares',    'pending'),
      (6, '2026-04-28', '2026-04-28', 'Cita médica',           'pending');
  `);
}

if (!IS_PROD && process.env.ENABLE_DEMO_SEED === "true") {
  seedDemoData();
}

// ── Session store & cookies (acotado + poda periódica) ───────────────────────
const sessions = new Map();

function pruneSessions() {
  const now = Date.now();
  for (const [tok, sess] of sessions) {
    if (sess.expiresAt <= now) sessions.delete(tok);
  }
}

setInterval(pruneSessions, 5 * 60 * 1000).unref();

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== "string") return out;
  for (const pair of cookieHeader.split(";")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

function extractSessionToken(req) {
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE] || null;
}

function setSessionCookie(res, token) {
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (IS_PROD) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function clearSessionCookie(res) {
  const attrs = [
    `${SESSION_COOKIE}=`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    "Max-Age=0",
  ];
  if (IS_PROD) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

// ── Auth & CSRF middlewares ──────────────────────────────────────────────────
function requireSameOrigin(req, res, next) {
  const origin = req.headers["origin"];
  if (origin) {
    if (!allowedOrigins.includes(origin)) {
      auditLog("csrf_origin_blocked", { path: req.path });
      return res.status(403).json({ error: "Origen de solicitud no permitido." });
    }
  } else if (req.headers["referer"]) {
    try {
      const refOrigin = new URL(req.headers["referer"]).origin;
      if (!allowedOrigins.includes(refOrigin)) {
        auditLog("csrf_referer_blocked", { path: req.path });
        return res.status(403).json({ error: "Referer no permitido." });
      }
    } catch {
      return res.status(403).json({ error: "Referer no válido." });
    }
  }

  if (req.headers["x-requested-with"] !== "XMLHttpRequest") {
    auditLog("csrf_header_missing", { path: req.path });
    return res
      .status(403)
      .json({ error: "Cabecera de protección CSRF requerida." });
  }
  next();
}

app.use("/api/", (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  return requireSameOrigin(req, res, next);
});

function requireAuth(req, res, next) {
  const token = extractSessionToken(req);
  if (!token) {
    return res
      .status(401)
      .json({ error: "Sesión no válida. Por favor inicia sesión." });
  }

  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    sessions.delete(token);
    clearSessionCookie(res);
    return res
      .status(401)
      .json({ error: "Sesión no válida o expirada. Inicia sesión de nuevo." });
  }

  const dbUser = db
    .prepare(
      "SELECT id, name, email, role, department, active FROM users WHERE id = ?",
    )
    .get(session.id);

  if (!dbUser || dbUser.active !== 1) {
    sessions.delete(token);
    clearSessionCookie(res);
    return res
      .status(401)
      .json({ error: "Cuenta inactiva o sesión revocada." });
  }

  req.user = {
    id: dbUser.id,
    name: dbUser.name,
    email: dbUser.email,
    role: dbUser.role,
    department: dbUser.department,
  };
  req.sessionToken = token;
  next();
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== "admin") {
      auditLog("admin_access_denied", { userId: req.user.id, path: req.path });
      return res
        .status(403)
        .json({ error: "Acceso restringido al área de administración." });
    }
    next();
  });
}

// ════════════════════════════════════════════════════════════════════════════
//  AUTH ENDPOINTS
// ════════════════════════════════════════════════════════════════════════════

app.post(
  "/api/auth/login",
  loginIpLimiter,
  loginAccountLimiter,
  async (req, res, next) => {
    try {
      const { email, password } = req.body || {};

      if (
        typeof email !== "string" ||
        typeof password !== "string" ||
        !email.trim() ||
        !password ||
        email.length > 254 ||
        password.length > 128
      ) {
        return res.status(400).json({ error: "Email y contraseña requeridos." });
      }

      const normalizedEmail = email.trim().toLowerCase();
      const user = db
        .prepare(
          "SELECT id, name, email, password, role, department FROM users WHERE email = ? AND active = 1",
        )
        .get(normalizedEmail);

      const hashToCheck = user ? user.password : DUMMY_PASSWORD_HASH;
      const passwordValid = await verifyPassword(password, hashToCheck);

      if (!user || !passwordValid) {
        auditLog("auth_login_failed", { path: req.path });
        return res.status(401).json({ error: "Credenciales incorrectas." });
      }

      const prevToken = extractSessionToken(req);
      if (prevToken) sessions.delete(prevToken);

      if (sessions.size >= MAX_SESSIONS) {
        pruneSessions();
        if (sessions.size >= MAX_SESSIONS) {
          const oldestToken = sessions.keys().next().value;
          if (oldestToken) sessions.delete(oldestToken);
        }
      }

      const token = generateToken();
      sessions.set(token, {
        id: user.id,
        expiresAt: Date.now() + SESSION_TTL_MS,
      });

      setSessionCookie(res, token);
      auditLog("auth_login_success", { userId: user.id, role: user.role });

      res.json({
        user: {
          id: user.id,
          name: user.name,
          role: user.role,
          department: user.department,
        },
      });
    } catch (err) {
      next(err);
    }
  },
);

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({
    user: {
      id: req.user.id,
      name: req.user.name,
      role: req.user.role,
      department: req.user.department,
    },
  });
});

app.post("/api/auth/logout", (req, res) => {
  const token = extractSessionToken(req);
  if (token) sessions.delete(token);
  clearSessionCookie(res);
  res.json({ message: "Sesión cerrada correctamente." });
});

// ════════════════════════════════════════════════════════════════════════════
//  EMPLOYEE ENDPOINTS
// ════════════════════════════════════════════════════════════════════════════

app.get("/api/employees", requireAuth, (req, res) => {
  const employees = db
    .prepare(
      "SELECT id, name, email, role, department, hire_date, active FROM users WHERE active = 1 ORDER BY department, name",
    )
    .all();
  res.json(employees);
});

app.get("/api/employees/search", requireAuth, (req, res) => {
  const rawQ =
    typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100) : "";
  const escapedQ = rawQ.replace(/[\\%_]/g, "\\$&");
  const pattern = `%${escapedQ}%`;

  const results = db
    .prepare(
      "SELECT id, name, email, department, role FROM users WHERE active = 1 AND (name LIKE ? ESCAPE '\\' OR department LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\') ORDER BY name LIMIT 100",
    )
    .all(pattern, pattern, pattern);

  res.json(results);
});

app.get("/api/employees/:id", requireAuth, (req, res) => {
  const targetId = Number.parseInt(req.params.id, 10);
  if (
    !Number.isInteger(targetId) ||
    targetId <= 0 ||
    String(targetId) !== req.params.id
  ) {
    return res.status(400).json({ error: "ID de empleado no válido." });
  }

  const canViewSalary = req.user.role === "admin" || req.user.id === targetId;
  const sql = canViewSalary
    ? "SELECT id, name, email, role, department, salary, hire_date FROM users WHERE id = ? AND active = 1"
    : "SELECT id, name, email, role, department, hire_date FROM users WHERE id = ? AND active = 1";

  const employee = db.prepare(sql).get(targetId);

  if (!employee) {
    return res.status(404).json({ error: "Empleado no encontrado." });
  }
  res.json(employee);
});

// ════════════════════════════════════════════════════════════════════════════
//  ANNOUNCEMENTS
// ════════════════════════════════════════════════════════════════════════════

app.get("/api/announcements", requireAuth, (req, res) => {
  const announcements = db
    .prepare(
      "SELECT a.id, a.title, a.body, a.author_id, a.pinned, a.created_at, u.name as author_name FROM announcements a JOIN users u ON a.author_id = u.id ORDER BY a.pinned DESC, a.created_at DESC",
    )
    .all();
  res.json(announcements);
});

app.post("/api/announcements", requireAdmin, (req, res) => {
  const { title, body, pinned } = req.body || {};
  if (
    typeof title !== "string" ||
    typeof body !== "string" ||
    title.trim().length < 1 ||
    title.trim().length > 200 ||
    body.trim().length < 1 ||
    body.trim().length > 5000
  ) {
    return res
      .status(400)
      .json({ error: "Título (1-200) y cuerpo (1-5000) son obligatorios." });
  }

  const result = db
    .prepare(
      "INSERT INTO announcements (title, body, author_id, pinned) VALUES (?, ?, ?, ?)",
    )
    .run(title.trim(), body.trim(), req.user.id, Boolean(pinned) ? 1 : 0);

  res.status(201).json({
    id: Number(result.lastInsertRowid),
    message: "Anuncio publicado correctamente.",
  });
});

// ════════════════════════════════════════════════════════════════════════════
//  LEAVE REQUESTS
// ════════════════════════════════════════════════════════════════════════════

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function isValidIsoDate(str) {
  if (typeof str !== "string" || !ISO_DATE_RE.test(str)) return false;
  const [y, m, d] = str.split("-").map(Number);
  if (y < 2000 || y > 2100) return false;
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === m - 1 &&
    dt.getUTCDate() === d
  );
}

app.get("/api/leave-requests", requireAuth, (req, res) => {
  let requests;
  if (req.user.role === "admin") {
    requests = db
      .prepare(
        "SELECT l.id, l.user_id, l.start_date, l.end_date, l.reason, l.status, l.created_at, u.name as employee_name, u.department FROM leave_requests l JOIN users u ON l.user_id = u.id ORDER BY l.created_at DESC",
      )
      .all();
  } else if (req.user.role === "manager") {
    requests = db
      .prepare(
        "SELECT l.id, l.user_id, l.start_date, l.end_date, l.reason, l.status, l.created_at, u.name as employee_name, u.department FROM leave_requests l JOIN users u ON l.user_id = u.id WHERE u.department = ? ORDER BY l.created_at DESC",
      )
      .all(req.user.department);
  } else {
    requests = db
      .prepare(
        "SELECT id, user_id, start_date, end_date, reason, status, created_at FROM leave_requests WHERE user_id = ? ORDER BY created_at DESC",
      )
      .all(req.user.id);
  }

  res.json(requests);
});

app.post("/api/leave-requests", requireAuth, (req, res) => {
  const { start_date, end_date, reason = "" } = req.body || {};

  if (
    !isValidIsoDate(start_date) ||
    !isValidIsoDate(end_date) ||
    end_date < start_date
  ) {
    return res.status(400).json({
      error: "Fechas no válidas (usa formato YYYY-MM-DD real y fin >= inicio).",
    });
  }

  if (typeof reason !== "string" || reason.trim().length > 1000) {
    return res
      .status(400)
      .json({ error: "El motivo debe ser texto de hasta 1000 caracteres." });
  }

  const result = db
    .prepare(
      "INSERT INTO leave_requests (user_id, start_date, end_date, reason) VALUES (?, ?, ?, ?)",
    )
    .run(req.user.id, start_date, end_date, reason.trim());

  res.status(201).json({
    id: Number(result.lastInsertRowid),
    message: "Solicitud enviada correctamente.",
  });
});

// ════════════════════════════════════════════════════════════════════════════
//  PAYROLL
// ════════════════════════════════════════════════════════════════════════════

app.get("/api/payroll/summary", requireAuth, (req, res) => {
  const target = req.user.role === "admin" ? null : req.user.id;
  const employees = target
    ? db
        .prepare("SELECT id, name, department, salary FROM users WHERE id = ?")
        .all(target)
    : db
        .prepare(
          "SELECT id, name, department, salary FROM users WHERE active = 1 ORDER BY department",
        )
        .all();
  res.json(employees);
});

const SAFE_ARITHMETIC_RE = /^[0-9+\-*/().\s]+$/;

app.post("/api/payroll/calculate", requireAuth, (req, res) => {
  const { formula } = req.body || {};
  if (
    typeof formula !== "string" ||
    formula.trim().length === 0 ||
    formula.length > 100
  ) {
    return res
      .status(400)
      .json({ error: "Fórmula requerida (máximo 100 caracteres)." });
  }

  const userRow = db
    .prepare("SELECT salary FROM users WHERE id = ?")
    .get(req.user.id);
  const salaryValue = Number(userRow?.salary ?? 0);
  const resolved = formula.replace(/\bsalary\b/g, String(salaryValue));

  if (!SAFE_ARITHMETIC_RE.test(resolved)) {
    return res.status(400).json({
      error:
        "Solo se permiten expresiones aritméticas básicas (+, -, *, /, paréntesis y salary).",
    });
  }

  try {
    const result = evaluateArithmetic(resolved);
    res.json({ result, formula });
  } catch {
    res.status(400).json({ error: "Fórmula no válida. Revisa la sintaxis." });
  }
});

// ════════════════════════════════════════════════════════════════════════════
//  ADMIN ENDPOINTS
// ════════════════════════════════════════════════════════════════════════════

app.get("/api/admin/users", requireAdmin, (req, res) => {
  const users = db
    .prepare(
      "SELECT id, name, email, role, department, salary, ssn, bank_account, hire_date, active FROM users ORDER BY id",
    )
    .all()
    .map((u) => ({
      ...u,
      ssn: maskSensitive(u.ssn),
      bank_account: maskSensitive(u.bank_account),
    }));
  res.json(users);
});

app.get("/api/admin/stats", requireAdmin, (req, res) => {
  const totalEmployees = db
    .prepare("SELECT COUNT(*) as count FROM users WHERE active = 1")
    .get();
  const byDepartment = db
    .prepare(
      "SELECT department, COUNT(*) as count FROM users WHERE active = 1 GROUP BY department",
    )
    .all();
  const avgSalary = db
    .prepare("SELECT AVG(salary) as avg FROM users WHERE active = 1")
    .get();
  const pendingLeave = db
    .prepare(
      "SELECT COUNT(*) as count FROM leave_requests WHERE status = 'pending'",
    )
    .get();

  res.json({
    totalEmployees: totalEmployees.count,
    byDepartment,
    avgSalary: Math.round(avgSalary.avg || 0),
    pendingLeave: pendingLeave.count,
  });
});

app.get("/api/config", requireAdmin, (req, res) => {
  res.json({
    version: "2.4.1",
    environment: process.env.NODE_ENV || "development",
    features: {
      aiAssistant: true,
      advancedReports: true,
      biometricLogin: false,
    },
  });
});

// ── Manejador global de errores (sin fuga de stack trace ni SQL) ─────────────
app.use((err, req, res, _next) => {
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "JSON de solicitud no válido." });
  }
  const status = Number.isInteger(err?.status) ? err.status : 500;
  if (status >= 500) {
    auditLog("server_error", {
      method: req.method,
      path: req.path,
      status,
      error: err?.message,
    });
  }
  const message =
    status === 403
      ? "Acceso denegado."
      : status < 500
        ? "Solicitud no válida."
        : "Error interno del servidor.";
  res.status(status).json({ error: message });
});

// ── Start ────────────────────────────────────────────────────────────────────
if (require.main === module) {
  app.listen(PORT, HOST, () => {
    console.log(`\n  ┌──────────────────────────────────────────┐`);
    console.log(`  │   NexusHR v2.4.1  →  http://${HOST}:${PORT}  │`);
    console.log(`  └──────────────────────────────────────────┘\n`);
  });
}

module.exports = {
  app,
  evaluateArithmetic,
  hashPassword,
  verifyPassword,
  isValidIsoDate,
};
