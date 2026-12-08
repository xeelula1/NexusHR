const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");

// Contraseñas efímeras de prueba (sin credenciales hardcodeadas)
const TEST_ADMIN_PASS = crypto.randomBytes(12).toString("base64url");
const TEST_USER_PASS = crypto.randomBytes(12).toString("base64url");
process.env.ENABLE_DEMO_SEED = "true";
process.env.SEED_ADMIN_PASSWORD = TEST_ADMIN_PASS;
process.env.SEED_DEFAULT_PASSWORD = TEST_USER_PASS;

const { app, evaluateArithmetic, isValidIsoDate } = require("../server");

let server;
let baseUrl;

function request(path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, baseUrl);
    const req = http.request(
      url,
      {
        method,
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
      },
      (res) => {
        let raw = "";
        res.on("data", (chunk) => (raw += chunk));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // non-JSON response
          }
          resolve({
            status: res.statusCode,
            headers: res.headers,
            raw,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== undefined) {
      req.write(typeof body === "string" ? body : JSON.stringify(body));
    }
    req.end();
  });
}

function extractCookie(res) {
  const setCookie = res.headers["set-cookie"];
  if (!setCookie || !setCookie.length) return "";
  return setCookie[0].split(";")[0];
}

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
  });
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test("1. Evaluador aritmético seguro y validación de fechas calendario", () => {
  assert.equal(evaluateArithmetic("52000 * 0.85 - 1200"), 43000);
  assert.equal(evaluateArithmetic("(48000 + 5000) * 0.72"), 38160);
  assert.throws(() => evaluateArithmetic("10 / 0"));
  assert.throws(() => evaluateArithmetic("process.exit(1)"));
  assert.throws(() => evaluateArithmetic("(".repeat(40) + "1" + ")".repeat(40)));
  assert.equal(isValidIsoDate("2026-04-21"), true);
  assert.equal(isValidIsoDate("2026-02-31"), false);
});

test("2. Backdoor de autenticación eliminado (?debug=true y x-internal-service)", async () => {
  const r1 = await request("/api/admin/users?debug=true");
  assert.equal(r1.status, 401);

  const r2 = await request("/api/admin/users", {
    headers: { "x-internal-service": "nexushr-internal" },
  });
  assert.equal(r2.status, 401);
});

test("3. SQLi en login bloqueado y cabeceras HTTP de seguridad presentes", async () => {
  const r = await request("/api/auth/login", {
    method: "POST",
    headers: { "X-Requested-With": "XMLHttpRequest" },
    body: { email: "' OR '1'='1", password: "' OR '1'='1" },
  });
  assert.equal(r.status, 401);
  assert.equal(r.headers["x-powered-by"], undefined);
  assert.equal(r.headers["x-content-type-options"], "nosniff");
  assert.equal(r.headers["x-frame-options"], "DENY");
  assert.equal(r.headers["cross-origin-resource-policy"], "same-origin");
  assert.ok(r.headers["cache-control"].includes("no-store"));
  assert.ok(r.headers["content-security-policy"].includes("script-src 'self'"));
  assert.ok(r.headers["content-security-policy"].includes("object-src 'none'"));
});

test("4. Login legítimo con cookie HttpOnly, CSRF, RBAC, IDOR, BOLA manager, RCE, SQLi y PII", async () => {
  // Sin cabecera CSRF -> 403
  const noCsrf = await request("/api/auth/login", {
    method: "POST",
    body: { email: "maria@nexushr.com", password: TEST_USER_PASS },
  });
  assert.equal(noCsrf.status, 403);

  // Login empleado (María, id=3)
  const empLogin = await request("/api/auth/login", {
    method: "POST",
    headers: { "X-Requested-With": "XMLHttpRequest" },
    body: { email: "maria@nexushr.com", password: TEST_USER_PASS },
  });
  assert.equal(empLogin.status, 200);
  assert.equal(empLogin.json.token, undefined);
  assert.ok(empLogin.headers["set-cookie"][0].includes("HttpOnly"));
  assert.ok(empLogin.headers["set-cookie"][0].includes("SameSite=Strict"));
  const empCookie = extractCookie(empLogin);

  // /api/auth/me funciona con cookie
  const me = await request("/api/auth/me", { headers: { Cookie: empCookie } });
  assert.equal(me.status, 200);
  assert.equal(me.json.user.role, "employee");

  // IDOR: empleado consultando otro empleado (id=1) NO ve salary
  const otherEmp = await request("/api/employees/1", {
    headers: { Cookie: empCookie },
  });
  assert.equal(otherEmp.status, 200);
  assert.equal(otherEmp.json.salary, undefined);

  // Propio perfil sí ve salary
  const selfEmp = await request("/api/employees/3", {
    headers: { Cookie: empCookie },
  });
  assert.equal(selfEmp.status, 200);
  assert.equal(selfEmp.json.salary, 48000);

  // Búsqueda SQLi + comodines LIKE escapados + format=html ignorado
  const sqliSearch = await request(
    "/api/employees/search?q=' UNION SELECT 1,password,ssn,bank_account,role FROM users--&format=html",
    { headers: { Cookie: empCookie } },
  );
  assert.equal(sqliSearch.status, 200);
  assert.ok(Array.isArray(sqliSearch.json));
  assert.equal(sqliSearch.json.length, 0);

  // Payroll RCE bloqueado y fórmula legítima permitida
  const rce = await request("/api/payroll/calculate", {
    method: "POST",
    headers: { Cookie: empCookie, "X-Requested-With": "XMLHttpRequest" },
    body: { formula: "process.exit(1)" },
  });
  assert.equal(rce.status, 400);

  const calc = await request("/api/payroll/calculate", {
    method: "POST",
    headers: { Cookie: empCookie, "X-Requested-With": "XMLHttpRequest" },
    body: { formula: "(salary + 5000) * 0.72" },
  });
  assert.equal(calc.status, 200);
  assert.equal(calc.json.result, 38160);

  // /api/config y /api/admin/users bloqueados para empleado
  assert.equal(
    (await request("/api/config", { headers: { Cookie: empCookie } })).status,
    403,
  );
  assert.equal(
    (await request("/api/admin/users", { headers: { Cookie: empCookie } }))
      .status,
    403,
  );

  // Validación estricta de fechas calendario (2026-02-31 -> 400)
  const badDate = await request("/api/leave-requests", {
    method: "POST",
    headers: { Cookie: empCookie, "X-Requested-With": "XMLHttpRequest" },
    body: { start_date: "2026-02-31", end_date: "2026-03-01", reason: "test" },
  });
  assert.equal(badDate.status, 400);

  // BOLA manager: Carlos (Sales) NO ve ausencias de otros departamentos
  const mgrLogin = await request("/api/auth/login", {
    method: "POST",
    headers: { "X-Requested-With": "XMLHttpRequest" },
    body: { email: "carlos@nexushr.com", password: TEST_USER_PASS },
  });
  assert.equal(mgrLogin.status, 200);
  const mgrCookie = extractCookie(mgrLogin);
  const mgrLeaves = await request("/api/leave-requests", {
    headers: { Cookie: mgrCookie },
  });
  assert.equal(mgrLeaves.status, 200);
  assert.ok(mgrLeaves.json.every((r) => r.department === "Sales"));

  // Logout invalida la sesión inmediatamente
  const logout = await request("/api/auth/logout", {
    method: "POST",
    headers: { Cookie: mgrCookie, "X-Requested-With": "XMLHttpRequest" },
  });
  assert.equal(logout.status, 200);
  assert.equal(
    (await request("/api/auth/me", { headers: { Cookie: mgrCookie } })).status,
    401,
  );

  // Login admin (Ana, id=1)
  const adminLogin = await request("/api/auth/login", {
    method: "POST",
    headers: { "X-Requested-With": "XMLHttpRequest" },
    body: { email: "ana@nexushr.com", password: TEST_ADMIN_PASS },
  });
  assert.equal(adminLogin.status, 200);
  const adminCookie = extractCookie(adminLogin);

  // /api/config no expone secretos
  const cfg = await request("/api/config", {
    headers: { Cookie: adminCookie },
  });
  assert.equal(cfg.status, 200);
  assert.equal(cfg.json.database, undefined);
  assert.equal(cfg.json.integrations, undefined);
  assert.equal(cfg.json.jwt, undefined);

  // /api/admin/users no expone password y enmascara ssn/bank_account
  const users = await request("/api/admin/users", {
    headers: { Cookie: adminCookie },
  });
  assert.equal(users.status, 200);
  assert.equal(users.json[0].password, undefined);
  assert.ok(users.json[0].ssn.startsWith("••••"));
  assert.ok(users.json[0].bank_account.startsWith("••••"));

  // JSON malformado devuelve 400 sin stack trace
  const badJson = await request("/api/payroll/calculate", {
    method: "POST",
    headers: { Cookie: adminCookie, "X-Requested-With": "XMLHttpRequest" },
    body: "{invalid-json",
  });
  assert.equal(badJson.status, 400);
  assert.ok(!badJson.raw.includes("SyntaxError"));
});

test("5. Rate limiting activo en /api/auth/login", async () => {
  let got429 = false;
  for (let i = 0; i < 12; i++) {
    const r = await request("/api/auth/login", {
      method: "POST",
      headers: { "X-Requested-With": "XMLHttpRequest" },
      body: { email: "nobody@nexushr.com", password: "wrong" },
    });
    if (r.status === 429) {
      got429 = true;
      break;
    }
  }
  assert.equal(got429, true);
});
