# XEEL_STATE.md — Estado Consolidado de `nexushr`

## Estado General
- **Proyecto:** NexusHR v2.4.1 (plataforma interna de gestión de RRHH: empleados, comunicados, ausencias, nóminas y panel admin).
- **Repositorio Git:** No inicializado localmente (`.gitignore` creado).
- **Última verificación:** `node --test tests/security.test.js` (5/5 pruebas de seguridad en verde). Auditorías `/seguridad` y `/max-tac` completadas con **todos los hallazgos `CRITICAL` y `HIGH` remediados** (tanto en `nexushr` como en `mcp_config.json` y `hooks.json` globales).

## Comandos Oficiales
- **Iniciar servidor (con datos demo locales):** `$env:ENABLE_DEMO_SEED='true'; node server.js`
- **Ejecutar pruebas de seguridad:** `node --test tests/security.test.js`.
- **Verificación de sintaxis:** `node --check server.js; node --check public/app.js; node --check public/login.js`.

## Stack Tecnológico
- **Runtime:** Node.js v26.13.1 (con soporte nativo `node:sqlite` y `process.loadEnvFile`).
- **Backend:** Express `^4.18.2` (resuelto `4.22.1`), `cors ^2.8.5` (`2.8.6`), `better-sqlite3 ^9.4.3` con fallback automático a `node:sqlite` (`DatabaseSync`) en Node 26.
- **Frontend:** HTML5 + CSS3 + JavaScript vanilla (sin frameworks, renderizado DOM seguro vía `document.createElement` / `textContent`).

## Árbol de Archivos Verificado
```text
nexushr/
├── .env.example
├── .gitignore
├── XEEL_STATE.md
├── package.json
├── package-lock.json
├── server.js
├── public/
│   ├── app.js
│   ├── dashboard.html
│   ├── index.html
│   ├── login.js
│   └── style.css
└── tests/
    └── security.test.js
```

## Esquema de Datos (SQLite `:memory:`)
- `users (id, name, email UNIQUE, password [scrypt], role, department, salary, ssn, bank_account, hire_date, active)`
- `announcements (id, title, body, author_id, pinned, created_at)`
- `leave_requests (id, user_id, start_date, end_date, reason, status, created_at)`

## Contratos Vigentes (API HTTP)
- **Autenticación:** Cookie `HttpOnly; SameSite=Strict` (`nexushr_session`, `Secure` en producción) + cabecera CSRF `X-Requested-With: XMLHttpRequest` en mutaciones.
- `POST /api/auth/login` → `{ user }` + `Set-Cookie` (rate limit 10 req/15m).
- `GET /api/auth/me` → `{ user }`.
- `POST /api/auth/logout` → invalida sesión y limpia cookie.
- `GET /api/employees` / `GET /api/employees/search?q=` → JSON (parametrizado, límite 100).
- `GET /api/employees/:id` → `salary` visible solo para `admin` o el propio usuario.
- `GET/POST /api/announcements` → lectura autenticada, publicación solo `admin`.
- `GET/POST /api/leave-requests` → validación estricta de fechas y motivo.
- `GET /api/payroll/summary` / `POST /api/payroll/calculate` → parser aritmético determinista (`evaluateArithmetic`, sin `eval`).
- `GET /api/admin/users` (solo `admin`, sin `password`, `ssn`/`bank_account` enmascarados), `GET /api/admin/stats`, `GET /api/config` (solo metadatos no sensibles).

## Aprendizajes y Preferencias Consolidadas
- En Windows PowerShell, `npm.ps1` está bloqueado por ExecutionPolicy; usar `node` o `npm.cmd`.
- `better-sqlite3` precompilado (ABI 127) falla en Node 26 (ABI 147); `server.js` hace fallback transparente a `node:sqlite`.
- El servidor local debe ejecutarse fuera del sandbox (`BypassSandbox: true`) para ser accesible desde el navegador del usuario en `http://localhost:3000`.
- El usuario administrador local de pruebas se inyecta vía variables de entorno (`SEED_EXTRA_ADMIN_EMAIL`, `SEED_EXTRA_ADMIN_PASSWORD`, `SEED_EXTRA_ADMIN_NAME`) sin hardcodear secretos ni violar Zero-Leak.

## Siguiente Paso
- Mejoras opcionales P2: auto-hospedar fuentes Google Fonts en `public/fonts/` para eliminar `'unsafe-inline'` de `style-src`, configurar `DB_PATH` persistente para producción y retirar `better-sqlite3` a favor de `node:sqlite`.
