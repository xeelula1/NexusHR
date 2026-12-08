# NexusHR

Plataforma web de gestión de Recursos Humanos (RRHH) construida con **Node.js**, **Express** y **SQLite**, endurecida bajo buenas prácticas de seguridad OWASP.

## Características principales

- **Autenticación y sesiones seguras:** Hashing de contraseñas con `crypto.scrypt` asíncrono versionado + `timingSafeEqual`, mitigación de *timing attacks* en login, cookies `HttpOnly; SameSite=Strict` (`Secure` en producción) y protección CSRF (`Origin`/`Referer` + `X-Requested-With`).
- **Control de acceso (RBAC / anti-IDOR / anti-BOLA):**
  - Roles `admin`, `manager` y `employee`.
  - Aislamiento de salarios en `GET /api/employees/:id` (solo `admin` o el propio usuario).
  - Aislamiento por departamento para `manager` en `GET /api/leave-requests`.
  - Enmascaramiento de PII (`ssn` y `bank_account`) y exclusión de hashes de contraseña en `/api/admin/users`.
- **Módulos incluidos:**
  - Resumen ejecutivo y métricas de RRHH.
  - Directorio y búsqueda de empleados (consultas SQL parametrizadas con escape de comodines `LIKE`).
  - Comunicados internos (publicación restringida a `admin`).
  - Gestión y solicitud de ausencias con validación estricta de fechas calendario ISO (`YYYY-MM-DD`).
  - Nóminas y calculadora salarial con **parser aritmético determinista** (sin `eval` ni `new Function`).
  - Panel de administración y configuración no sensible.
- **Defensa en profundidad:** CSP estricta (`script-src 'self'`, `object-src 'none'`), CORS por lista blanca, rate limiting por IP y por cuenta, `Cache-Control: no-store` en `/api/*`, renderizado DOM seguro sin `innerHTML` y registro estructurado de eventos de seguridad.

## Requisitos

- **Node.js 20.12+** (recomendado **Node.js 22.5+ / 26+**, con soporte nativo `node:sqlite` como fallback automático de `better-sqlite3`).

## Instalación y ejecución local

1. Clona el repositorio e instala dependencias:

```bash
git clone https://github.com/xeelula1/NexusHR.git
cd NexusHR
npm install
```

2. Crea tu archivo `.env` a partir de `.env.example` (nunca subas `.env` a Git):

```bash
cp .env.example .env
```

3. Configura en `.env` los valores para desarrollo local (por ejemplo `ENABLE_DEMO_SEED=true` y tus contraseñas locales `SEED_ADMIN_PASSWORD` / `SEED_DEFAULT_PASSWORD`, o crea un administrador local temporal con `SEED_EXTRA_ADMIN_EMAIL` y `SEED_EXTRA_ADMIN_PASSWORD`).

4. Inicia el servidor:

```bash
node server.js
```

Por defecto la aplicación escucha en `http://127.0.0.1:3000` (también accesible en `http://localhost:3000`).

> **Nota para PowerShell en Windows:** si `npm.ps1` está restringido por `ExecutionPolicy`, usa `npm.cmd install` y `node server.js`.

## Pruebas de seguridad y regresión

El proyecto incluye una suite automatizada con el runner nativo de Node (`node:test`) que valida mitigaciones contra SQLi, XSS, RCE, IDOR, BOLA, CSRF, rate limiting y cabeceras HTTP:

```bash
node --test tests/security.test.js
```

## Estructura del proyecto

```text
NexusHR/
├── .env.example           # Plantilla de variables de entorno (sin secretos)
├── .gitignore             # Excluye node_modules, .env, llaves y bases de datos
├── package.json
├── server.js              # API Express, seguridad, SQLite y parser aritmético
├── public/
│   ├── index.html         # Pantalla de inicio de sesión
│   ├── login.js           # Lógica de login sin scripts inline
│   ├── dashboard.html     # Panel principal de RRHH
│   ├── app.js             # Lógica del panel con renderizado DOM seguro
│   └── style.css          # Estilos
└── tests/
    └── security.test.js   # Pruebas automatizadas de seguridad
```

## Despliegue en producción

Antes de desplegar en producción:
- Define `NODE_ENV=production` (activa `Secure` en cookies `__Host-nexushr_session`, HSTS y desactiva el sembrado de datos demo).
- Define `ALLOWED_ORIGINS` con tus orígenes `https://` exactos.
- Configura `TRUST_PROXY_HOPS` si despliegas detrás de un proxy inverso TLS (Nginx, Caddy, ALB) y sustituye SQLite `:memory:` por una base de datos persistente.
