/* ── State ──────────────────────────────────────────────────────────────── */
let currentUser = null;

/* ── API helper (HttpOnly cookie + CSRF header) ─────────────────────────── */
async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "XMLHttpRequest",
      ...(options.headers || {}),
    },
  });
  if (res.status === 401) {
    window.location.href = "/index.html";
    return null;
  }
  return res.json();
}

/* ── Safe DOM helpers ───────────────────────────────────────────────────── */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  if (props.className) node.className = props.className;
  if (props.style) node.setAttribute("style", props.style);
  if (props.dataset) {
    for (const [k, v] of Object.entries(props.dataset)) {
      node.dataset[k] = String(v);
    }
  }
  for (const child of children) {
    if (child == null) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

const ALLOWED_ROLES = new Set(["admin", "manager", "employee"]);
const ALLOWED_STATUSES = new Set(["pending", "approved", "rejected"]);

function safeBadgeClass(prefix, value, allowedSet) {
  const safeVal = allowedSet.has(value) ? value : "default";
  return `badge ${prefix}-${safeVal}`;
}

/* ── Navigation ─────────────────────────────────────────────────────────── */
const sections = {
  overview: "Resumen",
  employees: "Empleados",
  announcements: "Comunicados",
  leave: "Ausencias",
  payroll: "Nóminas",
  admin: "Administración",
};

document.querySelectorAll(".nav-item[data-section]").forEach((btn) => {
  btn.addEventListener("click", () => navigateTo(btn.dataset.section));
});

function navigateTo(name) {
  document
    .querySelectorAll(".nav-item")
    .forEach((b) => b.classList.remove("active"));
  document
    .querySelector(`.nav-item[data-section="${name}"]`)
    ?.classList.add("active");
  document
    .querySelectorAll(".section")
    .forEach((s) => s.classList.remove("active"));
  document.getElementById(`sec-${name}`)?.classList.add("active");
  document.getElementById("topbarTitle").textContent = sections[name] || name;
  if (name === "admin") loadAdmin();
  if (name === "leave") loadLeave();
  if (name === "payroll") loadPayroll();
  if (name === "announcements") loadAnnouncementsFull();
}

/* ── Overview ───────────────────────────────────────────────────────────── */
function buildAnnouncementNode(a, { fullDate = false } = {}) {
  const metaChildren = [];
  if (a.pinned) {
    metaChildren.push(el("span", { className: "pinned-dot" }));
    if (fullDate) {
      metaChildren.push(
        el(
          "span",
          { style: "color:var(--primary);font-weight:600" },
          "Fijado",
        ),
        el("span", {}, "·"),
      );
    }
  }
  const dateFmt = fullDate
    ? new Date(a.created_at).toLocaleDateString("es-ES", {
        day: "numeric",
        month: "long",
        year: "numeric",
      })
    : new Date(a.created_at).toLocaleDateString("es-ES");

  metaChildren.push(
    el("span", {}, a.author_name || ""),
    el("span", {}, "·"),
    el("span", {}, dateFmt),
  );

  return el(
    "div",
    { className: "announcement-item" },
    el("div", { className: "announcement-meta" }, ...metaChildren),
    el("div", { className: "announcement-title" }, a.title || ""),
    el("div", { className: "announcement-body" }, a.body || ""),
  );
}

async function loadOverview() {
  const [announcements, leaveRequests] = await Promise.all([
    api("/api/announcements"),
    api("/api/leave-requests"),
  ]);
  if (!announcements || !leaveRequests) return;

  if (currentUser.role === "admin") {
    const stats = await api("/api/admin/stats");
    if (stats) {
      document.getElementById("statEmployees").textContent =
        stats.totalEmployees;
      document.getElementById("statSalary").textContent =
        "€" + Number(stats.avgSalary).toLocaleString("es-ES");
      document.getElementById("statLeave").textContent = stats.pendingLeave;
      document.getElementById("statDepts").textContent =
        stats.byDepartment.length;
    }
  } else {
    document.getElementById("statsGrid").style.display = "none";
  }

  const annContainer = document.getElementById("announcementsPreview");
  annContainer.replaceChildren(
    ...announcements.slice(0, 3).map((a) => buildAnnouncementNode(a)),
  );

  const leaveEl = document.getElementById("leavePreview");
  const pending = leaveRequests
    .filter((r) => r.status === "pending")
    .slice(0, 4);
  if (!pending.length) {
    leaveEl.replaceChildren(
      el(
        "p",
        { style: "color:var(--text-2);font-size:.875rem" },
        "No hay solicitudes pendientes.",
      ),
    );
    return;
  }

  const tbody = el(
    "tbody",
    {},
    ...pending.map((r) =>
      el(
        "tr",
        {},
        el("td", {}, r.employee_name || currentUser.name),
        el(
          "td",
          { style: "font-size:.82rem" },
          `${r.start_date} → ${r.end_date}`,
        ),
        el(
          "td",
          {},
          el(
            "span",
            { className: safeBadgeClass("badge", r.status, ALLOWED_STATUSES) },
            r.status,
          ),
        ),
      ),
    ),
  );

  const table = el(
    "div",
    { className: "table-wrap" },
    el(
      "table",
      {},
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", {}, "Empleado"),
          el("th", {}, "Período"),
          el("th", {}, "Estado"),
        ),
      ),
      tbody,
    ),
  );
  leaveEl.replaceChildren(table);
}

/* ── Employee search ────────────────────────────────────────────────────── */
document.getElementById("empSearch").addEventListener("keydown", (e) => {
  if (e.key === "Enter") runEmpSearch();
});

document.getElementById("empSearchBtn")?.addEventListener("click", runEmpSearch);

document.getElementById("globalSearch").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    navigateTo("employees");
    document.getElementById("empSearch").value = e.target.value;
    runEmpSearch();
  }
});

async function runEmpSearch() {
  const q = document.getElementById("empSearch").value.trim();
  const resultsEl = document.getElementById("empSearchResults");
  const tableEl = document.getElementById("empTable");

  resultsEl.style.display = "";
  tableEl.style.display = "none";

  const results = await api(
    `/api/employees/search?q=${encodeURIComponent(q)}`,
  );
  if (!Array.isArray(results)) return;

  const meta = el(
    "p",
    { className: "results-meta" },
    `${results.length} resultado(s) para: `,
    el("em", {}, q || "todos"),
  );

  const listNode = el("div", { className: "results-list" });
  if (!results.length) {
    listNode.appendChild(el("p", { className: "no-results" }, "Sin resultados"));
  } else {
    for (const emp of results) {
      const avatarChar = (emp.name || "?").charAt(0).toUpperCase();
      listNode.appendChild(
        el(
          "div",
          { className: "result-row", dataset: { id: emp.id } },
          el("div", { className: "result-avatar" }, avatarChar),
          el(
            "div",
            { className: "result-info" },
            el("strong", {}, emp.name || ""),
            el("span", {}, emp.email || ""),
          ),
          el(
            "span",
            { className: safeBadgeClass("badge", emp.role, ALLOWED_ROLES) },
            emp.role || "",
          ),
          el("span", { className: "dept-tag" }, emp.department || ""),
        ),
      );
    }
  }

  resultsEl.replaceChildren(
    el(
      "div",
      { className: "card-body" },
      el("div", { className: "search-results-container" }, meta, listNode),
    ),
  );
}

/* ── Announcements full ─────────────────────────────────────────────────── */
async function loadAnnouncementsFull() {
  const data = await api("/api/announcements");
  if (!Array.isArray(data)) return;
  document
    .getElementById("announcementsFull")
    .replaceChildren(
      ...data.map((a) => buildAnnouncementNode(a, { fullDate: true })),
    );
}

/* ── Leave ──────────────────────────────────────────────────────────────── */
async function loadLeave() {
  const data = await api("/api/leave-requests");
  if (!Array.isArray(data)) return;
  document.getElementById("leaveTableBody").replaceChildren(
    ...data.map((r) =>
      el(
        "tr",
        {},
        el("td", {}, r.employee_name || currentUser.name),
        el(
          "td",
          { style: "font-size:.82rem" },
          `${r.start_date} → ${r.end_date}`,
        ),
        el(
          "td",
          {},
          el(
            "span",
            { className: safeBadgeClass("badge", r.status, ALLOWED_STATUSES) },
            r.status,
          ),
        ),
      ),
    ),
  );
}

document.getElementById("leaveForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = document.getElementById("leaveMsg");
  const data = await api("/api/leave-requests", {
    method: "POST",
    body: JSON.stringify({
      start_date: document.getElementById("leaveStart").value,
      end_date: document.getElementById("leaveEnd").value,
      reason: document.getElementById("leaveReason").value,
    }),
  });
  if (!data) return;

  if (data.id) {
    msgEl.replaceChildren(
      el(
        "div",
        { className: "alert alert-success" },
        "Solicitud enviada correctamente.",
      ),
    );
    e.target.reset();
    loadLeave();
  } else {
    msgEl.replaceChildren(
      el(
        "div",
        { className: "alert alert-error" },
        data.error || "No se pudo enviar la solicitud.",
      ),
    );
  }
});

/* ── Payroll ────────────────────────────────────────────────────────────── */
async function loadPayroll() {
  const data = await api("/api/payroll/summary");
  if (!Array.isArray(data)) return;
  document.getElementById("payrollTableBody").replaceChildren(
    ...data.map((e) =>
      el(
        "tr",
        {},
        el("td", {}, e.name || ""),
        el("td", {}, e.department || ""),
        el(
          "td",
          { style: "font-family:'JetBrains Mono',monospace;font-size:.875rem" },
          `€${Number(e.salary).toLocaleString("es-ES")}`,
        ),
      ),
    ),
  );
}

async function runCalc() {
  const formula = document.getElementById("calcFormula").value.trim();
  if (!formula) return;

  document.getElementById("calcExpr").textContent = formula;
  document.getElementById("calcResult").textContent = "";
  document.getElementById("calcError").textContent = "";
  document.getElementById("calcError").classList.add("hidden");

  const data = await api("/api/payroll/calculate", {
    method: "POST",
    body: JSON.stringify({ formula }),
  });
  if (!data) return;

  if (data.result !== undefined) {
    document.getElementById("calcResult").textContent =
      typeof data.result === "number"
        ? "€ " +
          data.result.toLocaleString("es-ES", { minimumFractionDigits: 2 })
        : String(data.result);
  } else {
    document.getElementById("calcError").textContent =
      data.error || "Fórmula no válida.";
    document.getElementById("calcError").classList.remove("hidden");
  }
}

document.getElementById("calcRunBtn")?.addEventListener("click", runCalc);

document.querySelectorAll(".preset-btn[data-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("calcFormula").value = btn.dataset.preset;
  });
});

document.getElementById("calcFormula").addEventListener("keydown", (e) => {
  if (e.key === "Enter") runCalc();
});

/* ── Admin ──────────────────────────────────────────────────────────────── */
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document
      .querySelectorAll(".tab-btn")
      .forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-users").style.display =
      btn.dataset.tab === "users" ? "" : "none";
    document.getElementById("tab-config").style.display =
      btn.dataset.tab === "config" ? "" : "none";
  });
});

async function loadAdmin() {
  if (!currentUser || currentUser.role !== "admin") return;

  const users = await api("/api/admin/users");
  if (Array.isArray(users)) {
    document.getElementById("adminUsersBody").replaceChildren(
      ...users.map((u) =>
        el(
          "tr",
          {},
          el(
            "td",
            { style: "font-family:'JetBrains Mono',monospace;font-size:.8rem" },
            u.id,
          ),
          el("td", {}, u.name || ""),
          el("td", {}, u.email || ""),
          el(
            "td",
            {},
            el(
              "span",
              { className: safeBadgeClass("badge", u.role, ALLOWED_ROLES) },
              u.role || "",
            ),
          ),
          el("td", {}, u.department || ""),
          el(
            "td",
            {
              style: "font-family:'JetBrains Mono',monospace;font-size:.85rem",
            },
            `€${Number(u.salary).toLocaleString("es-ES")}`,
          ),
          el(
            "td",
            {
              style: "font-family:'JetBrains Mono',monospace;font-size:.78rem",
            },
            u.ssn || "—",
          ),
          el(
            "td",
            {
              style: "font-family:'JetBrains Mono',monospace;font-size:.75rem",
            },
            u.bank_account || "—",
          ),
        ),
      ),
    );
  }

  const config = await api("/api/config");
  if (config) {
    document.getElementById("configDisplay").textContent = JSON.stringify(
      config,
      null,
      2,
    );
  }
}

/* ── Logout ─────────────────────────────────────────────────────────────── */
document.getElementById("logoutBtn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" }).catch(() => {});
  window.location.href = "/index.html";
});

/* ── Boot (verifica sesión mediante cookie HttpOnly) ────────────────────── */
async function boot() {
  const me = await api("/api/auth/me");
  if (!me || !me.user) {
    window.location.href = "/index.html";
    return;
  }
  currentUser = me.user;

  document.getElementById("sidebarName").textContent = currentUser.name;
  document.getElementById("sidebarRole").textContent = currentUser.role;
  document.getElementById("sidebarAvatar").textContent = currentUser.name
    .charAt(0)
    .toUpperCase();
  document.getElementById("welcomeMsg").textContent =
    `Hola, ${currentUser.name.split(" ")[0]} 👋`;
  document.getElementById("topbarDate").textContent =
    new Date().toLocaleDateString("es-ES", {
      weekday: "long",
      year: "numeric",
      month: "long",
      day: "numeric",
    });

  if (currentUser.role === "admin") {
    document.getElementById("adminSection").style.display = "";
    document.getElementById("adminNav").style.display = "";
  }

  loadOverview();
}

boot();
