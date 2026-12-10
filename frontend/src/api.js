// Small wrapper around fetch that adds the login token and turns errors into messages.
const TOKEN_KEY = "acr_token";

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (t) => (t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY));

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

function errorMessage(body, status) {
  const detail = body?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length) {
    // FastAPI validation errors: [{loc: [..., "field"], msg: "..."}]
    return detail.map((d) => `${d.loc?.[d.loc.length - 1] ?? "field"}: ${d.msg}`).join("; ");
  }
  return `Request failed (${status})`;
}

async function request(path, { method = "GET", body, form, raw } = {}) {
  const headers = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  const res = await fetch(`/api${path}`, { method, headers, body: payload });
  if (res.status === 401 && token) {
    setToken(null);
    window.dispatchEvent(new Event("auth:logout"));
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new ApiError(errorMessage(data, res.status), res.status);
  }
  if (raw) return res;
  return res.status === 204 ? null : res.json();
}

export const api = {
  register: (name, email, password) => request("/auth/register", { method: "POST", body: { name, email, password } }),
  login: (email, password) => request("/auth/login", { method: "POST", body: { email, password } }),
  me: () => request("/auth/me"),
  health: () => request("/health"),

  projects: () => request("/projects"),
  createProject: (data) => request("/projects", { method: "POST", body: data }),
  project: (id) => request(`/projects/${id}`),
  deleteProject: (id) => request(`/projects/${id}`, { method: "DELETE" }),
  history: (id) => request(`/projects/${id}/history`),
  upload: (id, files) => {
    const form = new FormData();
    for (const f of files) form.append("files", f);
    return request(`/projects/${id}/submissions`, { method: "POST", form });
  },

  report: (id) => request(`/reports/${id}`),
  reportStatus: (id) => request(`/reports/${id}/status`),
  downloadPdf: async (id) => {
    const res = await request(`/reports/${id}/pdf`, { raw: true });
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-report-${id}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  },

  adminUsers: () => request("/admin/users"),
  adminLogs: () => request("/admin/audit-logs"),
};
