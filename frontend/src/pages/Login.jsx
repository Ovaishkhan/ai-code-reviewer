import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBox } from "../components";

export default function Login() {
  const { signIn } = useAuth();
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = mode === "login"
        ? await api.login(form.email, form.password)
        : await api.register(form.name, form.email, form.password);
      signIn(res);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-page">
      <section className="hero">
        <h1>Find bugs and security holes before they ship.</h1>
        <p>
          Upload your Python, JavaScript or Java code. The auditor scans it for vulnerabilities such as
          SQL injection and XSS, explains every problem with AI, suggests fixed code, and gives you a
          downloadable audit report.
        </p>
        <ul className="hero-list">
          <li>🔍 Static security analysis</li>
          <li>🤖 AI explanations and fixes</li>
          <li>🚦 Severity levels: Critical → Low</li>
          <li>📄 PDF audit reports and history</li>
        </ul>
      </section>

      <form className="card auth-card" onSubmit={submit}>
        <div className="tabs">
          <button type="button" className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>Log in</button>
          <button type="button" className={mode === "register" ? "active" : ""} onClick={() => setMode("register")}>Register</button>
        </div>
        {mode === "register" && (
          <label>Name<input value={form.name} onChange={set("name")} required maxLength={100} /></label>
        )}
        <label>Email<input type="email" value={form.email} onChange={set("email")} required autoComplete="email" /></label>
        <label>
          Password
          <input type="password" value={form.password} onChange={set("password")} required
            minLength={mode === "register" ? 8 : undefined} maxLength={72}
            autoComplete={mode === "login" ? "current-password" : "new-password"} />
        </label>
        {mode === "register" && <p className="hint">At least 8 characters.</p>}
        <ErrorBox error={error} />
        <button className="btn primary full" disabled={busy}>
          {busy ? "Please wait…" : mode === "login" ? "Log in" : "Create account"}
        </button>
      </form>
    </div>
  );
}
