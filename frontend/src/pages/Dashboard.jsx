import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { ErrorBox, formatDate } from "../components";

export default function Dashboard() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState(null);
  const [aiEnabled, setAiEnabled] = useState(null);
  const [form, setForm] = useState({ project_name: "", language: "" });
  const [error, setError] = useState(null);

  useEffect(() => {
    api.projects().then(setProjects).catch(setError);
    api.health().then((h) => setAiEnabled(h.ai_enabled)).catch(() => {});
  }, []);

  const create = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      const p = await api.createProject({ project_name: form.project_name, language: form.language || null });
      navigate(`/projects/${p.project_id}`);
    } catch (err) {
      setError(err);
    }
  };

  return (
    <>
      <div className="page-head">
        <h1>Your projects</h1>
        {aiEnabled === false && (
          <span className="pill warn" title="Set LLM_API_KEY in backend/.env">AI review off: rule-based advice only</span>
        )}
        {aiEnabled && <span className="pill ok">AI review on</span>}
      </div>

      <form className="card row-form" onSubmit={create}>
        <input placeholder="New project name" value={form.project_name} required maxLength={150}
          onChange={(e) => setForm({ ...form, project_name: e.target.value })} />
        <select value={form.language} onChange={(e) => setForm({ ...form, language: e.target.value })}>
          <option value="">Language (optional)</option>
          <option>Python</option>
          <option>JavaScript</option>
          <option>TypeScript</option>
          <option>Java</option>
          <option>Mixed</option>
        </select>
        <button className="btn primary">Create project</button>
      </form>
      <ErrorBox error={error} />

      {projects === null ? (
        <p className="muted">Loading…</p>
      ) : projects.length === 0 ? (
        <div className="card empty">No projects yet. Create one above, then upload code to scan.</div>
      ) : (
        <div className="grid">
          {projects.map((p) => (
            <Link key={p.project_id} to={`/projects/${p.project_id}`} className="card project-card">
              <h3>{p.project_name}</h3>
              <p className="muted">{p.language || "Any language"}</p>
              <p className="muted small">Created {formatDate(p.created_at)}</p>
            </Link>
          ))}
        </div>
      )}
    </>
  );
}
