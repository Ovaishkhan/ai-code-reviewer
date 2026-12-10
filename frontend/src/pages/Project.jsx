import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { ErrorBox, SEVERITIES, SeverityBadge, StatusBadge, formatDate } from "../components";

const ACCEPT = ".py,.js,.jsx,.ts,.tsx,.java,.zip";

export default function Project() {
  const { id } = useParams();
  const navigate = useNavigate();
  const inputRef = useRef(null);
  const [project, setProject] = useState(null);
  const [history, setHistory] = useState([]);
  const [files, setFiles] = useState([]);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.project(id).then(setProject).catch(setError);
    api.history(id).then(setHistory).catch(setError);
  }, [id]);

  const pick = (list) => {
    setError(null);
    setFiles(Array.from(list));
  };

  const scan = async () => {
    setBusy(true);
    setError(null);
    try {
      const report = await api.upload(id, files);
      navigate(`/reports/${report.report_id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!confirm(`Delete project "${project.project_name}" and all its reports?`)) return;
    try {
      await api.deleteProject(id);
      navigate("/");
    } catch (err) {
      setError(err);
    }
  };

  if (!project) return error ? <ErrorBox error={error} /> : <p className="muted">Loading…</p>;

  return (
    <>
      <p className="crumbs"><Link to="/">Dashboard</Link> / {project.project_name}</p>
      <div className="page-head">
        <h1>{project.project_name}</h1>
        <button className="btn ghost small danger" onClick={remove}>Delete project</button>
      </div>

      <section className="card">
        <h2>Upload code to scan</h2>
        <div
          className={`dropzone ${dragging ? "drag" : ""}`}
          onClick={() => inputRef.current.click()}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => { e.preventDefault(); setDragging(false); pick(e.dataTransfer.files); }}
        >
          <input ref={inputRef} type="file" multiple accept={ACCEPT} hidden onChange={(e) => pick(e.target.files)} />
          <div className="dz-icon">📁</div>
          <p><b>Click to choose files</b> or drag them here</p>
          <p className="muted small">.py, .js, .ts, .java, or a .zip of your project (max 5 MB)</p>
        </div>
        {files.length > 0 && (
          <div className="selected">
            <span>{files.length === 1 ? files[0].name : `${files.length} files selected`}</span>
            <button className="btn primary" onClick={scan} disabled={busy}>{busy ? "Uploading…" : "Start scan"}</button>
          </div>
        )}
        <ErrorBox error={error} />
      </section>

      <section className="card">
        <h2>Review history</h2>
        {history.length === 0 ? (
          <p className="muted">No scans yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr><th>#</th><th>Upload</th><th>Date</th><th>Status</th><th>Issues</th><th>Risk</th><th></th></tr>
            </thead>
            <tbody>
              {history.map((h) => (
                <tr key={h.report_id}>
                  <td>{h.report_id}</td>
                  <td>{h.file_name} <span className="muted small">({h.file_count} file{h.file_count === 1 ? "" : "s"})</span></td>
                  <td className="small">{formatDate(h.generated_on)}</td>
                  <td><StatusBadge status={h.status} /></td>
                  <td>
                    <div className="sev-counts">
                      {SEVERITIES.filter((s) => h.severity_counts[s]).map((s) => (
                        <span key={s}><SeverityBadge severity={s} /> {h.severity_counts[s]}</span>
                      ))}
                      {h.status === "completed" && h.total_issues === 0 && <span className="muted">None 🎉</span>}
                    </div>
                  </td>
                  <td>{h.risk_score}</td>
                  <td><Link to={`/reports/${h.report_id}`}>View</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
