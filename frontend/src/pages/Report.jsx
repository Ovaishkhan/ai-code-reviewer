import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { CodeBlock, ErrorBox, RiskMeter, SEVERITIES, SeverityBadge, StatusBadge, formatDate } from "../components";

const CATEGORY_LABEL = { security: "Security", bug: "Bug", quality: "Code quality" };

function Finding({ v, open, onToggle }) {
  const s = v.suggestion;
  return (
    <div className={`finding ${open ? "open" : ""}`}>
      <button className="finding-head" onClick={onToggle}>
        <SeverityBadge severity={v.severity} />
        <span className="finding-title">{v.type}</span>
        <span className="tag">{CATEGORY_LABEL[v.category] ?? v.category}</span>
        <span className="finding-loc">{v.file_name}:{v.line_no}</span>
        <span className="chev">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="finding-body">
          <p>{v.description}</p>
          <p className="muted small">
            Found by {v.detected_by === "ai" ? "AI review" : v.detected_by}
            {v.rule_id && v.rule_id !== "AI" ? ` · rule ${v.rule_id}` : ""}
            {v.cwe ? ` · ${v.cwe}` : ""}
          </p>
          <CodeBlock code={v.code_snippet} start={v.snippet_start} highlight={v.line_no} />
          {s && (
            <div className={`suggestion ${s.source}`}>
              <div className="suggestion-head">
                {s.source === "ai" ? "🤖 AI explanation" : "💡 How to fix"}
                {s.confidence != null && <span className="muted small"> · confidence {Math.round(s.confidence * 100)}%</span>}
              </div>
              <p>{s.explanation}</p>
              {s.fixed_code && (
                <>
                  <div className="suggestion-head">Suggested fix</div>
                  <CodeBlock code={s.fixed_code} start={null} />
                </>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function Report() {
  const { id } = useParams();
  const [report, setReport] = useState(null);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState("All");
  const [open, setOpen] = useState(() => new Set());
  const [downloading, setDownloading] = useState(false);

  // Poll the status every 2 seconds until the background scan is finished.
  useEffect(() => {
    let timer;
    let cancelled = false;
    const tick = async () => {
      try {
        const st = await api.reportStatus(id);
        if (cancelled) return;
        setStatus(st);
        if (st.status === "pending" || st.status === "running") {
          timer = setTimeout(tick, 2000);
        } else {
          const full = await api.report(id);
          if (!cancelled) {
            setReport(full);
            // Open the most serious findings by default.
            setOpen(new Set(full.vulnerabilities.slice(0, 3).map((v) => v.vuln_id)));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err);
      }
    };
    tick();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [id]);

  const shown = useMemo(() => {
    if (!report) return [];
    if (filter === "All") return report.vulnerabilities;
    if (SEVERITIES.includes(filter)) return report.vulnerabilities.filter((v) => v.severity === filter);
    return report.vulnerabilities.filter((v) => v.category === filter);
  }, [report, filter]);

  const toggle = (vid) => {
    const next = new Set(open);
    next.has(vid) ? next.delete(vid) : next.add(vid);
    setOpen(next);
  };

  const download = async () => {
    setDownloading(true);
    try { await api.downloadPdf(id); } catch (err) { setError(err); } finally { setDownloading(false); }
  };

  if (error) return <ErrorBox error={error} />;
  if (!report) {
    return (
      <div className="card center scanning">
        <div className="spinner" />
        <h2>Scanning your code…</h2>
        <p className="muted">
          {status?.status === "running" ? "Running security checks and AI review." : "Waiting to start."} This can take up to a minute.
        </p>
      </div>
    );
  }

  const categories = [...new Set(report.vulnerabilities.map((v) => v.category))];

  return (
    <>
      <p className="crumbs">
        <Link to="/">Dashboard</Link> / <Link to={`/projects/${report.project_id}`}>{report.project_name}</Link> / Report #{report.report_id}
      </p>
      <div className="page-head">
        <h1>Audit report #{report.report_id}</h1>
        {report.status === "completed" && (
          <button className="btn primary" onClick={download} disabled={downloading}>
            {downloading ? "Preparing…" : "⬇ Download PDF"}
          </button>
        )}
      </div>

      {report.status === "failed" && <div className="error-box">The scan failed: {report.error}</div>}

      <section className="summary">
        <RiskMeter score={report.risk_score} />
        {SEVERITIES.map((s) => (
          <button key={s} className={`stat sev-${s.toLowerCase()} ${filter === s ? "selected" : ""}`}
            onClick={() => setFilter(filter === s ? "All" : s)}>
            <div className="stat-num">{report.severity_counts[s] ?? 0}</div>
            <div className="stat-label">{s}</div>
          </button>
        ))}
        <div className="meta">
          <div><b>Upload:</b> {report.file_name} ({report.file_count} file{report.file_count === 1 ? "" : "s"})</div>
          <div><b>Scanned:</b> {formatDate(report.generated_on)}</div>
          <div><b>Status:</b> <StatusBadge status={report.status} /></div>
          <div><b>AI review:</b> {report.ai_used ? "used" : "not available (rule-based advice)"}</div>
        </div>
      </section>

      {report.vulnerabilities.length > 0 ? (
        <>
          <div className="filters">
            {["All", ...SEVERITIES, ...categories].map((f) => (
              <button key={f} className={`chip ${filter === f ? "active" : ""}`} onClick={() => setFilter(f)}>
                {CATEGORY_LABEL[f] ?? f}
              </button>
            ))}
            <span className="muted small">{shown.length} of {report.total_issues} shown</span>
          </div>
          <div className="findings">
            {shown.map((v) => (
              <Finding key={v.vuln_id} v={v} open={open.has(v.vuln_id)} onToggle={() => toggle(v.vuln_id)} />
            ))}
          </div>
        </>
      ) : (
        report.status === "completed" && <div className="card empty">🎉 No issues found in this upload.</div>
      )}
    </>
  );
}
