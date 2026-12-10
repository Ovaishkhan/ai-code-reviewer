export const SEVERITIES = ["Critical", "High", "Medium", "Low"];

export function SeverityBadge({ severity }) {
  return <span className={`badge sev-${severity.toLowerCase()}`}>{severity}</span>;
}

export function StatusBadge({ status }) {
  return <span className={`badge status-${status}`}>{status}</span>;
}

export function ErrorBox({ error }) {
  if (!error) return null;
  return <div className="error-box">{String(error.message || error)}</div>;
}

export function RiskMeter({ score }) {
  const level = score >= 50 ? "high" : score >= 20 ? "medium" : score > 0 ? "low" : "none";
  return (
    <div className={`risk risk-${level}`}>
      <div className="risk-score">{score}<span>/100</span></div>
      <div className="risk-bar"><div style={{ width: `${score}%` }} /></div>
      <div className="risk-label">Risk score</div>
    </div>
  );
}

/** Source lines with line numbers; `highlight` is the line the issue is on. */
export function CodeBlock({ code, start = 1, highlight }) {
  const lines = (code ?? "").split("\n");
  return (
    <pre className="code">
      {lines.map((line, i) => {
        const n = start + i;
        return (
          <div key={i} className={n === highlight ? "code-line hl" : "code-line"}>
            {start !== null && <span className="ln">{n}</span>}
            <span>{line || " "}</span>
          </div>
        );
      })}
    </pre>
  );
}

export const formatDate = (iso) =>
  new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").toLocaleString();
