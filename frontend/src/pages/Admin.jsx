import { useEffect, useState } from "react";
import { api } from "../api";
import { ErrorBox, formatDate } from "../components";

export default function Admin() {
  const [users, setUsers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.adminUsers().then(setUsers).catch(setError);
    api.adminLogs().then(setLogs).catch(setError);
  }, []);

  const nameOf = Object.fromEntries(users.map((u) => [u.user_id, u.email]));

  return (
    <>
      <h1>Admin panel</h1>
      <ErrorBox error={error} />
      <section className="card">
        <h2>Users ({users.length})</h2>
        <table className="table">
          <thead><tr><th>#</th><th>Name</th><th>Email</th><th>Role</th><th>Joined</th></tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.user_id}>
                <td>{u.user_id}</td><td>{u.name}</td><td>{u.email}</td>
                <td><span className={`tag ${u.role === "admin" ? "tag-admin" : ""}`}>{u.role}</span></td>
                <td className="small">{formatDate(u.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="card">
        <h2>Audit log (latest 200)</h2>
        <table className="table">
          <thead><tr><th>Time</th><th>User</th><th>Action</th></tr></thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.log_id}>
                <td className="small">{formatDate(l.timestamp)}</td>
                <td>{nameOf[l.user_id] ?? l.user_id ?? "-"}</td>
                <td>{l.action}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}
