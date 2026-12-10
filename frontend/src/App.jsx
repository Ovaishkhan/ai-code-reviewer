import { Link, Navigate, NavLink, Route, Routes, useNavigate } from "react-router-dom";
import { useAuth } from "./auth";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Project from "./pages/Project";
import Report from "./pages/Report";
import Admin from "./pages/Admin";

function RequireAuth({ children, admin = false }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="center muted">Loading…</div>;
  if (!user) return <Navigate to="/login" replace />;
  if (admin && user.role !== "admin") return <div className="card error-box">Access denied: admins only.</div>;
  return children;
}

function NavBar() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  return (
    <header className="nav">
      <Link to="/" className="brand">
        <span className="logo">🛡️</span> AI Code Reviewer <span className="brand-sub">&amp; Security Auditor</span>
      </Link>
      {user && (
        <nav>
          <NavLink to="/" end>Dashboard</NavLink>
          {user.role === "admin" && <NavLink to="/admin">Admin</NavLink>}
          <span className="nav-user" title={user.email}>{user.name}</span>
          <button className="btn ghost small" onClick={() => { signOut(); navigate("/login"); }}>Log out</button>
        </nav>
      )}
    </header>
  );
}

export default function App() {
  const { user } = useAuth();
  return (
    <>
      <NavBar />
      <main className="container">
        <Routes>
          <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login />} />
          <Route path="/" element={<RequireAuth><Dashboard /></RequireAuth>} />
          <Route path="/projects/:id" element={<RequireAuth><Project /></RequireAuth>} />
          <Route path="/reports/:id" element={<RequireAuth><Report /></RequireAuth>} />
          <Route path="/admin" element={<RequireAuth admin><Admin /></RequireAuth>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </>
  );
}
