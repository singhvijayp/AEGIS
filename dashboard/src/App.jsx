import { useEffect, useState } from "react";
import { AuthError, loadAll } from "./api.js";
import Incidents from "./Incidents.jsx";
import Overview from "./Overview.jsx";

const KEY = "aegis-admin-token";

// sessionStorage can be unavailable; the dashboard still works without it.
function saved() {
  try {
    return sessionStorage.getItem(KEY) || "";
  } catch {
    return "";
  }
}

function remember(token) {
  try {
    if (token) sessionStorage.setItem(KEY, token);
    else sessionStorage.removeItem(KEY);
  } catch {
    /* kept in memory only */
  }
}

function Login({ onSubmit, error }) {
  const [value, setValue] = useState("");
  return (
    <form
      className="login"
      onSubmit={(event) => {
        event.preventDefault();
        if (value.trim()) onSubmit(value.trim());
      }}
    >
      <h1>AEGIS</h1>
      <label htmlFor="token">Admin token</label>
      <input
        id="token"
        type="password"
        value={value}
        onChange={(event) => setValue(event.target.value)}
        autoFocus
      />
      {error && <p className="error">{error}</p>}
      <button type="submit">Sign in</button>
    </form>
  );
}

export default function App() {
  const [token, setToken] = useState(saved);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [page, setPage] = useState("Overview");

  function signOut(message = "") {
    remember("");
    setToken("");
    setData(null);
    setPage("Overview");
    setError(message);
  }

  useEffect(() => {
    if (!token) return undefined;
    let active = true;
    let timer;
    async function refresh() {
      try {
        const fresh = await loadAll(token);
        if (!active) return;
        setData(fresh);
        setError("");
        remember(token);
      } catch (problem) {
        if (!active) return;
        if (problem instanceof AuthError) return signOut(problem.message);
        setError("Cannot reach the server. Retrying.");
      }
      timer = setTimeout(refresh, 5000);
    }
    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [token]);

  if (!token) return <Login onSubmit={setToken} error={error} />;

  return (
    <div className="layout">
      <nav>
        <strong>AEGIS</strong>
        {["Overview", "Incidents"].map((name) => (
          <button
            key={name}
            className={page === name ? "active" : ""}
            onClick={() => setPage(name)}
          >
            {name}
          </button>
        ))}
        <button className="out" onClick={() => signOut()}>
          Sign out
        </button>
      </nav>
      <main>
        <h1>{page}</h1>
        {error && <p className="error">{error}</p>}
        {!data && !error && <p className="muted">Loading…</p>}
        {data && page === "Overview" && <Overview data={data} />}
        {data && page === "Incidents" && <Incidents data={data} />}
      </main>
    </div>
  );
}
