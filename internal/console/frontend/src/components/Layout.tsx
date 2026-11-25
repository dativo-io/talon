import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { getJSON, api, ApiError } from "../api/client";
import type { SearchResults, Tenants } from "../api/types";
import { useApi } from "../api/useApi";
import { scoped, useScope } from "../lib/scope";
import { applyTheme, loadTheme, type Theme } from "../lib/theme";
import { FleetAttention } from "./ui";
import type { Health } from "../api/types";

// Two groups: what the AI use cases are doing (Operate) and how this
// installation is set up and running (Installation).
const NAV = [
  { group: "Operate", items: [
    { to: "/overview", label: "Overview" },
    { to: "/use-cases", label: "AI Use Cases" },
    { to: "/approvals", label: "Approvals" },
    { to: "/sessions", label: "Sessions" },
    { to: "/costs", label: "Costs" },
  ] },
  { group: "Installation", items: [
    { to: "/configuration", label: "Configuration" },
    { to: "/system", label: "System" },
  ] },
];

export function Layout({ children, onLogout }: { children: ReactNode; onLogout: () => void }) {
  const [open, setOpen] = useState(false);
  const [theme, setTheme] = useState<Theme>(loadTheme());
  const { tenant } = useScope();
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);
  useEffect(() => applyTheme(theme), [theme]);
  return (
    <div className="app">
      <a className="skip-link" href="#main">Skip to content</a>
      <aside className={`sidebar${open ? " open" : ""}`} aria-label="Primary">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span>
            Talon
            <small>Operations Console</small>
          </span>
        </div>
        <nav className="nav" aria-label="Console sections">
          {NAV.map((g) => (
            <div key={g.group} className="nav-group" role="group" aria-labelledby={`nav-${g.group}`}>
              <div className="nav-group-label" id={`nav-${g.group}`}>{g.group}</div>
              {g.items.map((n) => (
                <NavLink key={n.to} to={scoped(n.to, tenant)} className={({ isActive }) => (isActive ? "active" : "")}>
                  {n.label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span>Read-only view of this installation.</span>
          <label className="row">
            Theme
            <select value={theme} onChange={(e) => setTheme(e.target.value as Theme)} aria-label="Theme">
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button type="button" className="menu-button" aria-expanded={open} aria-label="Open navigation" onClick={() => setOpen((o) => !o)}>
            Menu
          </button>
          <GlobalSearch tenant={tenant} />
          <span className="spacer" />
          <TenantScope />
          <button type="button" className="ghost" onClick={onLogout}>
            Log out
          </button>
        </header>
        <main id="main" className="content" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}

// TenantScope selects the tenant every scoped page and search uses. The list
// comes from /console/v1/tenants (configured and observed tenant identities;
// Talon's own installation events make no tenant, #593); a tenant named in
// the URL but not listed is kept and labelled. Selecting a
// tenant filters views; it is not authorization, and installation-wide facts
// (runtime readiness, System) are never filtered by it.
function TenantScope() {
  const { tenant, set } = useScope();
  const list = useApi<Tenants>(api("/tenants"));
  const known = list.data?.tenants ?? [];
  const listed = known.some((t) => t.tenant_id === tenant);
  return (
    <div className="row tenant-scope">
      <label className="small muted" htmlFor="tenant-select">Tenant scope</label>
      <select id="tenant-select" value={tenant} onChange={(e) => set("tenant", e.target.value)} aria-describedby="tenant-scope-note">
        <option value="">All tenants</option>
        {known.map((t) => (
          <option key={t.tenant_id} value={t.tenant_id}>
            {t.tenant_id}
            {t.configured ? ` · ${t.use_cases} use case${t.use_cases === 1 ? "" : "s"}` : " · observed only"}
          </option>
        ))}
        {tenant && !listed ? (
          <option value={tenant}>
            {tenant} · {tenant === list.data?.installation?.tenant_id ? "installation events, not a tenant" : "not seen in this installation"}
          </option>
        ) : null}
      </select>
      <span id="tenant-scope-note" className="visually-hidden">
        Filters AI use cases, sessions, costs and activity. Installation readiness is not filtered. Not an access control.
      </span>
      {list.data && list.data.availability.state === "partial" ? <span className="small muted" title={list.data.availability.error}>list partial</span> : null}
    </div>
  );
}

// GlobalSearch shows results only for the exact (query, tenant) pair they
// answer, like useApi: while a newer search is pending the dropdown says so
// instead of showing the previous query's or tenant's results, and an error
// replaces old results rather than sitting next to them.
function GlobalSearch({ tenant }: { tenant: string }) {
  const [q, setQ] = useState("");
  const [settled, setSettled] = useState<{ key: string; res: SearchResults | null; err: string | null } | null>(null);
  const [show, setShow] = useState(false);
  const nav = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  const term = q.trim();
  const key = term.length >= 2 ? JSON.stringify([term, tenant]) : null;
  useEffect(() => {
    if (key === null) return;
    const ctrl = new AbortController();
    const t = window.setTimeout(() => {
      getJSON<SearchResults>(api("/search"), { q: term, tenant }, ctrl.signal)
        .then((r) => {
          if (!ctrl.signal.aborted) setSettled({ key, res: r, err: null });
        })
        .catch((e: unknown) => {
          if (!ctrl.signal.aborted) setSettled({ key, res: null, err: e instanceof ApiError ? e.message : String(e) });
        });
    }, 200);
    return () => {
      ctrl.abort();
      window.clearTimeout(t);
    };
    // key captures term and tenant
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  useEffect(() => {
    const close = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setShow(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  const go = (to: string) => {
    setShow(false);
    setQ("");
    nav(to);
  };
  const current = key !== null && settled !== null && settled.key === key;
  const res = current ? settled.res : null;
  const err = current ? settled.err : null;
  const pending = key !== null && !current;
  const empty = res && res.use_cases.length + res.sessions.length + res.evidence.length === 0;
  return (
    <div className="search" ref={box} role="search">
      <label className="visually-hidden" htmlFor="global-search">Search use cases, session ids, evidence, correlation or operation ids</label>
      <input
        id="global-search"
        type="search"
        placeholder="Search use case, session, evidence, correlation or operation id"
        value={q}
        autoComplete="off"
        onFocus={() => setShow(true)}
        onChange={(e) => {
          setQ(e.target.value);
          setShow(true);
        }}
        onKeyDown={(e) => {
          if (e.key === "Escape") setShow(false);
        }}
      />
      {show && key !== null ? (
        <div className="search-results" role="listbox" aria-label="Search results" aria-busy={pending}>
          {pending ? <span className="none muted">Searching…</span> : null}
          {err ? <span className="none">Search unavailable: {err}</span> : null}
          {res ? <span className="none muted small">Tenant {res.meta.tenant_id ?? "default"}</span> : null}
          {res && res.use_cases.length > 0 ? <h3>AI use cases</h3> : null}
          {/* Attention, as the AI Use Cases list shows it (#575): the search answer carries fleet health,
              which says nothing about whether anything serves the use case, so "Healthy" is never shown. */}
          {res?.use_cases.map((u) => (
            <a key={`u${u.tenant_id}/${u.name}`} href="#" onClick={(e) => { e.preventDefault(); go(scoped(`/use-cases/${encodeURIComponent(u.name)}`, u.tenant_id)); }}>
              {u.name} <span className="muted small">{u.tenant_id}</span> <FleetAttention health={u.health as Health} why="" />
            </a>
          ))}
          {res && res.sessions.length > 0 ? <h3>Sessions</h3> : null}
          {res?.sessions.map((s) => (
            <a key={`s${s.session_id}`} href="#" onClick={(e) => { e.preventDefault(); go(scoped(`/sessions/${encodeURIComponent(s.session_id)}`, s.tenant_id)); }}>
              <code>{s.session_id}</code> <span className="muted small">{s.managed ? "managed" : "observed in evidence"} · {s.record_count} records</span>
            </a>
          ))}
          {res && res.evidence.length > 0 ? <h3>Evidence</h3> : null}
          {res?.evidence.map((ev) => (
            <a key={`e${ev.id}`} href="#" onClick={(e) => { e.preventDefault(); go(scoped(`/evidence/${encodeURIComponent(ev.id)}`, ev.tenant_id)); }}>
              <code>{ev.id}</code> <span className="muted small">{ev.agent_id} · {ev.invocation_type}{ev.primary_explanation_code ? ` · ${ev.primary_explanation_code}` : ""}</span>
            </a>
          ))}
          {empty ? <span className="none muted">No exact match in this tenant. Explanation-code search is not available.</span> : null}
        </div>
      ) : null}
    </div>
  );
}

export function PageHead({ title, lede, actions }: { title: string; lede?: ReactNode; actions?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} · Talon Console`;
  }, [title]);
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {lede ? <p className="lede">{lede}</p> : null}
      </div>
      {actions ? <div className="actions">{actions}</div> : null}
    </div>
  );
}

export function BackLink({ to, label }: { to: string; label: string }) {
  return (
    <Link to={to} className="small">
      ← {label}
    </Link>
  );
}
