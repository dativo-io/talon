import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Health, UseCases as UseCasesDTO, Meta } from "../api/types";
import { PageHead } from "../components/Layout";
import { AvailabilityNotice, Badge, CurrencyAmount, EmptyState, ErrorState, FleetAttention, Loading, SourceFreshness, UseCaseStatusBadge } from "../components/ui";
import { isMeasurement } from "../lib/availability";
import { goDuration, integer, money, relative, utc } from "../lib/format";
import { scoped, useScope } from "../lib/scope";
import { rowSpend } from "../lib/costs";
import { statusFor } from "../lib/status";
import { UseCaseApprovalsCell } from "../components/Approvals";

type Resp = { meta: Meta; use_cases: UseCasesDTO };

export function UseCases() {
  const { tenant, params, set } = useScope();
  const res = useApi<Resp>(api("/use-cases"), { tenant });
  const q = params.get("q") ?? "";
  const health = (params.get("health") ?? "") as Health | "";
  const [draft, setDraft] = useState(q);
  const uc = res.data?.use_cases;
  const rows = useMemo(() => {
    const all = uc?.rows ?? [];
    return all.filter((r) => (!q || r.name.toLowerCase().includes(q.toLowerCase())) && (!health || r.health === health));
  }, [uc, q, health]);
  return (
    <>
      <PageHead
        title="AI Use Cases"
        lede="Every configured AI use case: one agent.talon.yaml, one traffic identity. Status, fleet attention and order are Talon's."
        actions={<button type="button" onClick={res.reload} disabled={res.loading}>Refresh</button>}
      />
      {res.error ? <ErrorState error={res.error} what="AI use cases" onRetry={res.reload} /> : null}
      {!res.data && res.loading ? <Loading what="AI use cases" /> : null}
      {uc ? (
        <section className="card">
          <div className="card-head">
            <form
              className="filter-bar"
              role="search"
              onSubmit={(e) => {
                e.preventDefault();
                set("q", draft.trim());
              }}
            >
              <label>
                Name
                <input value={draft} onChange={(e) => setDraft(e.target.value)} onBlur={() => set("q", draft.trim())} placeholder="filter by name" />
              </label>
              <label>
                Fleet attention
                <select value={health} onChange={(e) => set("health", e.target.value)}>
                  <option value="">Any</option>
                  <option value="needs-attention">Flagged</option>
                  <option value="blocked">Blocked</option>
                  <option value="stopped">Stopped</option>
                  <option value="healthy">No signal</option>
                </select>
              </label>
            </form>
            <SourceFreshness a={uc.availability} />
          </div>
          <div className="card-body">
            <AvailabilityNotice a={uc.availability} what="AI use cases" />
            <AvailabilityNotice a={uc.statuses?.availability} what="Use-case status" />
            <p className="small muted">
              <strong>Status</strong> is what <code>talon agents show &lt;name&gt;</code> leads with: whether a running Talon process serves the use case now, and whether its newest governed request was evaluated under the applied policy; hover it for the next step. A request recorded earlier is history, not a connection now.{" "}
              <strong>Fleet attention</strong> is canonical fleet health (budgets, denials, failed sessions), not the status, basis: {uc.health_basis === "projected_from_store" ? "projected from persisted evidence and configuration (not a liveness check)" : "live runtime"}.
              Request, denial and fallback counts cover the last {goDuration(uc.counter_windows?.requests_denied)}, failed sessions the last {goDuration(uc.counter_windows?.failed_sessions)} (the windows Talon's health uses); month spend uses the UTC calendar month. <strong>Last request</strong> has no window: the newest request recorded for the use case, at any time.
            </p>
          </div>
          {isMeasurement(uc.availability) && (uc.rows ?? []).length === 0 ? <EmptyState title="No AI use case is configured" /> : null}
          {rows.length === 0 && (uc.rows ?? []).length > 0 ? <EmptyState title="No AI use case matches these filters" /> : null}
          {rows.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>AI use case</th>
                    <th>Status</th>
                    <th>State</th>
                    <th>Fleet attention</th>
                    <th className="num">Month spend</th>
                    <th className="num">Monthly cap</th>
                    <th className="num">Requests ({goDuration(uc.counter_windows?.requests_denied)})</th>
                    <th className="num">Denied requests ({goDuration(uc.counter_windows?.requests_denied)})</th>
                    <th className="num">Fallbacks ({goDuration(uc.counter_windows?.fallbacks)})</th>
                    <th className="num">Failed sessions ({goDuration(uc.counter_windows?.failed_sessions)})</th>
                    <th className="num">Last request (any time)</th>
                    <th>Approvals</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={`${r.tenant_id}/${r.name}`}>
                      <td>
                        <Link to={scoped(`/use-cases/${encodeURIComponent(r.name)}`, tenant || r.tenant_id)}>{r.name}</Link>
                        <div className="small muted">{r.tenant_id}{r.use_case?.department ? ` · ${r.use_case.department}` : ""}</div>
                      </td>
                      <td><UseCaseStatusBadge status={statusFor(uc.statuses, r.tenant_id, r.name)} /></td>
                      <td>{r.state === "enabled" ? "Enabled" : <Badge tone="neutral">Disabled</Badge>}</td>
                      <td><FleetAttention health={r.health} why={r.why} /></td>
                      <td className="num"><CurrencyAmount amount={rowSpend(r, "spend_month")} currency={r.currency} reason="priced records in another currency: not comparable with the cap" /></td>
                      <td className="num">{r.monthly_cap > 0 ? money(r.monthly_cap, r.currency) : <span className="muted">none</span>}</td>
                      <td className="num">{integer(r.requests)}</td>
                      <td className="num">{integer(r.denied)}</td>
                      <td className="num">{integer(r.fallbacks)}</td>
                      <td className="num">{integer(r.failed_sessions)}</td>
                      <td className="num" title={utc(r.last_run)}>{relative(r.last_run)}</td>
                      <td className="small"><UseCaseApprovalsCell a={uc.approvals} tenant={r.tenant_id} name={r.name} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}
    </>
  );
}
