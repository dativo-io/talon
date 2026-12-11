import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Costs as CostsDTO } from "../api/types";
import { PageHead } from "../components/Layout";
import { AvailabilityNotice, ErrorState, Loading } from "../components/ui";
import { Breakdown, CurrencySelector, EconomicsDetails, EconomicsKpis, EconomicsWarnings, PeriodContext, PresetSelector, SessionLine, SpendingChange, Trend } from "../components/Economics";
import { DIMENSIONS, currencyOf, dimensionOf, presetOf, shownCurrency, sortOf, type TrendMetric } from "../lib/economics";
import { useScope } from "../lib/scope";

// AI economics from the period report (#645), the projection behind
// `talon costs --period`: a period against the previous one of equal elapsed
// length. The page leads with the four figures and the highest-spending row;
// definitions are one keystroke away in each figure's help. With no tenant
// and no application selected the report covers every tenant.
export function Costs() {
  const { tenant, params, set } = useScope();
  const agent = params.get("agent") ?? "";
  const preset = presetOf(params.get("period"));
  const allTenants = !tenant && !agent;
  const wanted = dimensionOf(params.get("dimension"));
  // A dimension whose names belong to one tenant is not asked across tenants.
  const dimension = allTenants && DIMENSIONS.find((d) => d.key === wanted)?.oneTenant ? "application" : wanted;
  const metric = (params.get("trend") as TrendMetric) || "spend";
  // The recorded currency the breakdown is ranked in and the trend drawn in.
  const currency = currencyOf(params.get("currency"));
  const res = useApi<CostsDTO>(api("/costs"), allTenants ? { scope: "all_tenants", period: preset, dimension, currency } : { tenant, agent, period: preset, dimension, currency });
  const c = res.data;
  const r = c?.period;
  const keep = { period: preset === "7d" ? undefined : preset, currency: currency || undefined };
  return (
    <>
      <PageHead title="Costs" actions={<button type="button" onClick={res.reload} disabled={res.loading}>Refresh</button>} />
      <div className="filter-bar context-bar" data-testid="context-bar">
        <PresetSelector value={preset} onChange={(p) => set("period", p === "7d" ? "" : p)} />
        <label>
          Application
          <input key={agent} defaultValue={agent} placeholder={tenant ? "all in tenant" : "all in every tenant"} onBlur={(e) => set("agent", e.target.value.trim())} onKeyDown={(e) => { if (e.key === "Enter") set("agent", (e.target as HTMLInputElement).value.trim()); }} />
        </label>
        {r ? <CurrencySelector r={r} onChange={(cur) => set("currency", cur)} /> : null}
        {r ? (
          <span className="small muted"><PeriodContext r={r} asOf={c?.availability.as_of} /></span>
        ) : null}
      </div>
      {!tenant && agent ? (
        <p className="small muted">One application is read in tenant <strong>{r?.scope.tenant_id ?? "default"}</strong>; pick a tenant in the header to change it.</p>
      ) : null}
      {res.error ? <ErrorState error={res.error} what="costs" onRetry={res.reload} /> : null}
      {!c && res.loading ? <Loading what="costs" /> : null}
      {c ? <AvailabilityNotice a={c.availability} what="Cost report" /> : null}
      {r ? (
        <div className="grid">
          <EconomicsKpis r={r} />
          <EconomicsWarnings r={r} tenant={tenant || r.scope.tenant_id || ""} />
          <Breakdown r={r} dimension={dimension} onDimension={(d) => set("dimension", d === "application" ? "" : d)} allTenants={allTenants} extra={keep} sort={sortOf(params.get("sort"))} onSort={(s) => set("sort", s)} />
          <Trend r={r} metric={metric} onMetric={(m) => set("trend", m === "spend" ? "" : m)} currency={shownCurrency(r)} />
          <SpendingChange r={r} />
          <SessionLine r={r} tenant={tenant || r.scope.tenant_id || ""} />
          <EconomicsDetails r={r} note={c?.budget_note} tenant={tenant || r.scope.tenant_id || ""} budgets />
        </div>
      ) : null}
    </>
  );
}
