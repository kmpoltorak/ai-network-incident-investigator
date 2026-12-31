import type { Health, InvestigationRecord, Severity } from "../api";

const severityStyle: Record<Severity, string> = {
  low: "text-emerald-600 border-emerald-500/40 dark:text-emerald-400",
  medium: "text-amber-600 border-amber-500/40 dark:text-amber-400",
  high: "text-red-600 border-red-500/40 dark:text-red-400",
  critical: "text-fuchsia-600 border-fuchsia-500/40 dark:text-fuchsia-400",
};

const healthStyle: Record<Health | "failed", string> = {
  healthy: "text-emerald-600 dark:text-emerald-400",
  degraded: "text-amber-600 dark:text-amber-400",
  down: "text-red-600 dark:text-red-400",
  failed: "text-red-600 dark:text-red-400",
};

/** OSI layers. DNS comes first although it is layer 7: without an address there is no path. */
const layer: Record<string, string> = { dns: "L7", ping: "L3", route: "L3", tcp: "L4", l7: "L5–L7" };

/** Who wrote the report: a model, or the rules and why no model did. */
function Author({ record, provider, severity }: { record: InvestigationRecord; provider: string; severity: Severity }) {
  const [engine, ...model] = provider.split("/");
  const { error } = record.investigation;
  if (engine !== "rules") {
    return (
      <p className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
        <span className="rounded-md bg-indigo-500 px-2 py-0.5 font-semibold text-white">LLM</span>
        <span>
          <strong className="font-mono text-zinc-900 dark:text-zinc-100">{model.join("/")}</strong> on {engine}
        </span>
      </p>
    );
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
      <span className="rounded-md border border-zinc-300 px-2 py-0.5 font-semibold dark:border-zinc-700">No LLM</span>
      <span>
        Built-in rules.
        {error && " The model gave no usable answer:"}
        {!error && severity === "low" && " No check found a fault, so there was nothing to ask a model."}
      </span>
      {error && <p className="w-full font-mono break-words text-amber-600 dark:text-amber-400">{error}</p>}
    </div>
  );
}

export default function Report({ record }: { record: InvestigationRecord }) {
  const a = record.report?.analysis;
  const evidenceByExec = new Map((record.evidence ?? []).map((e) => [e.tool_execution_id, e]));
  const pct = a ? Math.round(a.confidence * 100) : 0;

  return (
    <>
      {a && record.report && (
        <>
          <div className="card grid gap-6 md:grid-cols-[1fr_240px]">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-zinc-500">Root cause</p>
              <h3 className="mt-1 text-xl font-semibold">{a.root_cause}</h3>
              <p className="mt-2 mb-4 text-sm text-zinc-700 dark:text-zinc-300">{a.summary}</p>
              <Author record={record} provider={record.report.provider} severity={a.severity} />
            </div>
            <div className="flex flex-col gap-3">
              <span className={`self-start rounded-md border px-2.5 py-0.5 text-xs font-bold uppercase tracking-wide ${severityStyle[a.severity]}`}>
                {a.severity}
              </span>
              <div>
                <div className="mb-1.5 flex justify-between text-xs text-zinc-500">
                  <span>Confidence</span>
                  <strong className="text-zinc-900 dark:text-zinc-100">{pct}%</strong>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800">
                  <div className="h-full rounded-full bg-indigo-500 transition-all duration-500" style={{ width: `${pct}%` }} />
                </div>
              </div>
            </div>
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            <div className="card">
              <h4 className="section-title">Recommended actions</h4>
              <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm">
                {(a.recommended_actions ?? []).map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ol>
            </div>
            <div className="card">
              <h4 className="section-title">Possible causes</h4>
              <ul className="flex list-disc flex-col gap-1.5 pl-5 text-sm">
                {(a.possible_causes ?? []).map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
              <h4 className="section-title mt-5">Cited evidence</h4>
              <ul className="flex flex-col gap-1.5 text-sm">
                {(a.evidence ?? []).map((e, i) => (
                  <li key={i}>
                    <span className="mr-2 font-mono text-xs text-zinc-500">{e.source}</span>
                    {e.description}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}

      <div className="card">
        <h4 className="section-title">Diagnostics</h4>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-zinc-500">
              <tr className="border-b border-zinc-200 dark:border-zinc-800">
                <th className="py-2 pr-4 font-medium">Layer</th>
                <th className="py-2 pr-4 font-medium">Check</th>
                <th className="py-2 pr-4 font-medium">Result</th>
                <th className="py-2 pr-4 font-medium">Observation</th>
                <th className="py-2 text-right font-medium">Duration</th>
              </tr>
            </thead>
            <tbody>
              {(record.tool_executions ?? []).map((te) => {
                const ev = evidenceByExec.get(te.id);
                const health = ev?.health ?? "failed";
                return (
                  <tr key={te.id} className="border-b border-zinc-100 align-top last:border-0 dark:border-zinc-800/60">
                    <td className="py-2.5 pr-4 text-xs whitespace-nowrap text-zinc-500">{layer[te.tool_name]}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{te.tool_name}</td>
                    <td className={`py-2.5 pr-4 text-xs font-semibold whitespace-nowrap ${healthStyle[health]}`}>
                      <span className="mr-1.5 inline-block size-2 rounded-full bg-current" />
                      {health}
                    </td>
                    <td className="py-2.5 pr-4">{ev?.summary ?? te.error}</td>
                    <td className="py-2.5 text-right font-mono text-xs whitespace-nowrap">{te.duration_ms} ms</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
