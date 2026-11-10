import type { Schemas } from "@og-auth/js";
import { useQuery } from "@tanstack/react-query";

type Readiness = Schemas["Readiness"];

/** `/readyz` answers 200 when ready and 503 with the same body when not. */
export async function fetchReadiness(signal?: AbortSignal): Promise<Readiness> {
  const res = await fetch("/readyz", signal ? { signal } : {});
  if (res.status !== 200 && res.status !== 503) {
    throw new Error(`Unexpected response from server (${res.status})`);
  }
  return (await res.json()) as Readiness;
}

const checkLabels: Record<keyof Readiness["checks"], string> = {
  postgres: "PostgreSQL",
  redis: "Redis",
};

export function ServerStatus() {
  const { data, isPending, isError } = useQuery({
    queryKey: ["readiness"],
    queryFn: ({ signal }) => fetchReadiness(signal),
    refetchInterval: 10_000,
    retry: false,
  });

  return (
    <section
      aria-labelledby="server-status-heading"
      className="rounded-lg border border-slate-200 bg-white p-6"
    >
      <h2 id="server-status-heading" className="text-base font-semibold">
        Server status
      </h2>

      {isPending && <p className="mt-3 text-sm text-slate-600">Checking…</p>}

      {isError && (
        <p role="alert" className="mt-3 text-sm text-red-700">
          Can’t reach the Og-Auth server. Check that it is running.
        </p>
      )}

      {data && (
        <ul className="mt-4 divide-y divide-slate-100">
          {(Object.keys(checkLabels) as (keyof Readiness["checks"])[]).map((name) => {
            const ok = data.checks[name] === "ok";
            return (
              <li key={name} className="flex items-center justify-between py-2 text-sm">
                <span>{checkLabels[name]}</span>
                <span className={ok ? "font-medium text-green-700" : "font-medium text-red-700"}>
                  {ok ? "Connected" : "Unreachable"}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
