/**
 * What examples/go-worker does, in the page: get a machine token with the
 * client credentials grant (cached until shortly before it expires, as
 * ogauth.ClientCredentials does), call GET /internal/summary with it, and
 * print the same table. The Go SDK can't run in a browser, so this is a
 * TypeScript port of its behaviour; the sandbox shows the Go source beside it.
 */

export interface WorkerConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  api: string;
  scopes: string[];
}

interface Summary {
  generated_at: number;
  organizations: { org_id: string; total: number; done: number }[];
}

/** Renew this long before expiry, like the Go SDK's token cache. */
const RENEW_BEFORE_S = 30;

const stamp = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

/** text/tabwriter with padding 2: each column as wide as its widest cell. */
function table(rows: string[][]): string[] {
  const widths: number[] = [];
  for (const r of rows) r.forEach((cell, i) => (widths[i] = Math.max(widths[i] ?? 0, cell.length)));
  return rows.map((r) => "  " + r.map((cell, i) => (i === r.length - 1 ? cell : cell.padEnd((widths[i] ?? 0) + 2))).join(""));
}

export class TasksWorker {
  /** Console output, like the Go program's stdout and stderr together. */
  output: string[] = [];
  successes = 0;
  private token: { value: string; exp: number } | null = null;
  private readonly cfg: WorkerConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly onChange: () => void;

  constructor(cfg: WorkerConfig, fetchImpl: typeof fetch, onChange: () => void) {
    this.cfg = cfg;
    this.fetchImpl = fetchImpl;
    this.onChange = onChange;
  }

  private log(lines: string[]): void {
    this.output = [...this.output, ...lines].slice(-80);
    this.onChange();
  }

  /** The cached token, or a new one from /oauth2/token. */
  private async getToken(): Promise<string> {
    if (this.token && this.token.exp - Date.now() / 1000 > RENEW_BEFORE_S) return this.token.value;
    const res = await this.fetchImpl(`${this.cfg.issuer}/oauth2/token`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${btoa(`${encodeURIComponent(this.cfg.clientId)}:${encodeURIComponent(this.cfg.clientSecret)}`)}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ grant_type: "client_credentials", scope: this.cfg.scopes.join(" ") }),
    });
    this.log([`time=${stamp()} level=INFO msg="fetched a machine token" endpoint=/oauth2/token status=${res.status}`]);
    const body = (await res.json()) as { access_token?: string; expires_in?: number; error?: string; error_description?: string };
    if (!res.ok || !body.access_token) throw new Error(`token endpoint: ${body.error ?? res.status} ${body.error_description ?? ""}`.trim());
    this.token = { value: body.access_token, exp: Date.now() / 1000 + (body.expires_in ?? 0) };
    return body.access_token;
  }

  /** One run of `go run .`: fetch the summary and print it. */
  async report(): Promise<void> {
    try {
      const token = await this.getToken();
      const res = await this.fetchImpl(`${this.cfg.api}/internal/summary`, { headers: { Authorization: `Bearer ${token}` } });
      if (res.status !== 200) {
        const p = (await res.json().catch(() => ({}))) as { code?: string; detail?: string };
        throw new Error(`tasks API answered ${res.status} ${p.code ?? ""}: ${p.detail ?? ""}`);
      }
      const s = (await res.json()) as Summary;
      const lines = [`Tasks summary at ${new Date(s.generated_at * 1000).toISOString().replace(/\.\d{3}Z$/, "Z")}`];
      if (s.organizations.length === 0) lines.push("  No tasks yet.");
      else lines.push(...table([["ORGANIZATION", "TOTAL", "DONE", "OPEN"], ...s.organizations.map((o) => [o.org_id, String(o.total), String(o.done), String(o.total - o.done)])]));
      this.successes++;
      this.log(lines);
    } catch (err) {
      this.log([`time=${stamp()} level=ERROR msg=report err="${(err as Error).message}"`]);
    }
  }

  /** Expires the cached token, to watch the worker fetch a new one. */
  forgetToken(): void {
    this.token = null;
  }

  get tokenExpiresAt(): number | null {
    return this.token?.exp ?? null;
  }
}

/** The part of examples/go-worker/main.go this mirrors, shown beside the output. */
export const GO_SOURCE = `// examples/go-worker/main.go (excerpt)
w := &worker{
	tokens: &ogauth.ClientCredentials{
		Issuer:       c.Issuer,
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		// Ask only for what this job needs, not every allowed scope.
		Scopes: []string{"tasks:report"},
	},
	api: c.TasksAPI,
}

func (w *worker) report(ctx context.Context, out io.Writer) error {
	token, err := w.tokens.Token(ctx) // cached until shortly before it expires
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, w.api+"/internal/summary", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := w.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var p struct{ Code, Detail string }
		_ = json.NewDecoder(res.Body).Decode(&p)
		return fmt.Errorf("tasks API answered %d %s: %s", res.StatusCode, p.Code, p.Detail)
	}
	// ... decode the summary and print it as a table
}`;
