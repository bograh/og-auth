# Streaming the audit log to a SIEM

Send every audit event to Splunk, Datadog, Elastic, a data lake, or any
HTTP endpoint. Set it up on the dashboard's Integrations page, or with
`POST /v1/admin/audit-sinks` (scope `audit:stream`).

| Kind | Delivery |
|---|---|
| `http` | Batches of up to 500 events as JSON lines (`application/x-ndjson`), POSTed and signed like webhooks (`Og-Auth-Signature`). The signing secret is shown once. |
| `s3` | Gzipped JSON-lines objects at `<prefix>/YYYY/MM/DD/<first event>-<batch>.jsonl.gz`, in any S3-compatible store (AWS S3, R2, MinIO and others) |
| `splunk` | A Splunk HTTP Event Collector: `url` (the HEC base, such as `https://splunk.example.com:8088`), `token`, and optionally `index`. Each event goes with its own time, sourcetype `og-auth:audit`. |
| `datadog` | Datadog Logs: `site` (such as `datadoghq.com` or `datadoghq.eu`) and an API key as `token`. Events arrive with source `og-auth`, the event JSON as the message. |

Each line is one event:

```json
{"id":"…","occurred_at":"2026-11-10T12:00:00Z","project_id":"…","actor_type":"user","actor_id":"…",
 "action":"session.created","target_type":"session","target_id":"…","ip":"203.0.113.7",
 "user_agent":"…","request_id":"…","result":"success","details":{"app_id":"…"}}
```

## Delivery

- **At least once.** Every 30 seconds (`audit.stream_interval`), each
  sink gets the events after its cursor. The cursor only moves after a
  batch is accepted, so after a failure the same events are sent again.
  De-duplicate on `id`.
- **Nothing is skipped.** Events are sent once they're
  `audit.stream_lag` (30 s) old, so a transaction that commits slightly
  late can't fall behind the cursor.
- **Starting point.** A new sink starts with events from now on.
  `from_beginning: true` also sends what the log already holds, within
  `audit.retention`.
- **Projects.** Each project's sinks carry that project's events. Sinks in
  the default project also carry deployment-level events: projects,
  signing keys and operators.
- **Status.** The dashboard shows each sink's progress and its last
  error. Pause and resume freely; a resumed sink catches up.

For S3 in AWS, a sink may leave out both keys to use the server's own
credentials (environment variables, an EKS pod role, an ECS task role or an
EC2 instance role) when the deployment sets
`audit.s3_instance_credentials: true`. Any project's admins can then write
with that role, so limit its policy to the audit buckets. The S3 sink is
tested against a server that checks request signatures.

Sink destinations are reached through the same SSRF-safe client as
webhooks, so internal addresses are refused unless
`security.webhook_allow_private` is on (development only).
