-- +goose Up
-- Splunk HTTP Event Collector and Datadog Logs sinks (GAP-028, AUD-4).
ALTER TABLE audit_sinks DROP CONSTRAINT audit_sinks_kind_check;
ALTER TABLE audit_sinks ADD CONSTRAINT audit_sinks_kind_check CHECK (kind IN ('http', 's3', 'splunk', 'datadog'));

-- +goose Down
DELETE FROM audit_sinks WHERE kind IN ('splunk', 'datadog');
ALTER TABLE audit_sinks DROP CONSTRAINT audit_sinks_kind_check;
ALTER TABLE audit_sinks ADD CONSTRAINT audit_sinks_kind_check CHECK (kind IN ('http', 's3'));
