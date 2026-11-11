-- +goose Up
-- Operators limited to some projects (GAP-020, DASH-11). An operator with
-- operator_restricted set may enter only the projects listed for them, and
-- loses deployment-level powers. The flag, not the list, decides: deleting
-- a restricted operator's last project leaves them with no access, never
-- with access to everything.
ALTER TABLE users ADD COLUMN operator_restricted boolean NOT NULL DEFAULT false;
CREATE TABLE operator_projects (
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, project_id)
);
CREATE INDEX operator_projects_project_idx ON operator_projects (project_id);

-- +goose Down
DROP TABLE operator_projects;
ALTER TABLE users DROP COLUMN operator_restricted;
