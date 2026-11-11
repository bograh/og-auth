package service

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Background user imports (GAP-014, USR-7). Up to MaxImportRows users,
// as JSON or CSV, are checked for shape when uploaded, then imported by a
// job in batches. Progress and a per-row error report are kept, so an
// operator can follow a large migration and fix what failed.

const (
	// MaxImportRows bounds one background import.
	MaxImportRows = 100_000
	// maxImportErrors bounds the stored error report.
	maxImportErrors = 1000
	importBatch     = 200
)

// ImportQueue starts import jobs inside a transaction.
type ImportQueue interface {
	EnqueueImport(ctx context.Context, tx pgx.Tx, id uuid.UUID) error
}

// UserImport is a background import's state.
type UserImport struct {
	ID         uuid.UUID     `json:"id"`
	Status     string        `json:"status"`
	Format     string        `json:"format"`
	Total      int           `json:"total"`
	Processed  int           `json:"processed"`
	Created    int           `json:"created"`
	Skipped    int           `json:"skipped"`
	Failed     int           `json:"failed"`
	Errors     []ImportError `json:"errors"`
	CreatedAt  time.Time     `json:"created_at"`
	FinishedAt *time.Time    `json:"finished_at,omitempty"`
}

func toUserImport(r dbgen.UserImport) UserImport {
	u := UserImport{ID: r.ID, Status: r.Status, Format: r.Format, Total: int(r.Total), Processed: int(r.Processed),
		Created: int(r.Created), Skipped: int(r.Skipped), Failed: int(r.Failed), Errors: []ImportError{},
		CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt}
	_ = json.Unmarshal(r.Errors, &u.Errors)
	return u
}

// importPayload is what waits, sealed, for the job.
type importPayload struct {
	Rows []ImportUser `json:"rows"`
	// Skip marks rows already reported as unreadable at upload.
	Skip []int `json:"skip,omitempty"`
}

func importAAD(id uuid.UUID) []byte { return []byte("user_import:" + id.String()) }

// ParseImportCSV reads users from CSV. The header row names the columns:
// email (required), email_verified, display_name, phone, locale,
// created_at, password_algorithm, password_hash, public_metadata,
// private_metadata and server_metadata. The id and status columns of an
// export are accepted and ignored. A row that can't be read is reported
// and skipped; an unknown column fails the whole file.
func ParseImportCSV(r io.Reader) ([]ImportUser, []ImportError, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = false
	header, err := cr.Read()
	var pe *csv.ParseError
	switch {
	case errors.Is(err, io.EOF):
		return nil, nil, validationError(FieldError{Field: "file", Message: "The file is empty."})
	case errors.As(err, &pe):
		return nil, nil, validationError(FieldError{Field: "file", Message: "This isn't valid CSV."})
	case err != nil:
		return nil, nil, fmt.Errorf("service: read upload: %w", err)
	}
	known := map[string]bool{"email": true, "email_verified": true, "display_name": true, "phone": true, "locale": true,
		"created_at": true, "password_algorithm": true, "password_hash": true, "public_metadata": true,
		"private_metadata": true, "server_metadata": true, "id": true, "status": true, "deleted_at": true}
	col := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
		if !known[h] {
			return nil, nil, validationError(FieldError{Field: "file", Message: fmt.Sprintf("Unknown column %q.", h)})
		}
		col[h] = i
	}
	if _, ok := col["email"]; !ok {
		return nil, nil, validationError(FieldError{Field: "file", Message: "The header row needs an email column."})
	}
	var rows []ImportUser
	var errs []ImportError
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		idx := len(rows)
		if len(rows) >= MaxImportRows {
			return nil, nil, validationError(FieldError{Field: "file", Message: fmt.Sprintf("Import at most %d users at a time.", MaxImportRows)})
		}
		if err != nil {
			if !errors.As(err, &pe) {
				return nil, nil, fmt.Errorf("service: read upload: %w", err)
			}
			rows = append(rows, ImportUser{})
			errs = append(errs, ImportError{Index: idx, Message: fmt.Sprintf("Line %d isn't valid CSV.", pe.Line)})
			continue
		}
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		opt := func(name string) *string {
			if v := get(name); v != "" {
				return &v
			}
			return nil
		}
		u := ImportUser{Email: get("email"), DisplayName: opt("display_name"), Phone: opt("phone"), Locale: opt("locale")}
		bad := func(msg string) {
			errs = append(errs, ImportError{Index: idx, Email: u.Email, Message: msg})
		}
		rows = append(rows, u)
		if get("deleted_at") != "" {
			bad("Deleted users aren't imported.")
			continue
		}
		switch strings.ToLower(get("email_verified")) {
		case "", "false", "0", "no":
		case "true", "1", "yes":
			u.EmailVerified = true
		default:
			bad("email_verified must be true or false.")
			continue
		}
		if v := get("created_at"); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				bad("created_at must be an RFC 3339 time, such as 2024-05-01T10:00:00Z.")
				continue
			}
			u.CreatedAt = &t
		}
		alg, hash := get("password_algorithm"), get("password_hash")
		if (alg == "") != (hash == "") {
			bad("Give both password_algorithm and password_hash, or neither.")
			continue
		}
		if alg != "" {
			u.PasswordHash = &ImportHash{Algorithm: alg, Hash: hash}
		}
		ok := true
		for name, dst := range map[string]*json.RawMessage{"public_metadata": &u.PublicMetadata, "private_metadata": &u.PrivateMetadata, "server_metadata": &u.ServerMetadata} {
			if v := get(name); v != "" {
				if !json.Valid([]byte(v)) {
					bad(name + " must be a JSON object.")
					ok = false
					break
				}
				*dst = json.RawMessage(v)
			}
		}
		if ok {
			rows[idx] = u
		}
	}
	if len(rows) == 0 {
		return nil, nil, validationError(FieldError{Field: "file", Message: "The file has no users."})
	}
	return rows, errs, nil
}

// StartUserImport stores the rows and queues the import job.
func (s *Service) StartUserImport(ctx context.Context, meta RequestMeta, actor Actor, format string, rows []ImportUser, parseErrs []ImportError) (*UserImport, error) {
	if len(rows) == 0 || len(rows) > MaxImportRows {
		return nil, validationError(FieldError{Field: "users", Message: fmt.Sprintf("Import between 1 and %d users at a time.", MaxImportRows)})
	}
	if s.Imports == nil {
		return nil, newError(http.StatusServiceUnavailable, "imports_unavailable", "Background imports aren't available on this server.")
	}
	id := newID()
	p := importPayload{Rows: rows}
	for _, e := range parseErrs {
		p.Skip = append(p.Skip, e.Index)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("service: encode import: %w", err)
	}
	sealed, err := s.Sealer.Seal(ctx, raw, importAAD(id))
	clear(raw)
	if err != nil {
		return nil, err
	}
	report := capErrors(parseErrs)
	errJSON, _ := json.Marshal(report)
	var out UserImport
	err = s.inTx(ctx, func(t *txScope) error {
		row, err := t.q.CreateUserImport(ctx, dbgen.CreateUserImportParams{ID: id, ProjectID: mustProject(ctx), Format: format,
			Total: int32(len(rows)), Failed: int32(len(parseErrs)), Errors: errJSON, Payload: sealed, //nolint:gosec // bounded by MaxImportRows
			ActorType: actor.Type, ActorID: actor.ID, Now: s.now()})
		if err != nil {
			return fmt.Errorf("service: create import: %w", err)
		}
		out = toUserImport(row)
		return s.Imports.EnqueueImport(ctx, t.tx, id)
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.import_started", TargetType: "user_import", TargetID: id.String(),
		Details: map[string]any{"rows": len(rows), "format": format}})
	return &out, nil
}

func capErrors(errs []ImportError) []ImportError {
	if errs == nil {
		return []ImportError{}
	}
	return errs[:min(len(errs), maxImportErrors)]
}

// GetUserImport returns an import's progress.
func (s *Service) GetUserImport(ctx context.Context, id uuid.UUID) (*UserImport, error) {
	row, err := s.q.GetUserImport(ctx, dbgen.GetUserImportParams{ID: id, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load import: %w", err)
	}
	u := toUserImport(row)
	return &u, nil
}

// ListUserImports returns the project's recent imports.
func (s *Service) ListUserImports(ctx context.Context) ([]UserImport, error) {
	rows, err := s.q.ListUserImports(ctx, dbgen.ListUserImportsParams{ProjectID: mustProject(ctx), Lim: 20})
	if err != nil {
		return nil, fmt.Errorf("service: list imports: %w", err)
	}
	out := make([]UserImport, len(rows))
	for i, r := range rows {
		out[i] = toUserImport(r)
		out[i].Errors = nil // the list stays small; the report is on the import itself
	}
	return out, nil
}

// RunUserImport works through a queued import, from where it left off if
// an earlier attempt stopped part-way. Progress is saved after each batch.
func (s *Service) RunUserImport(ctx context.Context, id uuid.UUID) error {
	row, err := s.q.GetUserImportForWork(ctx, id)
	if notFound(err) {
		return nil // deleted with its project
	} else if err != nil {
		return fmt.Errorf("service: load import: %w", err)
	}
	if row.Status == "succeeded" || row.Status == "failed" || row.Payload == nil {
		return nil
	}
	ctx = WithProject(ctx, row.ProjectID)
	raw, err := s.Sealer.Open(ctx, row.Payload, importAAD(id))
	if err != nil {
		return err
	}
	var p importPayload
	err = json.Unmarshal(raw, &p)
	clear(raw)
	if err != nil {
		return fmt.Errorf("service: decode import: %w", err)
	}
	skip := map[int]bool{}
	for _, i := range p.Skip {
		skip[i] = true
	}
	res := &ImportResult{Created: int(row.Created), Skipped: int(row.Skipped)}
	_ = json.Unmarshal(row.Errors, &res.Errors)
	failed := int(row.Failed)
	save := func(processed int) error {
		report, _ := json.Marshal(capErrors(res.Errors))
		return s.q.UpdateUserImportProgress(ctx, dbgen.UpdateUserImportProgressParams{ID: id, Processed: int32(processed), //nolint:gosec // bounded by MaxImportRows
			Created: int32(res.Created), Skipped: int32(res.Skipped), Failed: int32(failed), Errors: report, Now: s.now()}) //nolint:gosec // same
	}
	for i := int(row.Processed); i < len(p.Rows); i++ {
		if !skip[i] {
			before := len(res.Errors)
			if err := s.importRow(ctx, i, p.Rows[i], res); err != nil {
				_ = save(i)
				return err
			}
			failed += len(res.Errors) - before
			if len(res.Errors) > maxImportErrors {
				res.Errors = res.Errors[:maxImportErrors]
			}
		}
		if (i+1)%importBatch == 0 {
			if err := save(i + 1); err != nil {
				return fmt.Errorf("service: save import progress: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}
	if err := save(len(p.Rows)); err != nil {
		return fmt.Errorf("service: save import progress: %w", err)
	}
	if err := s.q.FinishUserImport(ctx, dbgen.FinishUserImportParams{ID: id, Status: "succeeded", Now: s.now()}); err != nil {
		return fmt.Errorf("service: finish import: %w", err)
	}
	s.audit(ctx, RequestMeta{}, auditEntry{Actor: Actor{Type: row.ActorType, ID: row.ActorID}, Action: "user.imported",
		TargetType: "user_import", TargetID: id.String(),
		Details: map[string]any{"created": res.Created, "skipped": res.Skipped, "failed": failed}})
	return nil
}

// FailUserImport marks an import failed after its job gave up, and drops
// the stored rows.
func (s *Service) FailUserImport(ctx context.Context, id uuid.UUID) error {
	return s.q.FinishUserImport(ctx, dbgen.FinishUserImportParams{ID: id, Status: "failed", Now: s.now()})
}
