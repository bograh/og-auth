package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/password"
)

// MaxImportBatch bounds one import request; larger imports are split by
// the caller.
const MaxImportBatch = 1000

// ImportUser is one user to import (USR-7).
type ImportUser struct {
	Email           string          `json:"email"`
	EmailVerified   bool            `json:"email_verified"`
	DisplayName     *string         `json:"display_name"`
	Phone           *string         `json:"phone"`
	Locale          *string         `json:"locale"`
	PublicMetadata  json.RawMessage `json:"public_metadata"`
	PrivateMetadata json.RawMessage `json:"private_metadata"`
	ServerMetadata  json.RawMessage `json:"server_metadata"`
	// PasswordHash carries an existing hash from another system. It is
	// upgraded to argon2id the first time the user signs in.
	PasswordHash *ImportHash `json:"password_hash"`
	CreatedAt    *time.Time  `json:"created_at"`
}

// ImportHash is an existing password hash.
type ImportHash struct {
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash"`
}

// ImportError reports why one row was not imported.
type ImportError struct {
	Index   int    `json:"index"`
	Email   string `json:"email,omitempty"`
	Message string `json:"message"`
}

// ImportResult summarises an import.
type ImportResult struct {
	Created int           `json:"created"`
	Skipped int           `json:"skipped"`
	Errors  []ImportError `json:"errors"`
}

// AdminImportUsers creates users in bulk. Each row stands alone: a bad row
// is reported and the rest carry on. Existing addresses are skipped, never
// overwritten.
func (s *Service) AdminImportUsers(ctx context.Context, meta RequestMeta, actor Actor, rows []ImportUser) (*ImportResult, error) {
	if len(rows) == 0 || len(rows) > MaxImportBatch {
		return nil, validationError(FieldError{Field: "users", Message: fmt.Sprintf("Send between 1 and %d users per request.", MaxImportBatch)})
	}
	res := &ImportResult{Errors: []ImportError{}}
	for i, row := range rows {
		if err := s.importRow(ctx, i, row, res); err != nil {
			return nil, err
		}
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.imported", Details: map[string]any{
		"created": res.Created, "skipped": res.Skipped, "failed": len(res.Errors)}})
	return res, nil
}

// importRow imports one row, counting the outcome in res. Only database
// failures are returned; a bad row is reported in res.Errors.
func (s *Service) importRow(ctx context.Context, i int, row ImportUser, res *ImportResult) error {
	fail := func(email, msg string) {
		res.Errors = append(res.Errors, ImportError{Index: i, Email: email, Message: msg})
	}
	email, ok := normalizeEmail(row.Email)
	if !ok {
		fail(row.Email, "Invalid email address.")
		return nil
	}
	for _, m := range []*json.RawMessage{&row.PublicMetadata, &row.PrivateMetadata, &row.ServerMetadata} {
		if string(*m) == "null" {
			*m = nil
		}
	}
	in := AdminUserInput{PublicMetadata: row.PublicMetadata, PrivateMetadata: row.PrivateMetadata, ServerMetadata: row.ServerMetadata}
	if verr := in.validate(); verr != nil {
		fail(email, verr.Fields[0].Field+": "+verr.Fields[0].Message)
		return nil
	}
	var hashAlg string
	if row.PasswordHash != nil {
		var err error
		if hashAlg, err = password.ValidateImported(row.PasswordHash.Algorithm, row.PasswordHash.Hash); err != nil {
			fail(email, err.Error())
			return nil
		}
	}
	err := s.inTx(ctx, func(t *txScope) error {
		if _, err := t.q.GetLiveUserByEmail(ctx, dbgen.GetLiveUserByEmailParams{Email: email, ProjectID: mustProject(ctx)}); err == nil {
			res.Skipped++
			return nil
		} else if !notFound(err) {
			return err
		}
		now := s.now()
		createdAt := now
		if row.CreatedAt != nil && row.CreatedAt.Before(now) {
			createdAt = row.CreatedAt.UTC().Truncate(time.Microsecond)
		}
		params := dbgen.CreateUserParams{ProjectID: mustProject(ctx),
			ID: newID(), Email: email, Status: statusUnverified, Now: createdAt,
			DisplayName: row.DisplayName, Phone: row.Phone, Locale: row.Locale,
			PublicMetadata: orEmptyObject(row.PublicMetadata), PrivateMetadata: orEmptyObject(row.PrivateMetadata), ServerMetadata: orEmptyObject(row.ServerMetadata),
		}
		if row.EmailVerified {
			params.Status, params.EmailVerifiedAt = statusActive, &now
		}
		user, err := s.createUser(ctx, t.q, params)
		if err != nil {
			return err
		}
		if row.PasswordHash != nil {
			if _, err := t.q.CreateIdentity(ctx, dbgen.CreateIdentityParams{ProjectID: mustProject(ctx),
				ID: newID(), UserID: user.ID, Provider: providerPassword, ProviderSubject: user.ID.String(),
				ProviderEmail: &email, RawProfile: []byte("{}"), Now: now,
			}); err != nil {
				return err
			}
			if err := t.q.ImportPasswordCredential(ctx, dbgen.ImportPasswordCredentialParams{UserID: user.ID, Hash: row.PasswordHash.Hash, Algorithm: hashAlg, Now: now}); err != nil {
				return err
			}
		}
		t.emit(ctx, EventUserCreated, userPayload(user))
		res.Created++
		return nil
	})
	if isUniqueViolation(err) {
		res.Skipped++
	} else if err != nil {
		return fmt.Errorf("service: import row %d: %w", i, err)
	}
	return nil
}

// ExportUser is one user in a bulk export (USR-8). Password hashes and
// MFA secrets are never exported.
type ExportUser struct {
	ID              uuid.UUID       `json:"id"`
	Email           string          `json:"email"`
	EmailVerified   bool            `json:"email_verified"`
	Status          string          `json:"status"`
	DisplayName     *string         `json:"display_name,omitempty"`
	Phone           *string         `json:"phone,omitempty"`
	Locale          *string         `json:"locale,omitempty"`
	PublicMetadata  json.RawMessage `json:"public_metadata"`
	PrivateMetadata json.RawMessage `json:"private_metadata"`
	ServerMetadata  json.RawMessage `json:"server_metadata"`
	CreatedAt       time.Time       `json:"created_at"`
	DeletedAt       *time.Time      `json:"deleted_at,omitempty"`
}

func toExportUser(u dbgen.User) ExportUser {
	return ExportUser{
		ID: u.ID, Email: u.Email, EmailVerified: u.EmailVerifiedAt != nil, Status: u.Status, DisplayName: u.DisplayName,
		Phone: u.Phone, Locale: u.Locale, PublicMetadata: u.PublicMetadata, PrivateMetadata: u.PrivateMetadata,
		ServerMetadata: u.ServerMetadata, CreatedAt: u.CreatedAt, DeletedAt: u.DeletedAt,
	}
}

// AdminExportUsers streams every user to emit, page by page, so the export
// never holds the whole table in memory.
func (s *Service) AdminExportUsers(ctx context.Context, meta RequestMeta, actor Actor, emit func(ExportUser) error) (int, error) {
	var after *time.Time
	var afterID *uuid.UUID
	n := 0
	for {
		page, err := s.q.ListAllUsersPage(ctx, dbgen.ListAllUsersPageParams{ProjectID: mustProject(ctx), AfterCreatedAt: after, AfterID: afterID, Lim: 500})
		if err != nil {
			return n, fmt.Errorf("service: export users: %w", err)
		}
		for _, u := range page {
			if err := emit(toExportUser(u)); err != nil {
				return n, err
			}
			n++
		}
		if len(page) < 500 {
			break
		}
		last := page[len(page)-1]
		after, afterID = &last.CreatedAt, &last.ID
	}
	s.audit(ctx, meta, auditEntry{Actor: actor, Action: "user.exported", Details: map[string]any{"count": n}})
	return n, nil
}

// PersonalData is everything Og-Auth holds about one person (GDPR export).
type PersonalData struct {
	ExportedAt  time.Time          `json:"exported_at"`
	User        ExportUser         `json:"user"`
	Identities  []map[string]any   `json:"identities"`
	Sessions    []map[string]any   `json:"sessions"`
	MFAFactors  []map[string]any   `json:"mfa_factors"`
	Memberships []map[string]any   `json:"organizations"`
	AuditEvents []dbgen.AuditEvent `json:"audit_events"`
}

// ExportPersonalData collects a user's data for a GDPR access request.
// selfService hides server-only metadata, which is never shown to users.
func (s *Service) ExportPersonalData(ctx context.Context, userID uuid.UUID, selfService bool) (*PersonalData, error) {
	user, err := s.q.GetUser(ctx, dbgen.GetUserParams{ID: userID, ProjectID: mustProject(ctx)})
	if notFound(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("service: load user: %w", err)
	}
	out := &PersonalData{ExportedAt: s.now(), User: toExportUser(user)}
	if selfService {
		out.User.ServerMetadata = json.RawMessage("{}")
	}
	ids, err := s.q.ListIdentitiesByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list identities: %w", err)
	}
	for _, i := range ids {
		out.Identities = append(out.Identities, map[string]any{"provider": i.Provider, "email": i.ProviderEmail, "created_at": i.CreatedAt})
	}
	sessions, err := s.q.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list sessions: %w", err)
	}
	for _, se := range sessions {
		m := map[string]any{"id": se.ID, "app_id": se.AppID, "device": se.DeviceLabel, "user_agent": se.UserAgent,
			"created_at": se.CreatedAt, "last_active_at": se.LastActiveAt, "revoked_at": se.RevokedAt}
		if se.Ip != nil {
			m["ip"] = se.Ip.String()
		}
		out.Sessions = append(out.Sessions, m)
	}
	factors, err := s.q.ListMfaFactors(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("service: list factors: %w", err)
	}
	for _, f := range factors {
		out.MFAFactors = append(out.MFAFactors, map[string]any{"type": f.Type, "name": f.Name, "created_at": f.CreatedAt, "last_used_at": f.LastUsedAt})
	}
	orgs, err := s.ListMyOrganizations(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, o := range orgs {
		out.Memberships = append(out.Memberships, map[string]any{"org_id": o.Org.ID, "name": o.Org.Name, "role": o.Role})
	}
	if out.AuditEvents, err = s.q.ListAuditEventsForUser(ctx, dbgen.ListAuditEventsForUserParams{UserID: userID.String(), ProjectID: mustProject(ctx)}); err != nil {
		return nil, fmt.Errorf("service: list audit events: %w", err)
	}
	return out, nil
}
