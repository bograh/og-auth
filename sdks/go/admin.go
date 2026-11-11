package ogauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AdminClient calls the Og-Auth Admin API with an API key.
//
// Requests that fail with a network error, 429 or 5xx are retried with
// backoff. Create calls send an Idempotency-Key, so a retry after a timeout
// cannot create a duplicate.
type AdminClient struct {
	baseURL    string
	apiKey     string
	http       *http.Client
	maxRetries int
	backoff    time.Duration
	project    string

	Users    *UsersService
	Sessions *SessionsService
	APIKeys  *APIKeysService
	Orgs     *OrgsService
	Projects *ProjectsService
}

// AdminOption customises an AdminClient.
type AdminOption func(*AdminClient)

// WithHTTPClient sets the HTTP client. Default: 30 s timeout.
func WithHTTPClient(c *http.Client) AdminOption { return func(a *AdminClient) { a.http = c } }

// WithRetries sets how many times a failed request is retried. Default 3.
func WithRetries(n int) AdminOption { return func(a *AdminClient) { a.maxRetries = max(n, 0) } }

// WithProject makes every call act in a project, by ID or slug (the
// Og-Auth-Project header). An API key already acts in its own project; this
// is for default-project keys holding projects:manage.
func WithProject(ref string) AdminOption { return func(a *AdminClient) { a.project = ref } }

// ForProject returns a client like a that acts in another project. It
// shares a's HTTP client.
func (a *AdminClient) ForProject(ref string) *AdminClient {
	c := *a
	c.project = ref
	c.wire()
	return &c
}

func (a *AdminClient) wire() {
	a.Users, a.Sessions, a.APIKeys, a.Orgs = &UsersService{a}, &SessionsService{a}, &APIKeysService{a}, &OrgsService{a}
	a.Projects = &ProjectsService{a}
}

// NewAdminClient returns a client for the Og-Auth server at issuer.
func NewAdminClient(issuer, apiKey string, opts ...AdminOption) (*AdminClient, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("ogauth: issuer must be the http(s) URL of your Og-Auth server")
	}
	if apiKey == "" {
		return nil, errors.New("ogauth: an API key is required")
	}
	a := &AdminClient{
		baseURL: strings.TrimRight(issuer, "/"), apiKey: apiKey,
		http: &http.Client{Timeout: 30 * time.Second}, maxRetries: 3, backoff: 200 * time.Millisecond,
	}
	for _, o := range opts {
		o(a)
	}
	a.wire()
	return a, nil
}

// APIError is an error response from Og-Auth (RFC 9457 problem details).
type APIError struct {
	Status    int          `json:"status"`
	Code      string       `json:"code"`
	Title     string       `json:"title"`
	Detail    string       `json:"detail"`
	RequestID string       `json:"request_id"`
	Fields    []FieldError `json:"errors"`
}

// FieldError is a validation problem with one input field.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = e.Title
	}
	if len(e.Fields) > 0 {
		msg += " (" + e.Fields[0].Field + ": " + e.Fields[0].Message + ")"
	}
	return fmt.Sprintf("ogauth: %s [%d %s]", msg, e.Status, e.Code)
}

// IsNotFound reports whether err is a 404 from Og-Auth.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func newIdempotencyKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// do sends a request, retrying transient failures. out may be nil.
func (a *AdminClient) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("ogauth: encode request: %w", err)
		}
	}
	target := a.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	// One key for all attempts of this call: that is what makes a retried
	// POST safe.
	idemKey := ""
	if method == http.MethodPost {
		idemKey = newIdempotencyKey()
	}

	var lastErr error
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+a.apiKey)
		req.Header.Set("Accept", "application/json")
		if a.project != "" {
			req.Header.Set("Og-Auth-Project", a.project)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}

		wait := a.backoff << attempt
		res, err := a.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Never include err's text: it can contain the request URL.
			lastErr = errors.New("ogauth: request to Og-Auth failed")
		} else {
			raw, readErr := io.ReadAll(io.LimitReader(res.Body, 16<<20))
			_ = res.Body.Close()
			switch {
			case readErr != nil:
				lastErr = errors.New("ogauth: reading the response failed")
			case res.StatusCode >= 200 && res.StatusCode < 300:
				if out == nil || len(raw) == 0 {
					return nil
				}
				if err := json.Unmarshal(raw, out); err != nil {
					return fmt.Errorf("ogauth: decode response: %w", err)
				}
				return nil
			default:
				apiErr := &APIError{Status: res.StatusCode, Title: http.StatusText(res.StatusCode)}
				_ = json.Unmarshal(raw, apiErr)
				apiErr.Status = res.StatusCode
				if res.StatusCode != http.StatusTooManyRequests && res.StatusCode < 500 {
					return apiErr // the request itself is wrong; retrying cannot help
				}
				lastErr = apiErr
				if secs, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && secs > 0 {
					wait = min(time.Duration(secs)*time.Second, 30*time.Second)
				}
			}
		}
		if attempt >= a.maxRetries {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// User is a user as seen by the Admin API.
type User struct {
	ID              string         `json:"id"`
	Email           string         `json:"email"`
	EmailVerified   bool           `json:"email_verified"`
	Phone           *string        `json:"phone,omitempty"`
	DisplayName     *string        `json:"display_name,omitempty"`
	AvatarURL       *string        `json:"avatar_url,omitempty"`
	Locale          *string        `json:"locale,omitempty"`
	Status          string         `json:"status"`
	MFAEnabled      bool           `json:"mfa_enabled"`
	AdminRole       *string        `json:"admin_role,omitempty"`
	PublicMetadata  map[string]any `json:"public_metadata"`
	PrivateMetadata map[string]any `json:"private_metadata"`
	ServerMetadata  map[string]any `json:"server_metadata"`
	Identities      []Identity     `json:"identities,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	DeletedAt       *time.Time     `json:"deleted_at,omitempty"`
}

// Identity is a sign-in method linked to a user.
type Identity struct {
	ID            string    `json:"id"`
	Provider      string    `json:"provider"`
	ProviderEmail *string   `json:"provider_email,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Session is one signed-in device.
type Session struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	AppID         string     `json:"app_id"`
	AMR           []string   `json:"amr"`
	IP            *string    `json:"ip,omitempty"`
	UserAgent     *string    `json:"user_agent,omitempty"`
	DeviceLabel   *string    `json:"device_label,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	LastActiveAt  time.Time  `json:"last_active_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason *string    `json:"revoked_reason,omitempty"`
}

// UsersService manages users.
type UsersService struct{ c *AdminClient }

// ListUsersParams filters and pages the user list.
type ListUsersParams struct {
	// Query matches a user ID exactly or an email by prefix.
	Query    string
	Status   string
	Provider string
	Limit    int
	// Cursor is the NextCursor of the previous page.
	Cursor string
}

// UserPage is one page of users. NextCursor is empty on the last page.
type UserPage struct {
	Data       []User `json:"data"`
	NextCursor string `json:"next_cursor"`
}

// List returns a page of users, newest first.
func (s *UsersService) List(ctx context.Context, p ListUsersParams) (*UserPage, error) {
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	set("q", p.Query)
	set("status", p.Status)
	set("provider", p.Provider)
	set("cursor", p.Cursor)
	if p.Limit > 0 {
		q.Set("limit", strconv.Itoa(p.Limit))
	}
	var page UserPage
	return &page, s.c.do(ctx, http.MethodGet, "/v1/admin/users", q, nil, &page)
}

// Get returns one user.
func (s *UsersService) Get(ctx context.Context, id string) (*User, error) {
	var u User
	return &u, s.c.do(ctx, http.MethodGet, "/v1/admin/users/"+url.PathEscape(id), nil, nil, &u)
}

// CreateUserParams describes a new user.
type CreateUserParams struct {
	Email string `json:"email"`
	// Password is optional; without one the user signs in another way or
	// sets a password through the reset flow.
	Password        string         `json:"password,omitempty"`
	EmailVerified   bool           `json:"email_verified,omitempty"`
	DisplayName     string         `json:"display_name,omitempty"`
	Phone           string         `json:"phone,omitempty"`
	Locale          string         `json:"locale,omitempty"`
	PublicMetadata  map[string]any `json:"public_metadata,omitempty"`
	PrivateMetadata map[string]any `json:"private_metadata,omitempty"`
	ServerMetadata  map[string]any `json:"server_metadata,omitempty"`
}

// Create creates a user.
func (s *UsersService) Create(ctx context.Context, p CreateUserParams) (*User, error) {
	var u User
	return &u, s.c.do(ctx, http.MethodPost, "/v1/admin/users", nil, p, &u)
}

// UpdateUserParams changes a user. Nil fields are left unchanged.
type UpdateUserParams struct {
	Email         *string `json:"email,omitempty"`
	EmailVerified *bool   `json:"email_verified,omitempty"`
	DisplayName   *string `json:"display_name,omitempty"`
	Phone         *string `json:"phone,omitempty"`
	Locale        *string `json:"locale,omitempty"`
	// Status is "active", "locked" or "disabled". Disabling or locking
	// revokes every session.
	Status          *string        `json:"status,omitempty"`
	PublicMetadata  map[string]any `json:"public_metadata,omitempty"`
	PrivateMetadata map[string]any `json:"private_metadata,omitempty"`
	ServerMetadata  map[string]any `json:"server_metadata,omitempty"`
}

// Update changes a user.
func (s *UsersService) Update(ctx context.Context, id string, p UpdateUserParams) (*User, error) {
	var u User
	return &u, s.c.do(ctx, http.MethodPatch, "/v1/admin/users/"+url.PathEscape(id), nil, p, &u)
}

// Disable disables a user and revokes their sessions.
func (s *UsersService) Disable(ctx context.Context, id string) (*User, error) {
	status := "disabled"
	return s.Update(ctx, id, UpdateUserParams{Status: &status})
}

// Enable re-enables a disabled or locked user.
func (s *UsersService) Enable(ctx context.Context, id string) (*User, error) {
	status := "active"
	return s.Update(ctx, id, UpdateUserParams{Status: &status})
}

// Delete soft-deletes a user. With hard set, their personal data is erased.
func (s *UsersService) Delete(ctx context.Context, id string, hard bool) error {
	q := url.Values{}
	if hard {
		q.Set("hard", "true")
	}
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/users/"+url.PathEscape(id), q, nil, nil)
}

// SessionsService manages sessions.
type SessionsService struct{ c *AdminClient }

// ListForUser returns a user's sessions; includeRevoked adds ended ones.
func (s *SessionsService) ListForUser(ctx context.Context, userID string, includeRevoked bool) ([]Session, error) {
	q := url.Values{}
	if includeRevoked {
		q.Set("include_revoked", "true")
	}
	var out struct {
		Data []Session `json:"data"`
	}
	return out.Data, s.c.do(ctx, http.MethodGet, "/v1/admin/users/"+url.PathEscape(userID)+"/sessions", q, nil, &out)
}

// Revoke ends one session.
func (s *SessionsService) Revoke(ctx context.Context, sessionID string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/sessions/"+url.PathEscape(sessionID), nil, nil, nil)
}

// RevokeAllForUser ends every session of a user.
func (s *SessionsService) RevokeAllForUser(ctx context.Context, userID string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/users/"+url.PathEscape(userID)+"/sessions", nil, nil, nil)
}

// APIKey describes an API key. The secret is only available from Create.
type APIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// CreatedAPIKey is a new API key with its secret, which is shown once.
type CreatedAPIKey struct {
	APIKey APIKey `json:"api_key"`
	// Key is the secret. Store it securely; it cannot be retrieved again.
	Key string `json:"key"`
}

// APIKeysService manages API keys.
type APIKeysService struct{ c *AdminClient }

// Create creates an API key. expiresAt may be nil for a key that does not expire.
func (s *APIKeysService) Create(ctx context.Context, name string, scopes []string, expiresAt *time.Time) (*CreatedAPIKey, error) {
	body := map[string]any{"name": name, "scopes": scopes}
	if expiresAt != nil {
		body["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	var out CreatedAPIKey
	return &out, s.c.do(ctx, http.MethodPost, "/v1/admin/api-keys", nil, body, &out)
}

// List returns every API key, without secrets.
func (s *APIKeysService) List(ctx context.Context) ([]APIKey, error) {
	var out struct {
		Data []APIKey `json:"data"`
	}
	return out.Data, s.c.do(ctx, http.MethodGet, "/v1/admin/api-keys", nil, nil, &out)
}

// Revoke revokes an API key.
func (s *APIKeysService) Revoke(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/api-keys/"+url.PathEscape(id), nil, nil, nil)
}

// ResetMFA removes a user's authenticator apps, passkeys and recovery codes.
func (s *UsersService) ResetMFA(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodPost, "/v1/admin/users/"+url.PathEscape(id)+"/reset-mfa", nil, nil, nil)
}

// ForcePasswordReset removes the password and emails a reset link that
// opens appID's App URL.
func (s *UsersService) ForcePasswordReset(ctx context.Context, id, appID string) error {
	return s.c.do(ctx, http.MethodPost, "/v1/admin/users/"+url.PathEscape(id)+"/force-reset", nil, map[string]string{"app_id": appID}, nil)
}

// Introspection is the RFC 7662 answer for a token.
type Introspection struct {
	Active    bool     `json:"active"`
	TokenType string   `json:"token_type"`
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	SessionID string   `json:"sid"`
	ExpiresAt int64    `json:"exp"`
	OrgID     string   `json:"org_id"`
	Roles     []string `json:"roles"`
	Perms     []string `json:"perms"`
}

// Introspect asks Og-Auth whether a token is valid right now (REV-7). It
// reflects revocation exactly but costs a network call; prefer a Verifier.
func (a *AdminClient) Introspect(ctx context.Context, token string) (*Introspection, error) {
	var out Introspection
	return &out, a.do(ctx, http.MethodPost, "/v1/admin/introspect", nil, map[string]string{"token": token}, &out)
}

// Organization is a tenant (USR-10).
type Organization struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Slug     string         `json:"slug"`
	Metadata map[string]any `json:"metadata"`
	// RequiresMFA means members must use two-step verification (AUTH-11).
	RequiresMFA bool      `json:"requires_mfa"`
	CreatedAt   time.Time `json:"created_at"`
}

// Member is a user's membership of an organization.
type Member struct {
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	DisplayName *string   `json:"display_name,omitempty"`
	Role        string    `json:"role"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// OrgsService manages organizations and their members.
type OrgsService struct{ c *AdminClient }

// Create creates an organization.
func (s *OrgsService) Create(ctx context.Context, name, slug string, metadata map[string]any) (*Organization, error) {
	body := map[string]any{"name": name, "slug": slug}
	if metadata != nil {
		body["metadata"] = metadata
	}
	var out Organization
	return &out, s.c.do(ctx, http.MethodPost, "/v1/admin/orgs", nil, body, &out)
}

// Get returns an organization.
func (s *OrgsService) Get(ctx context.Context, id string) (*Organization, error) {
	var out Organization
	return &out, s.c.do(ctx, http.MethodGet, "/v1/admin/orgs/"+url.PathEscape(id), nil, nil, &out)
}

// List returns organizations, optionally filtered by slug prefix or name.
func (s *OrgsService) List(ctx context.Context, query string) ([]Organization, error) {
	q := url.Values{}
	if query != "" {
		q.Set("q", query)
	}
	var out struct {
		Data []Organization `json:"data"`
	}
	return out.Data, s.c.do(ctx, http.MethodGet, "/v1/admin/orgs", q, nil, &out)
}

// Delete deletes an organization and revokes the sessions acting for it.
func (s *OrgsService) Delete(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/orgs/"+url.PathEscape(id), nil, nil, nil)
}

// SetMember adds a user to the organization with role, or changes their role.
func (s *OrgsService) SetMember(ctx context.Context, orgID, userID, role string) error {
	return s.c.do(ctx, http.MethodPut, "/v1/admin/orgs/"+url.PathEscape(orgID)+"/members/"+url.PathEscape(userID), nil, map[string]string{"role": role}, nil)
}

// RemoveMember removes a user and ends their sessions acting for the organization.
func (s *OrgsService) RemoveMember(ctx context.Context, orgID, userID string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/orgs/"+url.PathEscape(orgID)+"/members/"+url.PathEscape(userID), nil, nil, nil)
}

// Members lists an organization's members.
func (s *OrgsService) Members(ctx context.Context, orgID string) ([]Member, error) {
	var out struct {
		Data []Member `json:"data"`
	}
	return out.Data, s.c.do(ctx, http.MethodGet, "/v1/admin/orgs/"+url.PathEscape(orgID)+"/members", nil, nil, &out)
}

// Project is an isolated user pool (multi-project tenancy).
type Project struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProjectsService manages projects. Creating, renaming and deleting need a
// default-project key with the projects:manage scope.
type ProjectsService struct{ c *AdminClient }

// List returns every project (a project's own key sees only its project).
func (s *ProjectsService) List(ctx context.Context) ([]Project, error) {
	var out struct {
		Data []Project `json:"data"`
	}
	err := s.c.do(ctx, http.MethodGet, "/v1/admin/projects", nil, nil, &out)
	return out.Data, err
}

// Create makes an empty project. The slug is permanent.
func (s *ProjectsService) Create(ctx context.Context, slug, name string) (*Project, error) {
	var out Project
	err := s.c.do(ctx, http.MethodPost, "/v1/admin/projects", nil, map[string]any{"slug": slug, "name": name}, &out)
	return &out, err
}

// Rename changes a project's display name.
func (s *ProjectsService) Rename(ctx context.Context, id, name string) (*Project, error) {
	var out Project
	err := s.c.do(ctx, http.MethodPatch, "/v1/admin/projects/"+url.PathEscape(id), nil, map[string]any{"name": name}, &out)
	return &out, err
}

// Delete removes a project and everything in it. Its users are signed out.
func (s *ProjectsService) Delete(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodDelete, "/v1/admin/projects/"+url.PathEscape(id), nil, nil, nil)
}
