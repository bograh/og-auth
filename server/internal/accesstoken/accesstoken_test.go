package accesstoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/keys"
)

type staticKeys struct {
	key *keys.SigningKey
	set *jose.JSONWebKeySet
}

func (k staticKeys) SignerFor(context.Context, uuid.UUID) (*keys.SigningKey, error) {
	return k.key, nil
}
func (k staticKeys) Lookup(_ context.Context, kid string) (jose.JSONWebKey, uuid.UUID, bool, error) {
	if m := k.set.Key(kid); len(m) == 1 {
		return m[0], keys.Shared, true, nil
	}
	return jose.JSONWebKey{}, keys.Shared, false, nil
}

// rings is a KeySource with a shared ring and one project ring.
type rings struct {
	shared, project staticKeys
	projectID       uuid.UUID
}

func (r rings) SignerFor(_ context.Context, ring uuid.UUID) (*keys.SigningKey, error) {
	if ring == r.projectID {
		return r.project.key, nil
	}
	return r.shared.key, nil
}

func (r rings) Lookup(ctx context.Context, kid string) (jose.JSONWebKey, uuid.UUID, bool, error) {
	if k, _, ok, _ := r.project.Lookup(ctx, kid); ok {
		return k, r.projectID, true, nil
	}
	return r.shared.Lookup(ctx, kid)
}

// issuers gives projectID its own issuer.
type issuers struct{ projectID uuid.UUID }

func (i issuers) IssuerFor(_ context.Context, p uuid.UUID) (string, uuid.UUID) {
	if p == i.projectID {
		return "https://auth.example.com/p/acme", p
	}
	return "https://auth.example.com", keys.Shared
}

func (i issuers) RingIssuers(_ context.Context, ring uuid.UUID) []string {
	if ring != i.projectID {
		return nil
	}
	return []string{"https://auth.example.com/p/acme"}
}

func TestProjectIssuers(t *testing.T) {
	acme := uuid.New()
	svc := New(rings{shared: edKeys(t, "shared"), project: edKeys(t, "acme"), projectID: acme}, "https://auth.example.com", func() time.Time { return t0 })
	svc.SetIssuers(issuers{projectID: acme})

	c := claims()
	c.ProjectID = acme
	tok, err := svc.Issue(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Verify(context.Background(), tok)
	if err != nil || got.ProjectID != acme {
		t.Fatalf("own-issuer token: %v %v", got, err)
	}
	if hdr := strings.Split(tok, ".")[0]; !strings.Contains(decodeSegment(t, hdr), `"kid":"acme"`) {
		t.Fatal("signed with the shared ring")
	}
	if p := decodeSegment(t, strings.Split(tok, ".")[1]); !strings.Contains(p, `"iss":"https://auth.example.com/p/acme"`) {
		t.Fatalf("issuer: %s", p)
	}

	other := claims()
	other.ProjectID = uuid.New()
	tok, _ = svc.Issue(context.Background(), other)
	if p := decodeSegment(t, strings.Split(tok, ".")[1]); !strings.Contains(p, `"iss":"https://auth.example.com"`) {
		t.Fatalf("shared issuer: %s", p)
	}
	if _, err := svc.Verify(context.Background(), tok); err != nil {
		t.Fatal(err)
	}

	// A project's key can't vouch for another project's token.
	sneaky := claims()
	sneaky.ProjectID = uuid.New()
	acmeOnly := New(staticKeys{key: svc.keys.(rings).project.key, set: svc.keys.(rings).project.set}, "https://auth.example.com/p/acme", func() time.Time { return t0 })
	tok, _ = acmeOnly.Issue(context.Background(), sneaky) // acme's key, acme's issuer, another pid
	if _, err := svc.Verify(context.Background(), tok); err == nil {
		t.Fatal("a project key signed a token for another project")
	}
}

func decodeSegment(t *testing.T, seg string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func edKeys(t *testing.T, kid string) staticKeys {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return staticKeys{
		key: &keys.SigningKey{KID: kid, Alg: "EdDSA", Signer: priv},
		set: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: kid, Algorithm: "EdDSA", Use: "sig"}}},
	}
}

var t0 = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func claims() Claims {
	return Claims{
		Subject: uuid.New(), Audience: uuid.New(), SessionID: uuid.New(),
		IssuedAt: t0, ExpiresAt: t0.Add(10 * time.Minute), AuthTime: t0.Add(-time.Hour), AMR: []string{"pwd", "otp"},
	}
}

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestIssueAndVerify(t *testing.T) {
	ks := edKeys(t, "k1")
	svc := New(ks, "https://auth.example.com", at(t0.Add(time.Minute)))
	in := claims()
	token, err := svc.Issue(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Subject != in.Subject || got.Audience != in.Audience || got.SessionID != in.SessionID ||
		!got.IssuedAt.Equal(in.IssuedAt) || !got.ExpiresAt.Equal(in.ExpiresAt) || !got.AuthTime.Equal(in.AuthTime) ||
		strings.Join(got.AMR, ",") != "pwd,otp" || got.ID == "" {
		t.Fatalf("claims round trip mismatch: %+v", got)
	}

	// Authorization and impersonation claims round-trip too.
	org, operator := uuid.New(), uuid.New()
	rich := claims()
	rich.ACR, rich.OrgID, rich.ActorID = "aal2", &org, &operator
	rich.Roles, rich.Permissions = []string{"admin"}, []string{"billing:read"}
	richToken, _ := svc.Issue(context.Background(), rich)
	gotRich, err := svc.Verify(context.Background(), richToken)
	if err != nil || gotRich.ACR != "aal2" || *gotRich.OrgID != org || *gotRich.ActorID != operator ||
		gotRich.Roles[0] != "admin" || gotRich.Permissions[0] != "billing:read" {
		t.Fatalf("rich claims: %+v %v", gotRich, err)
	}
	richPayload, _ := base64.RawURLEncoding.DecodeString(strings.Split(richToken, ".")[1])
	for _, name := range []string{`"org_id"`, `"roles"`, `"perms"`, `"acr"`, `"act":{"sub"`} {
		if !strings.Contains(string(richPayload), name) {
			t.Errorf("claim %s missing from token", name)
		}
	}

	// The wire format carries the PRD §6.3 claim names.
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	var raw map[string]any
	_ = json.Unmarshal(payload, &raw)
	for _, name := range []string{"iss", "sub", "aud", "sid", "iat", "exp", "jti", "auth_time", "amr"} {
		if _, ok := raw[name]; !ok {
			t.Errorf("claim %q missing from token", name)
		}
	}
}

func TestES256(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ks := staticKeys{
		key: &keys.SigningKey{KID: "ec", Alg: "ES256", Signer: priv},
		set: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, KeyID: "ec", Algorithm: "ES256"}}},
	}
	svc := New(ks, "iss", at(t0))
	token, err := svc.Issue(context.Background(), claims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	ks := edKeys(t, "k1")
	ctx := context.Background()
	svc := New(ks, "https://auth.example.com", at(t0.Add(time.Minute)))
	good, _ := svc.Issue(ctx, claims())
	parts := strings.Split(good, ".")

	// A token from another issuer's key that reuses our kid.
	attacker := edKeys(t, "k1")
	forged, _ := New(attacker, "https://auth.example.com", at(t0)).Issue(ctx, claims())

	// An unsigned ("alg":"none") token with our payload.
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"k1"}`)) + "." + parts[1] + "."

	// A JWT signed by the right key but not typed as an access token.
	plainSigner, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: ks.key.Signer, KeyID: "k1"}}, nil)
	wrongType, _ := jwt.Signed(plainSigner).Claims(jwt.Claims{Issuer: "https://auth.example.com", Subject: uuid.NewString(),
		Expiry: jwt.NewNumericDate(t0.Add(time.Hour)), IssuedAt: jwt.NewNumericDate(t0)}).Serialize()

	// HS256 signed with the public key bytes (algorithm confusion).
	pubBytes := []byte(ks.set.Keys[0].Key.(ed25519.PublicKey))
	hsSigner, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: pubBytes},
		(&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "k1"))
	confused, _ := jwt.Signed(hsSigner).Claims(jwt.Claims{Issuer: "https://auth.example.com"}).Serialize()

	cases := map[string]string{
		"empty":               "",
		"garbage":             "not.a.jwt",
		"tampered payload":    parts[0] + "." + flipByte(parts[1]) + "." + parts[2],
		"tampered signature":  parts[0] + "." + parts[1] + "." + flipByte(parts[2]),
		"forged with own key": forged,
		"alg none":            none,
		"wrong typ":           wrongType,
		"alg confusion":       confused,
	}
	for name, token := range cases {
		if _, err := svc.Verify(ctx, token); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}

	if _, err := New(ks, "https://auth.example.com", at(t0.Add(10*time.Minute))).Verify(ctx, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("expired token: got %v", err)
	}
	// iat may lead the clock by under a second (tokens minted right after a
	// "revoke all"), but not by more.
	if _, err := New(ks, "https://auth.example.com", at(t0.Add(-900*time.Millisecond))).Verify(ctx, good); err != nil {
		t.Errorf("token with iat 0.9s ahead rejected: %v", err)
	}
	if _, err := New(ks, "https://auth.example.com", at(t0.Add(-5*time.Second))).Verify(ctx, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("token issued 5s in the future accepted: %v", err)
	}
	if _, err := New(ks, "https://other.example.com", at(t0.Add(time.Minute))).Verify(ctx, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("wrong issuer: got %v", err)
	}
	// A key that is no longer published cannot verify.
	if _, err := New(edKeys(t, "k2"), "https://auth.example.com", at(t0.Add(time.Minute))).Verify(ctx, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kid: got %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ks := staticKeys{
		key: &keys.SigningKey{KID: "k", Alg: "EdDSA", Signer: priv},
		set: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "k", Algorithm: "EdDSA"}}},
	}
	svc := New(ks, "iss", at(t0))
	good, _ := svc.Issue(context.Background(), claims())
	f.Add(good)
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, token string) {
		c, err := svc.Verify(context.Background(), token)
		if err == nil && token != good {
			// Only re-encodings of the genuine token may verify.
			if c == nil || !strings.HasPrefix(token, good[:20]) {
				t.Fatalf("unexpected token verified: %q", token)
			}
		}
	})
}

// flipByte changes one decoded byte of a base64url segment. Editing the
// encoded text directly is not enough: the final character's low bits are
// padding, so some edits decode to the same bytes.
func flipByte(segment string) string {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil || len(raw) == 0 {
		panic("flipByte: bad segment")
	}
	raw[len(raw)/2] ^= 0x01
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestIDTokens(t *testing.T) {
	ks := edKeys(t, "k1")
	svc := New(ks, "https://auth.example.com", at(t0.Add(time.Minute)))
	sub, client, sid := uuid.New(), uuid.New(), uuid.New()
	tok, err := svc.IssueIDToken(context.Background(), IDToken{
		Subject: sub, Audience: client, SessionID: sid, IssuedAt: t0, ExpiresAt: t0.Add(5 * time.Minute),
		AuthTime: t0.Add(-time.Minute), Nonce: "n-0S6", AMR: []string{"pwd"}, ACR: "aal1",
		Extra: map[string]any{"email": "ama@example.com", "iss": "https://evil.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(tok, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	if typ := parsed.Headers[0].ExtraHeaders[jose.HeaderType]; typ != "JWT" {
		t.Fatalf("typ %v", typ)
	}
	var got map[string]any
	if err := parsed.Claims(ks.set.Keys[0].Key, &got); err != nil {
		t.Fatal(err)
	}
	// Extra claims can never override the protocol claims.
	if got["iss"] != "https://auth.example.com" || got["sub"] != sub.String() || got["aud"] != client.String() ||
		got["nonce"] != "n-0S6" || got["email"] != "ama@example.com" || got["sid"] != sid.String() {
		t.Fatalf("id token claims: %v", got)
	}
	// An ID token is not an access token.
	if _, err := svc.Verify(context.Background(), tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an ID token verified as an access token: %v", err)
	}

	// Access tokens carry the granted scope.
	c := claims()
	c.Scope = "openid email"
	at, _ := svc.Issue(context.Background(), c)
	if v, err := svc.Verify(context.Background(), at); err != nil || v.Scope != "openid email" {
		t.Fatalf("scope round trip: %+v %v", v, err)
	}
}

func TestCustomClaimsNeverOverrideStandardOnes(t *testing.T) {
	ks := edKeys(t, "k1")
	svc := New(ks, "https://auth.example.com", at(t0.Add(time.Minute)))
	c := claims()
	c.Custom = map[string]any{"tenant": "t-42", "sub": "someone-else", "iss": "https://evil.example"}
	tok, err := svc.Issue(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	var raw map[string]any
	_ = json.Unmarshal(payload, &raw)
	if raw["tenant"] != "t-42" || raw["sub"] != c.Subject.String() || raw["iss"] != "https://auth.example.com" {
		t.Fatalf("claims: %v", raw)
	}
	if v, err := svc.Verify(context.Background(), tok); err != nil || v.Subject != c.Subject {
		t.Fatalf("verify: %+v %v", v, err)
	}
}

func TestMachineTokensNeverPassForUsers(t *testing.T) {
	ks := edKeys(t, "k1")
	svc := New(ks, "https://auth.example.com", at(t0.Add(time.Minute)))
	client := uuid.New()
	token, err := svc.IssueMachine(context.Background(), MachineClaims{
		ClientID: client, Audience: "https://api.example.com", Scope: "invoices:read", ProjectID: uuid.New(),
		IssuedAt: t0, ExpiresAt: t0.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(token, allowedAlgs)
	if err != nil {
		t.Fatal(err)
	}
	if typ := parsed.Headers[0].ExtraHeaders[jose.HeaderType]; typ != tokenType {
		t.Fatalf("typ = %v", typ)
	}
	var m map[string]any
	if err := parsed.UnsafeClaimsWithoutVerification(&m); err != nil {
		t.Fatal(err)
	}
	if m["sub"] != client.String() || m["client_id"] != client.String() || m["aud"] != "https://api.example.com" || m["scope"] != "invoices:read" {
		t.Fatalf("claims: %v", m)
	}
	for _, k := range []string{"sid", "amr", "auth_time", "roles"} {
		if _, ok := m[k]; ok {
			t.Errorf("machine token carries %s", k)
		}
	}
	// No session: the server refuses it as a user's token.
	if _, err := svc.Verify(context.Background(), token); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify accepted a machine token: %v", err)
	}
}
