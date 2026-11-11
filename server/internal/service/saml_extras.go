package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// SAML service provider additions (GAP-026): a key pair per connection
// (signed AuthnRequests, encrypted assertions, signed logout responses),
// IdP-initiated sign-in with replay protection, and single logout.

func spKeyAAD(id uuid.UUID) []byte { return []byte("saml_sp:" + id.String()) }

// newSPKey makes an RSA key and a self-signed certificate for a connection.
// IdPs only use the certificate's public key, so self-signed is normal.
func newSPKey(entityID string, now time.Time) (der []byte, certPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: truncate(entityID, 64)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	der, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})), nil
}

// ensureSPKey gives a connection its key pair the first time it is saved.
func (s *Service) ensureSPKey(ctx context.Context, t *txScope, c dbgen.SamlConnection) error {
	if c.SpPrivateKeyEncrypted != nil {
		return nil
	}
	der, certPEM, err := newSPKey(s.samlEntityID(c.ID), s.now())
	if err != nil {
		return fmt.Errorf("service: generate SP key: %w", err)
	}
	defer clear(der)
	sealed, err := s.Sealer.Seal(ctx, der, spKeyAAD(c.ID))
	if err != nil {
		return err
	}
	return t.q.SetSAMLSPKey(ctx, dbgen.SetSAMLSPKeyParams{ID: c.ID, ProjectID: c.ProjectID, SpPrivateKeyEncrypted: sealed, SpCertificate: &certPEM})
}

// spKeyStore opens a connection's SP key, or nil if it has none yet.
func (s *Service) spKeyStore(ctx context.Context, c dbgen.SamlConnection) (dsig.X509KeyStore, error) {
	if c.SpPrivateKeyEncrypted == nil || c.SpCertificate == nil {
		return nil, nil //nolint:nilnil // a connection saved before keys existed
	}
	der, err := s.Sealer.Open(ctx, c.SpPrivateKeyEncrypted, spKeyAAD(c.ID))
	if err != nil {
		return nil, fmt.Errorf("service: open SP key: %w", err)
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("service: parse SP key: %w", err)
	}
	block, _ := pem.Decode([]byte(*c.SpCertificate))
	if block == nil {
		return nil, fmt.Errorf("service: SP certificate is not PEM")
	}
	return dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}), nil
}

func (s *Service) samlSLO(id uuid.UUID) string { return s.samlEntityID(id) + "/slo" }

// certFingerprint is a certificate's SHA-256 fingerprint, AA:BB:… style.
func certFingerprint(raw string) string {
	cert, err := parseCertificate(raw)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// checkSAMLOptions validates the IdP-initiated and logout settings.
func (s *Service) checkSAMLOptions(ctx context.Context, project uuid.UUID, in *SAMLConnectionInput) *Error {
	if in.IDPSLOURL != nil && *in.IDPSLOURL != "" {
		if u, err := url.Parse(*in.IDPSLOURL); err != nil || u.Host == "" || !s.ssoURLSchemeAllowed(u) {
			return validationError(FieldError{Field: "idp_slo_url", Message: "Enter the IdP’s single logout URL (https)."})
		}
	} else {
		in.IDPSLOURL = nil
	}
	if in.IDPInitiatedAppID == nil {
		in.IDPInitiatedRedirectURI = nil
		return nil
	}
	app, err := s.q.GetProjectApp(ctx, dbgen.GetProjectAppParams{ID: *in.IDPInitiatedAppID, ProjectID: project})
	if err != nil || !cookieMode(app) {
		return validationError(FieldError{Field: "idp_initiated_app_id", Message: "Choose a browser app (spa or web) in this project."})
	}
	if in.IDPInitiatedRedirectURI == nil || !slices.Contains(app.RedirectUris, *in.IDPInitiatedRedirectURI) {
		return validationError(FieldError{Field: "idp_initiated_redirect_uri", Message: "Choose one of the app’s redirect URIs."})
	}
	return nil
}

// --- IdP-initiated sign-in -------------------------------------------------

var errSAMLReplay = fmt.Errorf("assertion already used")

// claimAssertion records an unsolicited assertion's ID until it expires, so
// a captured response can't be posted a second time.
func (s *Service) claimAssertion(ctx context.Context, conn uuid.UUID, assertionID string, notOnOrAfter time.Time) error {
	if assertionID == "" || len(assertionID) > 256 {
		return errSAMLReplay
	}
	ttl := time.Until(notOnOrAfter) + 5*time.Minute
	ttl = min(max(ttl, 5*time.Minute), 24*time.Hour)
	ok, err := s.Redis.SetNX(ctx, "saml:assertion:"+conn.String()+":"+assertionID, 1, ttl).Result()
	if err != nil {
		return err
	}
	if !ok {
		return errSAMLReplay
	}
	return nil
}

// --- single logout ---------------------------------------------------------

// SAMLLogoutResult is what the SLO endpoint answers: a form posting the
// LogoutResponse to the IdP, or nothing to post (no SLO URL configured).
type SAMLLogoutResult struct {
	PostURL      string
	SAMLResponse string
	RelayState   string
}

var errBadLogoutRequest = newError(http.StatusBadRequest, "invalid_logout_request", "This sign-out request couldn’t be verified.")

// CompleteSAMLLogout handles an IdP's signed LogoutRequest: the user's
// federated sessions end, and a signed LogoutResponse goes back.
func (s *Service) CompleteSAMLLogout(ctx context.Context, meta RequestMeta, connectionID uuid.UUID, samlRequest, relayState string) (*SAMLLogoutResult, error) {
	if err := s.allowIP(ctx, "saml:slo", meta, 60); err != nil {
		return nil, err
	}
	if samlRequest == "" || len(samlRequest) > maxSAMLResponse || len(relayState) > 1024 {
		return nil, errBadLogoutRequest
	}
	conn, err := s.q.GetSAMLConnectionAnyProject(ctx, connectionID)
	if err != nil || !conn.Enabled {
		return nil, errBadLogoutRequest
	}
	ctx = WithProject(ctx, conn.ProjectID)
	sp, err := s.samlSP(ctx, conn)
	if err != nil {
		return nil, err
	}
	req, err := sp.ValidateEncodedLogoutRequestPOST(samlRequest)
	if err != nil || req.Issuer == nil || req.Issuer.Value != conn.IdpEntityID || req.NameID == nil {
		s.Logger.WarnContext(ctx, "saml logout request refused", "connection_id", connectionID, "err", err)
		return nil, errBadLogoutRequest
	}
	if time.Since(req.IssueInstant) > 10*time.Minute || time.Until(req.IssueInstant) > 2*time.Minute {
		return nil, errBadLogoutRequest
	}
	status := saml2.StatusCodeSuccess
	identity, err := s.q.GetIdentityByProviderSubject(ctx, dbgen.GetIdentityByProviderSubjectParams{
		ProjectID: conn.ProjectID, Provider: samlProviderPrefix + conn.ID.String(), ProviderSubject: strings.TrimSpace(req.NameID.Value)})
	if err == nil {
		now := s.now()
		reason := ReasonUserLogout
		err = s.inTx(ctx, func(t *txScope) error {
			ids, err := t.q.RevokeUserFederatedSessions(ctx, dbgen.RevokeUserFederatedSessionsParams{UserID: identity.UserID, ProjectID: conn.ProjectID, Now: &now, Reason: &reason})
			if err != nil {
				return err
			}
			for _, id := range ids {
				t.emit(ctx, EventSessionRevoked, map[string]any{"session_id": id, "user_id": identity.UserID, "reason": reason})
			}
			t.onCommit(func(ctx context.Context) {
				s.publishSessionRevocations(ctx, conn.ProjectID, ids, reason)
				s.audit(ctx, meta, auditEntry{Actor: Actor{Type: "system", ID: "saml:" + conn.ID.String()}, Action: "sso.logout",
					TargetType: "user", TargetID: identity.UserID.String(), Details: map[string]any{"sessions_revoked": len(ids)}})
			})
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else if !notFound(err) {
		return nil, fmt.Errorf("service: load identity: %w", err)
	}
	if conn.IdpSloUrl == nil {
		return &SAMLLogoutResult{}, nil
	}
	doc, err := sp.BuildLogoutResponseDocument(status, req.ID)
	if err != nil {
		return nil, fmt.Errorf("service: build logout response: %w", err)
	}
	raw, err := doc.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("service: encode logout response: %w", err)
	}
	return &SAMLLogoutResult{PostURL: *conn.IdpSloUrl, SAMLResponse: base64.StdEncoding.EncodeToString(raw), RelayState: relayState}, nil
}
