// Package ogauth is the Go SDK for Og-Auth.
//
// It verifies access tokens locally, with no network call on the request
// path, protects HTTP routes, and talks to the Admin API.
//
//	v, err := ogauth.NewVerifier(ctx, ogauth.Config{
//	    Issuer:   "https://auth.example.com",
//	    Audience: "0192f0c4-…", // your app ID
//	})
//	if err != nil { … }
//	defer v.Close()
//
//	mux.Handle("/api/", v.Middleware()(apiHandler))
//
// Inside a handler, ogauth.FromContext(r.Context()) returns the caller's
// claims.
//
// # Standard and strict mode
//
// In standard mode (the default) a token is trusted until it expires, so a
// revoked session keeps working for up to one access-token lifetime
// (10 minutes by default).
//
// In strict mode (Config.Strict) the verifier also keeps an in-memory list
// of recently revoked sessions, fed by a live stream from Og-Auth, and
// rejects their tokens within seconds. Strict mode needs an API key with
// the revocations:read scope. If the verifier loses contact with Og-Auth
// for longer than Config.MaxStaleness it rejects all tokens, unless
// Config.FailOpen is set.
//
// The package depends only on the Go standard library.
package ogauth
