// Package grpcogauth adapts the Og-Auth Go SDK to gRPC servers and clients
// (SDK-GO-7).
//
//	srv := grpc.NewServer(
//		grpc.ChainUnaryInterceptor(grpcogauth.UnaryServerInterceptor(verifier,
//			grpcogauth.WithPublicMethods("/grpc.health.v1.Health/Check"),
//			grpcogauth.WithMethodChecks("/billing.v1.Billing/Refund", ogauth.PermissionCheck("billing:refund")),
//		)),
//		grpc.ChainStreamInterceptor(grpcogauth.StreamServerInterceptor(verifier)),
//	)
//	// in a handler: claims, _ := ogauth.FromContext(ctx)
//
// Clients send the user's token with grpc.WithPerRPCCredentials(grpcogauth.Token(fn)).
package grpcogauth

import (
	"context"
	"net/http"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	ogauth "github.com/og-auth/og-auth-go"
)

type options struct {
	public  map[string]bool
	checks  []ogauth.Check
	methods map[string][]ogauth.Check
}

// Option configures the interceptors.
type Option func(*options)

// WithPublicMethods lets these full method names ("/pkg.Service/Method")
// through without a token, e.g. health checks and reflection.
func WithPublicMethods(methods ...string) Option {
	return func(o *options) {
		for _, m := range methods {
			o.public[m] = true
		}
	}
}

// WithChecks applies checks to every authenticated call.
func WithChecks(checks ...ogauth.Check) Option {
	return func(o *options) { o.checks = append(o.checks, checks...) }
}

// WithMethodChecks applies checks to one method, after any WithChecks.
func WithMethodChecks(method string, checks ...ogauth.Check) Option {
	return func(o *options) { o.methods[method] = append(o.methods[method], checks...) }
}

func build(opts []Option) *options {
	o := &options{public: map[string]bool{}, methods: map[string][]ogauth.Check{}}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// toStatus maps an HTTP-style auth failure to a gRPC status.
func toStatus(ctx context.Context, e *ogauth.AuthError) error {
	code := codes.Unauthenticated
	switch e.Status {
	case http.StatusForbidden:
		code = codes.PermissionDenied
	case http.StatusServiceUnavailable:
		code = codes.Unavailable
	}
	if e.RetryAfter != "" {
		_ = grpc.SetHeader(ctx, metadata.Pairs("retry-after", e.RetryAfter))
	}
	// The detail is user-facing and never contains the token.
	return status.Error(code, e.Code+": "+e.Detail)
}

// authenticate verifies the call's token and runs the checks.
func authenticate(ctx context.Context, v *ogauth.Verifier, o *options, method string) (context.Context, error) {
	if o.public[method] {
		return ctx, nil
	}
	var authorization string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("authorization"); len(vals) == 1 {
			authorization = vals[0]
		}
	}
	claims, aerr := v.Authenticate(ctx, authorization)
	if aerr != nil {
		return ctx, toStatus(ctx, aerr)
	}
	for _, check := range append(append([]ogauth.Check{}, o.checks...), o.methods[method]...) {
		if aerr := check(claims); aerr != nil {
			return ctx, toStatus(ctx, aerr)
		}
	}
	return ogauth.NewContext(ctx, claims), nil
}

// UnaryServerInterceptor requires a valid access token on every unary call
// except public methods. Claims are in the handler's context
// (ogauth.FromContext).
func UnaryServerInterceptor(v *ogauth.Verifier, opts ...Option) grpc.UnaryServerInterceptor {
	o := build(opts)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := authenticate(ctx, v, o, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamServerInterceptor does the same for streaming calls. The token is
// checked when the stream opens.
func StreamServerInterceptor(v *ogauth.Verifier, opts ...Option) grpc.StreamServerInterceptor {
	o := build(opts)
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := authenticate(ss.Context(), v, o, info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &wrapped{ServerStream: ss, ctx: ctx})
	}
}

type wrapped struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrapped) Context() context.Context { return w.ctx }

// Token returns per-RPC credentials that send "Bearer <token>" from fn,
// e.g. the signed-in user's access token. They refuse to travel over
// connections without transport security.
func Token(fn func(ctx context.Context) (string, error)) Credentials { return Credentials{fn: fn} }

// Credentials implements credentials.PerRPCCredentials.
type Credentials struct {
	fn       func(ctx context.Context) (string, error)
	insecure bool
}

// AllowInsecure permits plaintext connections, for local tests only.
func (c Credentials) AllowInsecure() Credentials { c.insecure = true; return c }

// GetRequestMetadata implements credentials.PerRPCCredentials.
func (c Credentials) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	token, err := c.fn(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

// RequireTransportSecurity implements credentials.PerRPCCredentials.
func (c Credentials) RequireTransportSecurity() bool { return !c.insecure }
