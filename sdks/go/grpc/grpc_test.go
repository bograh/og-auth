package grpcogauth_test

import (
	"context"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	ogauth "github.com/og-auth/og-auth-go"
	grpcogauth "github.com/og-auth/og-auth-go/grpc"
	"github.com/og-auth/og-auth-go/ogauthtest"
)

// claimsHealth reports SERVING only when the context carries claims, so a
// test can tell the interceptor passed them through.
type claimsHealth struct {
	healthpb.UnimplementedHealthServer
	sawSubject chan string
}

func (h *claimsHealth) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	c, ok := ogauth.FromContext(ctx)
	if !ok {
		return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_NOT_SERVING}, nil
	}
	h.sawSubject <- c.Subject
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

func (h *claimsHealth) Watch(_ *healthpb.HealthCheckRequest, ss healthpb.Health_WatchServer) error {
	c, ok := ogauth.FromContext(ss.Context())
	if !ok {
		return status.Error(codes.Internal, "no claims")
	}
	h.sawSubject <- c.Subject
	return ss.Send(&healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING})
}

func dial(t *testing.T, opts ...grpcogauth.Option) (healthpb.HealthClient, *ogauthtest.Server, *claimsHealth) {
	t.Helper()
	srv := ogauthtest.NewServer(t)
	v := srv.Verifier(t)
	lis := bufconn.Listen(1 << 20)
	h := &claimsHealth{sawSubject: make(chan string, 4)}
	gs := grpc.NewServer(
		grpc.ChainUnaryInterceptor(grpcogauth.UnaryServerInterceptor(v, opts...)),
		grpc.ChainStreamInterceptor(grpcogauth.StreamServerInterceptor(v, opts...)),
	)
	healthpb.RegisterHealthServer(gs, h)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return healthpb.NewHealthClient(conn), srv, h
}

func call(token string) grpc.CallOption {
	return grpc.PerRPCCredentials(grpcogauth.Token(func(context.Context) (string, error) { return token, nil }).AllowInsecure())
}

func TestUnary(t *testing.T) {
	client, srv, h := dial(t, grpcogauth.WithMethodChecks(healthpb.Health_Check_FullMethodName, ogauth.RoleCheck("ops")))
	ctx := context.Background()

	if _, err := client.Check(ctx, &healthpb.HealthCheckRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("no token: %v", err)
	}
	if _, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, call("not-a-token")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad token: %v", err)
	}
	// A valid token without the role is denied, not unauthenticated.
	_, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, call(srv.Token(ogauthtest.Claims{Subject: "u1"})))
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), "insufficient_role") {
		t.Fatalf("missing role: %v", err)
	}
	res, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, call(srv.Token(ogauthtest.Claims{Subject: "u2", Roles: []string{"ops"}})))
	if err != nil || res.Status != healthpb.HealthCheckResponse_SERVING || <-h.sawSubject != "u2" {
		t.Fatalf("allowed call: %v %v", res, err)
	}
}

func TestStreamAndPublicMethods(t *testing.T) {
	client, srv, h := dial(t, grpcogauth.WithPublicMethods(healthpb.Health_Check_FullMethodName))
	ctx := context.Background()

	// Public: no token needed (and no claims).
	res, err := client.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || res.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("public method: %v %v", res, err)
	}
	stream, err := client.Watch(ctx, &healthpb.HealthCheckRequest{})
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("stream without token: %v", err)
	}
	stream, err = client.Watch(ctx, &healthpb.HealthCheckRequest{}, call(srv.Token(ogauthtest.Claims{Subject: "u3"})))
	if err != nil {
		t.Fatal(err)
	}
	if msg, err := stream.Recv(); err != nil || msg.Status != healthpb.HealthCheckResponse_SERVING || <-h.sawSubject != "u3" {
		t.Fatalf("stream: %v %v", msg, err)
	}
}

func TestCredentialsRequireTLSByDefault(t *testing.T) {
	c := grpcogauth.Token(func(context.Context) (string, error) { return "t", nil })
	if !c.RequireTransportSecurity() || c.AllowInsecure().RequireTransportSecurity() {
		t.Fatal("transport security")
	}
	md, err := c.GetRequestMetadata(context.Background())
	if err != nil || md["authorization"] != "Bearer t" {
		t.Fatalf("metadata: %v %v", md, err)
	}
}
