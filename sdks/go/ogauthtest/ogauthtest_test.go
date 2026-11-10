package ogauthtest

import (
	"context"
	"testing"
)

func TestMintedTokensVerify(t *testing.T) {
	srv := NewServer(t)
	v := srv.Verifier(t)
	c, err := v.Verify(context.Background(), srv.Token(Claims{Subject: "u1", Roles: []string{"admin"}, OrgID: "o1", ProjectID: "p1", Custom: map[string]any{"tenant": "t-42"}}))
	if err != nil || c.Subject != "u1" || !c.HasRole("admin") || c.OrgID != "o1" || c.ProjectID != "p1" || c.Custom()["tenant"] != "t-42" || c.Custom()["sub"] != nil {
		t.Fatalf("claims: %+v %v", c, err)
	}
	if _, err := v.Verify(context.Background(), srv.Token(Claims{Audience: "someone-else"})); err == nil {
		t.Fatal("wrong audience accepted")
	}
}
