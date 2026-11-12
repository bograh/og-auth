package service

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every user is created through Service.createUser, which applies the
// workspace's plan. A direct CreateUser call would let a sign-up path skip
// the limit.
func TestUsersAreOnlyCreatedThroughThePlanCheck(t *testing.T) {
	direct := regexp.MustCompile(`\.CreateUser\(`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if direct.MatchString(line) && !strings.Contains(line, "return q.CreateUser(ctx, params)") {
				t.Errorf("%s:%d calls CreateUser directly; use s.createUser", f, i+1)
			}
		}
	}
}
