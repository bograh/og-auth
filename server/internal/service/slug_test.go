package service

import (
	"strings"
	"testing"
)

func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{
		"Acme Inc.":              "acme-inc",
		"  Café Zürich & Co ":    "cafe-zurich-co",
		"Ærø Ltd":                "r-ltd", // Æ and ø don't decompose to ASCII; dropped
		"ACME--2024":             "acme-2024",
		"株式会社":                   "x",
		"":                       "x",
		"-a-":                    "a",
		strings.Repeat("ab", 40): strings.Repeat("ab", 31) + "a",
	} {
		if got := slugify(in, "x"); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
		if got := slugify(in, "x"); !slugPattern.MatchString(got) {
			t.Errorf("slugify(%q) = %q, not a valid slug", in, got)
		}
	}
}

func TestFreeSlug(t *testing.T) {
	if got := freeSlug("acme", nil); got != "acme" {
		t.Fatal(got)
	}
	if got := freeSlug("acme", []string{"acme", "acme-2", "acme-4"}); got != "acme-3" {
		t.Fatal(got)
	}
	long := strings.Repeat("a", 62) + "b"
	if got := freeSlug(long, []string{long}); got != strings.Repeat("a", 61)+"-2" || len(got) > maxSlugLen {
		t.Fatalf("%q", got)
	}
	// Trimming never leaves a double hyphen before the number.
	hy := strings.Repeat("a", 60) + "-bc"
	if got := freeSlug(hy, []string{hy}); got != strings.Repeat("a", 60)+"-2" {
		t.Fatalf("%q", got)
	}
}
