package service

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// maxSlugLen matches the slug pattern used for orgs and projects.
const maxSlugLen = 63

// slugify turns a display name into a slug: lower-case ASCII letters and
// digits joined by single hyphens, accents dropped ("Café Zürich" →
// "cafe-zurich"). A name with nothing usable gives fallback.
func slugify(name, fallback string) string {
	var b strings.Builder
	pendingHyphen := false
	for _, r := range norm.NFKD.String(name) {
		switch {
		case unicode.Is(unicode.Mn, r):
			// A combining accent left over from decomposition.
			continue
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			if pendingHyphen && b.Len() > 0 {
				b.WriteByte('-')
			}
			pendingHyphen = false
			b.WriteRune(unicode.ToLower(r))
		default:
			pendingHyphen = true
		}
		if b.Len() >= maxSlugLen {
			break
		}
	}
	s := strings.Trim(b.String()[:min(b.Len(), maxSlugLen)], "-")
	if s == "" {
		return fallback
	}
	return s
}

// freeSlug returns base if no taken slug equals it, otherwise base-2,
// base-3, … (the first one free), shortening base so the result still fits.
func freeSlug(base string, taken []string) string {
	if !slices.Contains(taken, base) {
		return base
	}
	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		stem := strings.TrimRight(base[:min(len(base), maxSlugLen-len(suffix))], "-")
		if s := stem + suffix; !slices.Contains(taken, s) {
			return s
		}
	}
}

// slugAttempts bounds retries when another request takes the slug we picked
// between looking and inserting.
const slugAttempts = 5
