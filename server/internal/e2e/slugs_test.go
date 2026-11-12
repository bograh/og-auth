package e2e

import (
	"strings"
	"sync"
	"testing"
)

// Organizations and projects created without a slug get one made from
// their name, numbered until it is free.
func TestGeneratedSlugs(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	newProject(t, op, slug)
	in := inProject(slug)

	create := func(body map[string]any) string {
		t.Helper()
		return op.expect(201, "POST", "/v1/admin/orgs", body, in).json(t)["slug"].(string)
	}
	for _, c := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"name": "Café Zürich & Co."}, "cafe-zurich-co"},
		{map[string]any{"name": "Cafe  Zurich, Co"}, "cafe-zurich-co-2"},
		{map[string]any{"name": "Taken on purpose", "slug": "cafe-zurich-co-3"}, "cafe-zurich-co-3"},
		{map[string]any{"name": "café zürich co"}, "cafe-zurich-co-4"},
		{map[string]any{"name": "株式会社"}, "org"},
		{map[string]any{"name": "!!!"}, "org-2"},
		{map[string]any{"name": strings.Repeat("long name ", 20)}, strings.TrimRight(strings.Repeat("long-name-", 7)[:63], "-")},
	} {
		if got := create(c.body); got != c.want {
			t.Errorf("name %q: slug %q, want %q", c.body["name"], got, c.want)
		}
	}

	// A slug the caller chose is never renumbered.
	if res := op.do("POST", "/v1/admin/orgs", map[string]any{"name": "Dup", "slug": "cafe-zurich-co"}, in); res.status != 409 || res.code(t) != "slug_taken" {
		t.Fatalf("explicit duplicate slug: %d %s", res.status, res.body)
	}

	// Racing creations with the same name all succeed, each with its own slug.
	const n = 8
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		slugs = map[string]bool{}
		fails []string
	)
	for range n {
		wg.Go(func() {
			res := op.do("POST", "/v1/admin/orgs", map[string]any{"name": "Race Co"}, in)
			mu.Lock()
			defer mu.Unlock()
			if res.status != 201 {
				fails = append(fails, string(res.body))
				return
			}
			slugs[res.json(t)["slug"].(string)] = true
		})
	}
	wg.Wait()
	if len(fails) > 0 || len(slugs) != n {
		t.Fatalf("concurrent creates: %d distinct slugs, failures %v", len(slugs), fails)
	}

	// Projects work the same way, across the whole deployment.
	name := "Slug Test " + slug
	first := op.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": name}).json(t)["slug"].(string)
	second := op.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": name}).json(t)["slug"].(string)
	if first != "slug-test-"+slug || second != first+"-2" {
		t.Fatalf("project slugs %q, %q", first, second)
	}
}
