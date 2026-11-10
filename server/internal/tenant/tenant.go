// Package tenant carries the current project (multi-project tenancy) in a
// context. It is its own package so that every layer, including background
// jobs, can read the scope without importing the service.
package tenant

import (
	"context"

	"github.com/google/uuid"
)

type key struct{}

// With returns ctx scoped to project.
func With(ctx context.Context, project uuid.UUID) context.Context {
	return context.WithValue(ctx, key{}, project)
}

// From returns the project ctx is scoped to, if any.
func From(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(key{}).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// Default is the project existing data moved into, and the home of the
// dashboard operators and the dashboard app (migration 00012).
var Default = uuid.MustParse("00000000-0000-0000-0000-000000000001")
