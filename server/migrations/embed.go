// Package migrations embeds the goose SQL migrations into the binary.
//
// Migrations follow the expand/contract pattern (PRD §9.3.4): a release may
// only add things the previous release can ignore; destructive changes ship
// in a later release once no running version depends on the old shape.
package migrations

import "embed"

// FS holds every *.sql migration in this directory.
//
//go:embed *.sql
var FS embed.FS
