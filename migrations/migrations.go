// Package migrations holds qits_onboarding's schema, applied in order by the
// qits-integrations-golib migrator (db.Migrate) at start.
package migrations

import "embed"

// FS holds the migrations, V0001__<name>.sql and on.
//
//go:embed *.sql
var FS embed.FS
