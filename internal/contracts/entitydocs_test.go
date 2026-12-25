package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/entitydocs"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

var entityDocs = entitydocs.Options{
	Units: []entitydocs.Unit{{Name: "onboarding", Schema: "migrations"}},
	Tables: map[string]entitydocs.Marking{
		"ob_token": entitydocs.Domain("listTokens", "mintToken", "revokeToken", "redeemToken"),
		"ob_audit": entitydocs.Domain("listAudit"),
		"ob_signing_key": entitydocs.Technical("the signing key of the download keys (qits-5197): " +
			"made once, read by the service only, never in an answer"),
	},
}

// TestEntityDiagram keeps docs/database/onboarding.md current.
func TestEntityDiagram(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckDiagrams(t, o)
}

// TestEntityExposure keeps docs/entities.json current and every table marked.
func TestEntityExposure(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckExposure(t, o)
}
