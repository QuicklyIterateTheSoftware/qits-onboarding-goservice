// Package docs embeds qits-onboarding's OpenAPI document, served at
// /onboarding/q/openapi and published as @apidocs/qits-onboarding.
package docs

import _ "embed"

// OpenAPI is docs/openapi.yml.
//
//go:embed openapi.yml
var OpenAPI []byte
