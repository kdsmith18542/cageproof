// Package schemas embeds the versioned CageProof JSON contracts so binaries and
// tests do not depend on the repository checkout being present at runtime.
package schemas

import _ "embed"

// ContainmentReportV010 is the draft 0.1.0 containment-report JSON Schema.
//
//go:embed containment-report.schema.json
var ContainmentReportV010 []byte

// PolicyV010 is the draft 0.1.0 policy JSON Schema.
//
//go:embed policy.schema.json
var PolicyV010 []byte
