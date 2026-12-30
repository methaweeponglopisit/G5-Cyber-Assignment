package stage2

import "embed"

// webFS holds this stage's front end. Files live in stage2/web/.
//
//go:embed web
var webFS embed.FS
