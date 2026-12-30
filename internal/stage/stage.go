// Package stage defines the contract every stage module implements.
//
// To add a stage: create a package (for example stage3), implement Module,
// and add it to the list in cmd/server/main.go. Nothing else changes.
package stage

import (
	"io/fs"
	"net/http"
)

type Module interface {
	// Name is the URL segment and cookie suffix, for example "stage2".
	Name() string
	// Register adds the module's JSON API routes under /api/<Name>/.
	Register(mux *http.ServeMux)
	// Assets is the module's static front end, served under /<Name>/.
	Assets() fs.FS
}
