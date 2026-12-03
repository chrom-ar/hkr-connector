package bundled

import "embed"

// crunBinary holds this architecture's crun, when `make crun` fetched it.
//
//go:embed crun/amd64
var crunBinary embed.FS
