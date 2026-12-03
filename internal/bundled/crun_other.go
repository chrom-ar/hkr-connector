//go:build !amd64 && !arm64

package bundled

import "embed"

// crunBinary is empty: crun is pinned for amd64 and arm64 only.
var crunBinary embed.FS
