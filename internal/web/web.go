// Package web embeds the console. It has no build step and no third-party code.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var static embed.FS

// Files returns the static files at the root.
func Files() fs.FS {
	f, _ := fs.Sub(static, "static")
	return f
}
