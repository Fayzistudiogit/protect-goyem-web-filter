// Package assets embeds the compiled blocklists and the dashboard.
package assets

import "embed"

//go:embed lists/*.txt.gz
var Lists embed.FS

//go:embed web
var Web embed.FS
