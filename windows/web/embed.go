package web

import (
	_ "embed"
	"encoding/base64"
	"strings"
)

//go:embed index.html
var rawHTML string

//go:embed styles.css
var rawCSS string

//go:embed app.js
var rawJS string

//go:embed app-icon.png
var rawIconPNG []byte

// BuildStandaloneHTML inlines CSS, JS, and the 128x128 Liquid Glass Aegis Shield PNG
// into a single zero-network HTML document suitable for WebView2 SetHtml() and preview mode.
func BuildStandaloneHTML() string {
	iconDataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(rawIconPNG)
	out := strings.Replace(rawHTML, "/*__INLINE_CSS__*/", rawCSS, 1)
	out = strings.Replace(out, "/*__INLINE_JS__*/", rawJS, 1)
	out = strings.ReplaceAll(out, "__APP_ICON_DATA_URI__", iconDataURI)
	return out
}
