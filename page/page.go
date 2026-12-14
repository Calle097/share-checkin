// Package page builds a holder's check-in page: one self-contained, offline
// HTML file with the holder's share and the check-in engine embedded.
//
// The engine is the same Go code the command-line tool uses (packages share
// and checkin), compiled to WebAssembly by cmd/checkin-wasm, so the
// cryptography exists in one language only. The page's own JavaScript
// (ui.js) only handles input and output.
//
// The page's Content-Security-Policy allows no network access at all:
// scripts and styles must match hashes computed here, and nothing can be
// loaded or sent anywhere.
//
// The engine is built by "go generate ./page" into assets/ and embedded
// into this package. Without it, Generate returns ErrAssetsMissing.
package page

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"strings"

	"share-checkin/share"
)

//go:generate go run gen.go

//go:embed assets
var assets embed.FS

//go:embed template.html
var templateHTML string

//go:embed ui.js
var uiJS string

//go:embed style.css
var styleCSS string

// ErrAssetsMissing is returned when the WebAssembly engine hasn't been built.
var ErrAssetsMissing = errors.New("page: the check-in engine is not built; run: go generate ./page")

var tmpl = template.Must(template.New("page").Parse(templateHTML))

type pageData struct {
	CSP       string
	SetLabel  string
	Index     int
	Total     int
	Threshold int
	Epoch     int
	ShareText string
	Engine    string // base64 of the WebAssembly module
	Style     template.CSS
	Scripts   []template.JS
}

// Generate returns the holder page for a share.
func Generate(s share.Share) ([]byte, error) {
	return generate(s, "")
}

// generate is Generate with an optional extra script, used by tests to
// drive the page in a browser.
func generate(s share.Share, extraScript string) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	engine, err := fs.ReadFile(assets, "assets/checkin.wasm")
	if err != nil {
		return nil, ErrAssetsMissing
	}
	loader, err := fs.ReadFile(assets, "assets/wasm_exec.js")
	if err != nil {
		return nil, ErrAssetsMissing
	}

	scripts := []string{string(loader), uiJS}
	if extraScript != "" {
		scripts = append(scripts, extraScript)
	}
	csp := "default-src 'none'; script-src 'wasm-unsafe-eval'"
	var js []template.JS
	for _, sc := range scripts {
		// Any of these inside a script element can end it early or change
		// how the rest of the page is parsed.
		lower := strings.ToLower(sc)
		for _, bad := range []string{"</script", "<script", "<!--"} {
			if strings.Contains(lower, bad) {
				return nil, fmt.Errorf("page: a script contains %s", bad)
			}
		}
		csp += " " + hashSource(sc)
		js = append(js, template.JS(sc))
	}
	csp += "; style-src " + hashSource(styleCSS) + "; base-uri 'none'; form-action 'none'"

	data := pageData{
		CSP:       csp,
		SetLabel:  s.SetLabel(),
		Index:     int(s.Index),
		Total:     int(s.Total),
		Threshold: int(s.Threshold),
		Epoch:     int(s.Epoch),
		ShareText: s.Text(),
		Engine:    base64.StdEncoding.EncodeToString(engine),
		Style:     template.CSS(styleCSS),
		Scripts:   js,
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("page: %w", err)
	}
	return buf.Bytes(), nil
}

// hashSource returns a CSP source expression allowing exactly this inline
// script or style.
func hashSource(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
