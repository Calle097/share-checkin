package page

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"share-checkin/checkin"
	"share-checkin/share"
)

func sampleShare() share.Share {
	s := share.Share{Epoch: 1, Threshold: 2, Total: 3, Index: 2}
	for i := range s.SetID {
		s.SetID[i] = byte(0xa0 + i)
	}
	for i := range s.Value {
		s.Value[i] = byte(0x20 + i)
	}
	return s
}

// generateOrSkip builds a page, skipping the test if the engine isn't built.
func generateOrSkip(t *testing.T, s share.Share, extra string) string {
	t.Helper()
	b, err := generate(s, extra)
	if errors.Is(err, ErrAssetsMissing) {
		t.Skip("engine not built; run: go generate ./page")
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	cspRE    = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`)
	scriptRE = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	styleRE  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
)

// Every inline script and style must be allowed by hash, and the policy
// must forbid everything else.
func TestPageSecurityPolicy(t *testing.T) {
	doc := generateOrSkip(t, sampleShare(), "")
	m := cspRE.FindStringSubmatch(doc)
	if m == nil {
		t.Fatal("no Content-Security-Policy")
	}
	csp := html.UnescapeString(m[1])
	for _, want := range []string{"default-src 'none'", "base-uri 'none'", "form-action 'none'", "'wasm-unsafe-eval'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy lacks %s: %s", want, csp)
		}
	}
	for _, bad := range []string{"unsafe-inline", "'unsafe-eval'", "http:", "https:", "*"} {
		if strings.Contains(csp, bad) {
			t.Errorf("policy allows %s: %s", bad, csp)
		}
	}
	scripts := scriptRE.FindAllStringSubmatch(doc, -1)
	if len(scripts) != 2 {
		t.Fatalf("%d inline scripts, want 2 (loader and UI)", len(scripts))
	}
	for _, s := range scripts {
		if !strings.Contains(csp, hashSource(s[1])) {
			t.Errorf("a script's hash is not in the policy (script starts %q)", s[1][:min(40, len(s[1]))])
		}
	}
	style := styleRE.FindStringSubmatch(doc)
	if style == nil || !strings.Contains(csp, hashSource(style[1])) {
		t.Error("the style's hash is not in the policy")
	}
	for _, tag := range []string{"<script src", "<link", "<img", "<iframe", "<object", "<embed"} {
		if strings.Contains(doc, tag) {
			t.Errorf("page contains %s", tag)
		}
	}
}

func TestPageContent(t *testing.T) {
	s := sampleShare()
	doc := generateOrSkip(t, s, "")
	for _, want := range []string{
		"Proof of concept",
		"set A0A1-A2A3 · share 2 of 3",
		"Nobody, including the person who gave you this page",
		`<div id="share" hidden>` + s.Text() + `</div>`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestGenerateRejectsInvalidShare(t *testing.T) {
	s := sampleShare()
	s.Index = 9
	if _, err := Generate(s); !errors.Is(err, share.ErrInvalid) {
		t.Errorf("error = %v, want share.ErrInvalid", err)
	}
}

func findBrowser() string {
	if p := os.Getenv("CHROME"); p != "" {
		return p
	}
	for _, p := range []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		"/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// harness types each challenge into the real page, presses the button, and
// writes what the page showed into <pre id="test-results"> as JSON.
const harness = `(() => {
  const challenges = %s;
  const input = document.getElementById("challenge");
  const form = document.getElementById("checkin");
  const poll = setInterval(() => {
    if (input.disabled) return;
    clearInterval(poll);
    const results = challenges.map((c) => {
      input.value = c;
      input.dispatchEvent(new Event("input"));
      form.requestSubmit();
      const shown = !document.getElementById("result").hidden;
      return {
        challenge: c,
        code: shown ? document.getElementById("code").textContent : "",
        message: document.getElementById("message").textContent,
      };
    });
    const out = document.createElement("pre");
    out.id = "test-results";
    out.textContent = JSON.stringify({title: document.title, results});
    document.body.appendChild(out);
  }, 5);
})();`

var resultsRE = regexp.MustCompile(`(?s)<pre id="test-results">(.*?)</pre>`)

// The real page, in a real browser, must show exactly the codes the Go
// code computes, and must reject mistyped numbers.
func TestPageInBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("browser test")
	}
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chrome or Edge found; set CHROME to its path")
	}
	s := sampleShare()
	valid := []string{"1234567897", "999-736-1416", "000 000 0000"}
	for i := 0; i < 5; i++ {
		c, err := checkin.NewChallenge()
		if err != nil {
			t.Fatal(err)
		}
		valid = append(valid, c)
	}
	typo := "1234567890" // wrong check digit
	short := "12345"
	all := append(append([]string{}, valid...), typo, short)
	list, _ := json.Marshal(all)
	doc := generateOrSkip(t, s, fmt.Sprintf(harness, list))

	dir, err := os.MkdirTemp("", "share-checkin-browser-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// The browser may hold files briefly after exiting.
		for i := 0; i < 10 && os.RemoveAll(dir) != nil; i++ {
			time.Sleep(200 * time.Millisecond)
		}
	}()
	path := filepath.Join(dir, "page.html")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	pageURL := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")}).String()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, browser,
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--disable-extensions", "--disable-sync", "--user-data-dir="+filepath.Join(dir, "profile"),
		"--virtual-time-budget=600000", "--dump-dom", pageURL)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("browser failed: %v", err)
	}
	m := resultsRE.FindSubmatch(out)
	if m == nil {
		t.Fatalf("the page produced no results; did the engine start? DOM size %d bytes", len(out))
	}
	var got struct {
		Title   string
		Results []struct{ Challenge, Code, Message string }
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Title, "set A0A1-A2A3") {
		t.Errorf("title = %q", got.Title)
	}
	if len(got.Results) != len(all) {
		t.Fatalf("%d results for %d challenges", len(got.Results), len(all))
	}
	for i, c := range valid {
		want, err := checkin.Answer(s, c)
		if err != nil {
			t.Fatal(err)
		}
		if r := got.Results[i]; r.Code != checkin.FormatResponse(want) {
			t.Errorf("challenge %s: page showed %q (message %q), Go computes %s", c, r.Code, r.Message, want)
		}
	}
	if r := got.Results[len(valid)]; r.Code != "" || !strings.Contains(r.Message, "mistyped") {
		t.Errorf("typo %s: code %q, message %q", typo, r.Code, r.Message)
	}
	if r := got.Results[len(valid)+1]; r.Code != "" || !strings.Contains(r.Message, "10 digits") {
		t.Errorf("short input: code %q, message %q", r.Code, r.Message)
	}
}
