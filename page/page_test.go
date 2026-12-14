package page

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"share-checkin/kit"
	"share-checkin/shamir"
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
		"set A0A1-A2A3 · version 1 · share 2 of 3",
		"newer version, destroy this one",
		"Nobody, including the person who gave you this page",
		"Recover the locked files",
		"this set needs 2 shares in all",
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

// runInBrowser opens doc in a headless browser, waits for the harness to
// write its JSON results into <pre id="test-results">, and decodes them
// into out.
func runInBrowser(t *testing.T, browser, doc string, out any) {
	t.Helper()
	dir, err := os.MkdirTemp("", "share-checkin-browser-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// The browser may hold files briefly after exiting.
		for range 10 {
			if os.RemoveAll(dir) == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	path := filepath.Join(dir, "page.html")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	pageURL := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")}).String()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, browser,
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--disable-extensions", "--disable-sync", "--user-data-dir="+filepath.Join(dir, "profile"),
		"--virtual-time-budget=600000", "--dump-dom", pageURL)
	dom, err := cmd.Output()
	if err != nil {
		t.Fatalf("browser failed: %v", err)
	}
	m := resultsRE.FindSubmatch(dom)
	if m == nil {
		t.Fatalf("the page produced no results; did the engine start? DOM size %d bytes", len(dom))
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), out); err != nil {
		t.Fatal(err)
	}
}

// recoveryHarness plays an heir: it loads a damaged kit, tries a share from
// another set, adds the missing share as a file, unlocks (which must fail on
// the damaged kit), tries a forged kit (which must be refused), switches to
// the good kit, unlocks again and hashes the zip the page offers.
const recoveryHarness = `(() => {
  const P = %s;
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  let captured = null;
  const createURL = URL.createObjectURL.bind(URL);
  URL.createObjectURL = (b) => { captured = b; return createURL(b); };
  const $ = (id) => document.getElementById(id);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const until = async (cond) => { for (let i = 0; i < 20000 && !cond(); i++) await sleep(5); };
  const setFiles = (input, files) => {
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(f);
    input.files = dt.files;
    input.dispatchEvent(new Event("change"));
  };
  const finished = () => !$("recovery-result").hidden || $("recovery-message").className === "error";
  const out = {};
  (async () => {
    await until(() => !$("challenge").disabled);
    out.initialStatus = $("share-status").textContent;
    setFiles($("kit-file"), [new File([b64(P.damaged)], "family.sckit")]);
    out.unlockDisabledWithOneShare = $("unlock").disabled;

    $("share-text").value = P.otherSetShare;
    $("add-share-text").click();
    out.otherSetMessage = $("recovery-message").textContent;

    $("share-text").value = "SC1-ABCDE-FGHIJ";
    $("add-share-text").click();
    out.typoMessage = $("recovery-message").textContent;

    // A bad file chosen together with a good one: the bad one is still reported.
    setFiles($("share-files"), [new File(["no share in here"], "junk.txt"), new File([P.shareFile], "share-3.txt")]);
    await until(() => $("share-status").textContent.includes("enough"));
    out.afterAddStatus = $("share-status").textContent;
    out.mixedFilesMessage = $("recovery-message").textContent;
    out.shareList = $("share-list").textContent;
    out.clearShown = !$("clear-shares").hidden;

    $("unlock").click();
    await until(finished);
    out.damagedMessage = $("recovery-message").textContent;

    setFiles($("kit-file"), [new File([b64(P.forged)], "family.sckit")]);
    $("unlock").click();
    await until(finished);
    out.forgedMessage = $("recovery-message").textContent;
    out.forgedShown = !$("recovery-result").hidden;

    // Start over with only this page's share, then type share 3 from a
    // printout, over several lines.
    $("clear-shares").click();
    out.afterClearStatus = $("share-status").textContent;
    out.clearHiddenAfter = $("clear-shares").hidden;
    $("share-text").value = P.shareTyped;
    $("add-share-text").click();
    out.typedStatus = $("share-status").textContent;
    out.typedMessage = $("recovery-message").textContent;

    setFiles($("kit-file"), [new File([b64(P.kit)], "family.sckit")]);
    $("unlock").click();
    await until(finished);
    out.finalMessage = $("recovery-message").textContent;
    out.files = [...$("file-list").children].map((li) => li.textContent);
    out.downloadName = $("download").download;
    if (captured) {
      const digest = await crypto.subtle.digest("SHA-256", await captured.arrayBuffer());
      out.zipSHA256 = [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, "0")).join("");
    }
  })().catch((e) => { out.exception = String(e); }).finally(() => {
    const pre = document.createElement("pre");
    pre.id = "test-results";
    pre.textContent = JSON.stringify(out);
    document.body.appendChild(pre);
  });
})();`

// newSet makes a fresh k-of-n split and returns its shares, its lock key
// and its signing key.
func newSet(t *testing.T, k, n int) ([]share.Share, []byte, *mldsa.PrivateKey) {
	t.Helper()
	secret := make([]byte, 32)
	rand.Read(secret)
	var id [share.SetIDSize]byte
	rand.Read(id[:])
	parts, err := shamir.Split(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	var shares []share.Share
	for _, p := range parts {
		s := share.Share{SetID: id, Epoch: 1, Threshold: byte(k), Total: byte(n), Index: p.X}
		copy(s.Value[:], p.Y)
		shares = append(shares, s)
	}
	lockKey, err := kit.LockKey(secret, id)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := kit.SigningSeed(secret, id)
	signer, err := kit.NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	return shares, lockKey, signer
}

// An heir, using only a holder page in a real browser, must be able to
// unlock a kit and get back exactly the archive that was locked.
func TestRecoveryInBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("browser test")
	}
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chrome or Edge found; set CHROME to its path")
	}
	shares, lockKey, signer := newSet(t, 2, 3)
	other, _, impostor := newSet(t, 2, 3)

	// Files generated from scratch, archived and locked as the CLI would.
	src := t.TempDir()
	random := make([]byte, 150_000)
	rand.Read(random)
	os.MkdirAll(filepath.Join(src, "letters"), 0o700)
	os.WriteFile(filepath.Join(src, "letters", "letter.txt"), []byte("generated test letter\n"), 0o600)
	os.WriteFile(filepath.Join(src, "data.bin"), random, 0o600)
	var archive bytes.Buffer
	if _, err := kit.WriteArchive(&archive, []string{filepath.Join(src, "letters"), filepath.Join(src, "data.bin")}); err != nil {
		t.Fatal(err)
	}
	header := kit.Header{SetID: shares[0].SetID, Epoch: 1}
	kitBytes, err := kit.Seal(archive.Bytes(), lockKey, header, signer)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(kitBytes)
	damaged[len(damaged)-20] ^= 1
	// A forgery: the set's public lock key, but another signer.
	forged, err := kit.Seal([]byte("not a real archive"), lockKey, header, impostor)
	if err != nil {
		t.Fatal(err)
	}

	// Share 3 as someone might type it from a printout: lower case, groups
	// separated by spaces, six groups to a line.
	groups := strings.Split(strings.ToLower(shares[2].Text()), "-")
	var lines []string
	for i := 0; i < len(groups); i += 6 {
		lines = append(lines, strings.Join(groups[i:min(i+6, len(groups))], " "))
	}
	params, _ := json.Marshal(map[string]string{
		"kit":           base64.StdEncoding.EncodeToString(kitBytes),
		"damaged":       base64.StdEncoding.EncodeToString(damaged),
		"forged":        base64.StdEncoding.EncodeToString(forged),
		"otherSetShare": other[0].Text(),
		"shareFile":     share.FormatFile(shares[2]),
		"shareTyped":    strings.Join(lines, "\n"),
	})
	doc := generateOrSkip(t, shares[1], fmt.Sprintf(recoveryHarness, params))

	var got struct {
		InitialStatus, OtherSetMessage, TypoMessage, AfterAddStatus, ShareList string
		DamagedMessage, FinalMessage, DownloadName, ZipSHA256, Exception       string
		ForgedMessage, MixedFilesMessage, AfterClearStatus                     string
		TypedStatus, TypedMessage                                              string
		UnlockDisabledWithOneShare, ForgedShown, ClearShown, ClearHiddenAfter  bool
		Files                                                                  []string
	}
	runInBrowser(t, browser, doc, &got)
	if got.Exception != "" {
		t.Fatalf("harness failed: %s", got.Exception)
	}

	checks := []struct{ name, got, want string }{
		{"initial status", got.InitialStatus, "1 of the 2 shares needed"},
		{"other set", got.OtherSetMessage, "another set"},
		{"typo", got.TypoMessage, "isn't a valid share"},
		{"after adding share 3", got.AfterAddStatus, "enough to unlock"},
		{"share list", got.ShareList, "Share 2 of 3 (this page)"},
		{"share list", got.ShareList, "Share 3 of 3"},
		{"damaged kit", got.DamagedMessage, "damaged"},
		{"forged kit", got.ForgedMessage, "not made by the owner"},
		{"bad file next to a good one", got.MixedFilesMessage, "junk.txt doesn't contain a share"},
		{"after removing added shares", got.AfterClearStatus, "1 of the 2 shares needed"},
		{"share typed over several lines", got.TypedStatus, "enough to unlock"},
		{"download name", got.DownloadName, "set-" + shares[0].SetLabel() + "-files.zip"},
	}
	for _, c := range checks {
		if !strings.Contains(c.got, c.want) {
			t.Errorf("%s: %q does not contain %q", c.name, c.got, c.want)
		}
	}
	if !got.ClearShown || !got.ClearHiddenAfter {
		t.Errorf("the remove button: shown with added shares %v, hidden after removing %v", got.ClearShown, got.ClearHiddenAfter)
	}
	if got.TypedMessage != "" {
		t.Errorf("adding the typed share showed %q", got.TypedMessage)
	}
	if !got.UnlockDisabledWithOneShare {
		t.Error("unlock was enabled with only one share")
	}
	if got.ForgedShown {
		t.Error("the page offered the contents of a forged kit")
	}
	if got.FinalMessage != "" {
		t.Errorf("unlocking the good kit showed %q", got.FinalMessage)
	}
	sum := sha256.Sum256(archive.Bytes())
	if got.ZipSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("the page's zip has SHA-256 %q, the locked archive %x", got.ZipSHA256, sum)
	}
	files := strings.Join(got.Files, "\n")
	for _, want := range []string{"letters/letter.txt", "data.bin (146.5 KB)"} {
		if !strings.Contains(files, want) {
			t.Errorf("file list %q lacks %q", files, want)
		}
	}
}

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

	var got struct {
		Title   string
		Results []struct{ Challenge, Code, Message string }
	}
	runInBrowser(t, browser, doc, &got)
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
