//go:build js && wasm

// Command checkin-wasm is the holder page's engine: the same share,
// checkin, recovery and kit packages the command-line tool uses, compiled to
// WebAssembly. The page's JavaScript only handles the user interface; it
// does no cryptography itself.
//
// Build it with:
//
//	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o page/assets/checkin.wasm ./cmd/checkin-wasm
//
// (go generate ./page does this.)
//
// It exposes one global object, shareCheckin, with these functions:
//
//	shareCheckin.info(shareText)
//	    -> {setLabel, index, total, threshold, epoch} or {error}
//	shareCheckin.answer(shareText, challenge)
//	    -> {code} or {error, badChallenge}
//	shareCheckin.parseShare(text)    // a share code, share file or holder page
//	    -> {setLabel, index, total, threshold, epoch, text} or {error}
//	shareCheckin.unlock(kitBytes, [shareText, ...])
//	    -> {zip: Uint8Array, files: [{name, size}]} or {error, reason}
//
// and then calls the global function shareCheckinReady(), if the page has
// defined one.
package main

import (
	"bytes"
	"errors"
	"strings"
	"syscall/js"

	"share-checkin/checkin"
	"share-checkin/kit"
	"share-checkin/recovery"
	"share-checkin/share"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("info", js.FuncOf(info))
	api.Set("answer", js.FuncOf(answer))
	api.Set("parseShare", js.FuncOf(parseShare))
	api.Set("unlock", js.FuncOf(unlock))
	js.Global().Set("shareCheckin", api)
	if ready := js.Global().Get("shareCheckinReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {} // keep the functions alive
}

func failure(msg string, badChallenge bool) any {
	return js.ValueOf(map[string]any{"error": msg, "badChallenge": badChallenge})
}

func shareInfo(s share.Share) map[string]any {
	return map[string]any{
		"setLabel":  s.SetLabel(),
		"index":     int(s.Index),
		"total":     int(s.Total),
		"threshold": int(s.Threshold),
		"epoch":     int(s.Epoch),
	}
}

func info(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return failure("info: expected the share text", false)
	}
	s, err := share.ParseText(args[0].String())
	if err != nil {
		return failure(err.Error(), false)
	}
	return js.ValueOf(shareInfo(s))
}

func answer(_ js.Value, args []js.Value) any {
	if len(args) != 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeString {
		return failure("answer: expected the share text and the challenge", false)
	}
	s, err := share.ParseText(args[0].String())
	if err != nil {
		return failure(err.Error(), false)
	}
	code, err := checkin.Answer(s, args[1].String())
	if err != nil {
		return failure(err.Error(), errors.Is(err, checkin.ErrBadChallenge))
	}
	return js.ValueOf(map[string]any{"code": checkin.FormatResponse(code)})
}

func parseShare(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return failure("parseShare: expected text", false)
	}
	// A share code typed by hand may be split over several lines; try it
	// as one code first, then as a file or page that contains one.
	text := args[0].String()
	s, err := share.ParseText(text)
	if err != nil {
		var fileErr error
		if s, fileErr = share.ParseFile(text); fileErr != nil {
			if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(text)), share.TextPrefix) {
				err = fileErr // it didn't even look like a code
			}
			return failure(err.Error(), false)
		}
	}
	m := shareInfo(s)
	m["text"] = s.Text()
	return js.ValueOf(m)
}

// reasons maps errors to short codes the page turns into plain language.
var reasons = []struct {
	err  error
	code string
}{
	{recovery.ErrTooFewShares, "too-few"},
	{recovery.ErrMixedShares, "mixed"},
	{recovery.ErrDuplicateShare, "duplicate"},
	{recovery.ErrWrongSet, "wrong-set"},
	{recovery.ErrWrongVersion, "wrong-version"},
	{recovery.ErrTooLarge, "too-big"},
	{kit.ErrWrongKey, "wrong-key"},
	{kit.ErrDamaged, "damaged"},
	{kit.ErrBadSignature, "bad-signature"},
	{kit.ErrFormat, "not-a-kit"},
	{kit.ErrUnsafeArchive, "unsafe"},
}

func unlockFailure(err error) any {
	code := "other"
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			code = r.code
			break
		}
	}
	return js.ValueOf(map[string]any{"error": err.Error(), "reason": code})
}

func unlock(_ js.Value, args []js.Value) any {
	if len(args) != 2 || args[1].Type() != js.TypeObject {
		return unlockFailure(errors.New("unlock: expected the kit bytes and a list of shares"))
	}
	n := args[0].Get("length").Int()
	if n > kit.MaxPayloadSize+kit.ChunkSize {
		return unlockFailure(recovery.ErrTooLarge)
	}
	data := make([]byte, n)
	js.CopyBytesToGo(data, args[0])

	var shares []share.Share
	for i := 0; i < args[1].Length(); i++ {
		s, err := share.ParseText(args[1].Index(i).String())
		if err != nil {
			return unlockFailure(err)
		}
		shares = append(shares, s)
	}
	archive, err := recovery.Unlock(bytes.NewReader(data), shares)
	if err != nil {
		return unlockFailure(err)
	}
	defer clear(archive)
	entries, err := kit.CheckArchive(archive, kit.DefaultLimits)
	if err != nil {
		return unlockFailure(err)
	}

	zip := js.Global().Get("Uint8Array").New(len(archive))
	js.CopyBytesToJS(zip, archive)
	var files []any
	for _, e := range entries {
		if !e.Dir {
			files = append(files, map[string]any{"name": e.Name, "size": e.Size})
		}
	}
	return js.ValueOf(map[string]any{"zip": zip, "files": files})
}
