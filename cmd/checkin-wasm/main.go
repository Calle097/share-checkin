//go:build js && wasm

// Command checkin-wasm is the holder page's engine: the same share and
// checkin packages the command-line tool uses, compiled to WebAssembly.
// The page's JavaScript only handles the user interface; it does no
// cryptography itself.
//
// Build it with:
//
//	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o page/assets/checkin.wasm ./cmd/checkin-wasm
//
// (go generate ./page does this.)
//
// It exposes one global object, shareCheckin, with two functions:
//
//	shareCheckin.info(shareText)
//	    -> {setLabel, index, total, threshold, epoch} or {error}
//	shareCheckin.answer(shareText, challenge)
//	    -> {code} or {error, badChallenge}
//
// and then calls the global function shareCheckinReady(), if the page has
// defined one.
package main

import (
	"errors"
	"syscall/js"

	"share-checkin/checkin"
	"share-checkin/share"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("info", js.FuncOf(info))
	api.Set("answer", js.FuncOf(answer))
	js.Global().Set("shareCheckin", api)
	if ready := js.Global().Get("shareCheckinReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {} // keep the functions alive
}

func failure(msg string, badChallenge bool) any {
	return js.ValueOf(map[string]any{"error": msg, "badChallenge": badChallenge})
}

func info(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return failure("info: expected the share text", false)
	}
	s, err := share.ParseText(args[0].String())
	if err != nil {
		return failure(err.Error(), false)
	}
	return js.ValueOf(map[string]any{
		"setLabel":  s.SetLabel(),
		"index":     int(s.Index),
		"total":     int(s.Total),
		"threshold": int(s.Threshold),
		"epoch":     int(s.Epoch),
	})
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
