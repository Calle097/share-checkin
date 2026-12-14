//go:build ignore

// gen builds the holder page's generated assets:
//
//   - assets/checkin.wasm: the check-in engine (cmd/checkin-wasm) compiled to
//     WebAssembly
//   - assets/wasm_exec.js: the loader that ships with the same Go toolchain
//     (they must come from the same Go version)
//
// Run it with: go generate ./page
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := os.MkdirAll("assets", 0o755); err != nil {
		return err
	}
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w",
		"-o", filepath.Join("assets", "checkin.wasm"), "share-checkin/cmd/checkin-wasm")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("building the engine: %w", err)
	}

	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("finding GOROOT: %w", err)
	}
	loader, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return fmt.Errorf("reading Go's wasm_exec.js: %w", err)
	}
	if err := os.WriteFile(filepath.Join("assets", "wasm_exec.js"), loader, 0o644); err != nil {
		return err
	}
	fmt.Println("gen: wrote assets/checkin.wasm and assets/wasm_exec.js")
	return nil
}
