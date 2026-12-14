# Generated assets

This folder holds files that are built, not written by hand, and are not committed:

- `checkin.wasm`: the check-in engine (`cmd/checkin-wasm`) compiled to WebAssembly
- `wasm_exec.js`: Go's matching browser loader, copied from the Go installation

Create them with:

```
go generate ./page
```

and run it again after changing the `share` or `checkin` packages, or after updating Go.
