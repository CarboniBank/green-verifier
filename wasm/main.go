//go:build js && wasm

// Command wasm is the open verifier's browser build (A2 §10.1, A6 §2.3): the same walks as the CLI, compiled to
// WebAssembly. It exposes one function to the page, carboniVerify(rootText, fileBytes, kind, witnessText), which reads
// the mirrors through the browser's fetch and resolves to the run as JSON. witnessText is the reader's optional
// TopicInfoQuery witness file, "" when none was given (A2 §10.1). The page sends nothing to the registry.
package main

import (
	"context"
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/CarboniBank/green-verifier/open"
)

// Build names this build, set at link time.
var Build = "unstamped"

func main() {
	js.Global().Set("carboniVerify", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return js.Global().Get("Promise").Call("reject", "carboniVerify(rootText, fileBytes, kind, witnessText)")
		}
		root := []byte(args[0].String())
		file := make([]byte, args[1].Get("length").Int())
		js.CopyBytesToGo(file, args[1])
		kind := ""
		if len(args) > 2 && args[2].Type() == js.TypeString {
			kind = args[2].String()
		}
		witness := ""
		if len(args) > 3 && args[3].Type() == js.TypeString {
			witness = args[3].String()
		}
		handler := js.FuncOf(func(_ js.Value, p []js.Value) any {
			resolve := p[0]
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				out := open.RunPage(ctx, Build, root, file, kind, witness)
				b, err := json.Marshal(out)
				if err != nil {
					b = []byte(`{"exit":1,"outcome":"FAIL","on_record_lines":0}`)
				}
				resolve.Invoke(string(b))
			}()
			return nil
		})
		return js.Global().Get("Promise").New(handler)
	}))
	select {}
}
