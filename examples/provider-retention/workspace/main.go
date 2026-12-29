// Command workspace is a local stand-in for one workspace (account) of a
// provider with the Anthropic Messages format, for the provider-retention
// example. It sends nothing anywhere: it answers POST /v1/messages with a
// fixed message, demands the workspace's own API key, counts the requests it
// received and can be told to fail.
//
//	workspace -name zdr -addr 127.0.0.1:19101 -key <the workspace's key>
//
// Control routes, for the demo script:
//
//	GET  /__calls             {"name":"zdr","calls":3}
//	POST /__fault?status=503  answer every request with that status; 0 recovers
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

func main() {
	name := flag.String("name", "workspace", "name the stand-in answers with")
	addr := flag.String("addr", "127.0.0.1:19101", "loopback address to listen on")
	key := flag.String("key", "", "API key a request must present in x-api-key")
	flag.Parse()
	if *key == "" {
		log.Fatal("workspace: -key is required")
	}

	var calls, fault atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__calls", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"name": *name, "calls": calls.Load()})
	})
	mux.HandleFunc("POST /__fault", func(w http.ResponseWriter, r *http.Request) {
		status, err := strconv.Atoi(r.URL.Query().Get("status"))
		if err != nil || (status != 0 && (status < 400 || status > 599)) {
			http.Error(w, "status must be 0 or an HTTP error status", http.StatusBadRequest)
			return
		}
		fault.Store(int64(status))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/messages", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var body struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("x-api-key") != *key {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"type":"error","error":{"type":"authentication_error","message":"%s workspace: not this workspace's key"}}`, *name)
			return
		}
		if status := int(fault.Load()); status != 0 {
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"type":"error","error":{"type":"overloaded_error","message":"%s workspace answered %d"}}`, *name, status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_standin", "type": "message", "role": "assistant", "model": body.Model,
			"content":     []map[string]string{{"type": "text", "text": *name + " workspace"}},
			"stop_reason": "end_turn",
			"usage":       map[string]int{"input_tokens": 12, "output_tokens": 6},
		})
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("workspace %s listening on %s", *name, *addr)
	log.Fatal(srv.ListenAndServe())
}
