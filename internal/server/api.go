package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/comasz/q-coffer/internal/store"
)

// apiVersion is the version of the HTTP API the paths start with.
const apiVersion = 1

// The text of the errors the API gives. They are written for the person who
// reads them, and none of them repeats anything the client sent.
const (
	msgNotFound      = "there is nothing at this address"
	msgBadMethod     = "this address does not take this kind of request"
	msgTooLarge      = "the request is larger than this vault accepts"
	msgNotQuantum    = "this connection does not use the hybrid post-quantum key exchange X25519MLKEM768, which this vault requires, so it was refused"
	msgWrongHost     = "this request was addressed to a name this vault does not answer to"
	msgInternalError = "something went wrong inside the vault; nothing was changed"
)

// errorBody is what every error answer holds.
type errorBody struct {
	Error string `json:"error"`
}

// writeJSON writes v as the answer. It sets the headers that every answer of the
// API has, so a route cannot forget them.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"`+msgInternalError+`"}`)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)+1))
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}

// methods maps an HTTP method to the handler that answers it on one path.
type methods map[string]http.HandlerFunc

// handle registers a path. A method it does not list gets 405 with the list of
// the ones it does take. HEAD is answered like GET.
func (s *Server) handle(path string, byMethod methods) {
	if byMethod[http.MethodGet] != nil && byMethod[http.MethodHead] == nil {
		byMethod[http.MethodHead] = byMethod[http.MethodGet]
	}
	allowed := make([]string, 0, len(byMethod))
	for m := range byMethod {
		allowed = append(allowed, m)
	}
	sort.Strings(allowed)
	allow := strings.Join(allowed, ", ")
	s.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		h, ok := byMethod[r.Method]
		if !ok {
			w.Header().Set("Allow", allow)
			writeError(w, http.StatusMethodNotAllowed, msgBadMethod)
			return
		}
		h(w, r)
	})
}

// routes registers every path of the API.
func (s *Server) routes() {
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, msgNotFound)
	})
	s.handle("/v1/health", methods{http.MethodGet: s.health})
	s.handle("/v1/whoami", methods{http.MethodGet: s.signed(anyoneWhoSigns, s.whoami)})
	s.passkeyRoutes()
	s.pairingRoutes()
}

// anyoneWhoSigns are the kinds of key that have a signing key: the owner's, an
// agent's and a device's. The recovery and break-glass entries hold a recipient
// only, and can sign nothing.
var anyoneWhoSigns = []store.KeyKind{store.KeyOwner, store.KeyAgent, store.KeyDevice}

// whoamiBody says which key a signed request was made with. It is the answer to
// "am I connected, and as what?", and tells the holder of a key nothing it does
// not know.
type whoamiBody struct {
	Key  string `json:"key"`
	Kind string `json:"kind"`
}

func (s *Server) whoami(w http.ResponseWriter, _ *http.Request, c Caller) {
	kind := "device"
	switch c.Kind { //nolint:exhaustive // only these three kinds can sign
	case store.KeyOwner:
		kind = "owner"
	case store.KeyAgent:
		kind = "agent"
	}
	writeJSON(w, http.StatusOK, whoamiBody{Key: c.Key.String(), Kind: kind})
}

// healthBody is the answer to the health check. It says that the vault is up and
// which API it speaks, and nothing about what it holds.
type healthBody struct {
	Status string `json:"status"`
	API    int    `json:"api"`
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthBody{Status: "ok", API: apiVersion})
}

// readBody reads the whole body of a request, which the middleware has already
// limited to the largest request the settings allow. If it is larger it answers
// 413 itself and returns false.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, msgTooLarge)
		} else {
			writeError(w, http.StatusBadRequest, "the request could not be read to its end")
		}
		return nil, false
	}
	return body, true
}
