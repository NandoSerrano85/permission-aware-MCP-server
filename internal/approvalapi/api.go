// Package approvalapi is the HTTP API through which people decide what agents proposed.
// The tracker's web app calls it for the person who is signed in.
//
//	GET  /v1/workspaces/{workspace}/proposals
//	POST /v1/workspaces/{workspace}/proposals/{id}/approve
//	POST /v1/workspaces/{workspace}/proposals/{id}/reject    {"note": "..."}
//
// Every request carries the person's own sign-in token for the tracker, as a bearer
// token. This server does not read it: it hands it to the tracker, which says who it is
// and writes an approved change only for an approver. There is no route that decides
// more than one proposal.
package approvalapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// The longest body read: a note of 2000 characters fits several times over.
const maxBody = 16 << 10

// Handler serves the API.
type Handler struct {
	desk *service.Desk
	log  *slog.Logger
	mux  *http.ServeMux
}

// New makes a Handler.
func New(desk *service.Desk, log *slog.Logger) *Handler {
	h := &Handler{desk: desk, log: log, mux: http.NewServeMux()}
	const proposals = "/v1/workspaces/{workspace}/proposals"
	h.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		write(w, http.StatusOK, map[string]bool{"ok": true})
	})
	h.mux.HandleFunc("GET "+proposals, h.handle(func(token string, r *http.Request) (any, error) {
		return desk.Waiting(token, r.PathValue("workspace"))
	}))
	h.mux.HandleFunc("POST "+proposals+"/{id}/approve", h.handle(func(token string, r *http.Request) (any, error) {
		if err := empty(r); err != nil {
			return nil, err
		}
		return desk.Approve(token, r.PathValue("workspace"), r.PathValue("id"))
	}))
	h.mux.HandleFunc("POST "+proposals+"/{id}/reject", h.handle(func(token string, r *http.Request) (any, error) {
		var in struct {
			Note string `json:"note"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&in); err != nil {
			var tooLong *http.MaxBytesError
			if errors.As(err, &tooLong) {
				return nil, &service.DeskRefusal{Code: "too_large", Message: "That is too large to accept. Send less at once."}
			}
			return nil, &service.DeskRefusal{Code: "invalid", Message: "Send one JSON object with a note."}
		}
		// One object and nothing after it.
		if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
			return nil, &service.DeskRefusal{Code: "invalid", Message: "Send one JSON object with a note, and nothing after it."}
		}
		return desk.Reject(token, r.PathValue("workspace"), r.PathValue("id"), in.Note)
	}))
	h.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, &service.DeskRefusal{Code: "not_found", Message: "There is nothing at this address."})
	})
	return h
}

// empty refuses an approval that says anything: there is nothing to say but which one.
func empty(r *http.Request) error {
	var one [1]byte
	if n, _ := r.Body.Read(one[:]); n > 0 {
		return &service.DeskRefusal{Code: "invalid", Message: "An approval names one proposal in its address and sends nothing else."}
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

var statuses = map[string]int{
	"invalid": http.StatusUnprocessableEntity, "not_found": http.StatusNotFound, "conflict": http.StatusConflict,
	"stale": http.StatusConflict, "void": http.StatusConflict, "forbidden": http.StatusForbidden,
	"unauthenticated": http.StatusUnauthorized, "too_large": http.StatusRequestEntityTooLarge,
	"unavailable": http.StatusBadGateway, "paused": http.StatusServiceUnavailable,
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, refused *service.DeskRefusal) {
	status, known := statuses[refused.Code]
	if !known {
		status = http.StatusBadRequest
	}
	write(w, status, map[string]any{"error": map[string]string{
		"code": refused.Code, "field": refused.Field, "message": refused.Message}})
}

func (h *Handler) handle(serve func(token string, r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		began := time.Now()
		status := http.StatusOK
		// The pattern, never the path's own text, and no header: that is where the token is.
		defer func() {
			h.log.Info("request", "route", r.Pattern, "status", status, "ms", time.Since(began).Milliseconds())
		}()
		scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, &service.DeskRefusal{Code: "unauthenticated", Message: "Sign in first."})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		out, err := serve(strings.TrimSpace(token), r)
		var refused *service.DeskRefusal
		var backend ports.BackendError
		var limited *ports.RateLimitedError
		switch {
		case err == nil:
			write(w, status, out)
			return
		case errors.As(err, &refused):
		case errors.As(err, &backend), errors.As(err, &limited):
			h.log.Error("the tracker could not be asked", "route", r.Pattern, "error", err)
			refused = &service.DeskRefusal{Code: "unavailable", Message: "The tracker could not be reached, so nothing is " +
				"known to have been written. Look at the issue before you try again."}
			if backend == ports.OldTracker {
				refused.Message = "The tracker is older than the approval service needs, so what waits cannot be shown or " +
					"decided. Ask whoever runs Zentik to update the tracker."
			} else if r.Method == http.MethodGet {
				refused.Message = "The tracker could not be reached, so what waits cannot be shown. Try again in a moment."
			}
		default:
			h.log.Error("request failed", "route", r.Pattern, "error", err)
			refused = &service.DeskRefusal{Code: "internal", Message: "Something went wrong on our side. Try again in a moment."}
		}
		status = statuses[refused.Code]
		if status == 0 {
			status = http.StatusInternalServerError
		}
		if refused.Code == "internal" {
			write(w, status, map[string]any{"error": map[string]string{"code": refused.Code, "message": refused.Message}})
			return
		}
		fail(w, refused)
	}
}
