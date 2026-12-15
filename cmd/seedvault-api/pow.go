package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/pow"
)

// registerPoWRoutes mounts the storage-bound proof-of-work coordinator:
//
//	GET  /api/v1/pow/challenge     current epoch (seed, target, recall set)
//	POST /api/v1/pow/solutions     submit a solution (verified, then credited)
//	GET  /api/v1/pow/ledger        miners ranked by credited work, recent epochs
//	GET  /api/v1/pow/epochs/{n}    one epoch with its accepted solutions (for audits)
func registerPoWRoutes(mux *http.ServeMux, store *catalog.Store, cfg apiConfig) {
	ledger := cfg.pow
	entries := store.VerifiedEntries
	lookup := pow.CatalogLookup(store.GetByInfoHash)
	submitLimiter := newRateLimiter(120, time.Minute)
	readLimiter := newRateLimiter(240, time.Minute)

	mux.HandleFunc("/api/v1/pow/challenge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		if !readLimiter.allow(clientIP(r, cfg)) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		ch, err := ledger.Challenge(entries)
		if err != nil {
			if errors.Is(err, pow.ErrNoRecallData) {
				writeError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			log.Printf("[seedvault-api] pow challenge: %v", err)
			writeError(w, http.StatusInternalServerError, "could not build a challenge")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, ch)
	})

	mux.HandleFunc("/api/v1/pow/solutions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if cfg.readOnly {
			writeError(w, http.StatusForbidden, "this gateway is read-only; submit solutions to the coordinating gateway")
			return
		}
		if !submitLimiter.allow(clientIP(r, cfg)) {
			writeError(w, http.StatusTooManyRequests, "solution submission rate limit exceeded")
			return
		}
		var sol pow.Solution
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sol); err != nil {
			writeError(w, http.StatusBadRequest, "invalid solution JSON: "+err.Error())
			return
		}
		if len(sol.Proof) > pow.MaxProofDepth || len(sol.Block) > pow.BlockSize {
			writeError(w, http.StatusBadRequest, "solution exceeds protocol size limits")
			return
		}
		acc, err := ledger.Submit(&sol, entries, lookup)
		switch {
		case err == nil:
			writeJSON(w, http.StatusCreated, acc)
		case errors.Is(err, pow.ErrDuplicate):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, pow.ErrNoRecallData):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		}
	})

	mux.HandleFunc("/api/v1/pow/ledger", func(w http.ResponseWriter, r *http.Request) {
		if !readLimiter.allow(clientIP(r, cfg)) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=15")
		writeJSON(w, http.StatusOK, ledger.View(24))
	})

	mux.HandleFunc("/api/v1/pow/epochs/", func(w http.ResponseWriter, r *http.Request) {
		if !readLimiter.allow(clientIP(r, cfg)) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		n, err := strconv.ParseUint(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/pow/epochs/"), "/"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "expected /api/v1/pow/epochs/{epoch number}")
			return
		}
		ep, ok := ledger.Epoch(n)
		if !ok {
			writeError(w, http.StatusNotFound, "epoch not found (only recent epochs are retained)")
			return
		}
		writeJSON(w, http.StatusOK, ep)
	})
}
