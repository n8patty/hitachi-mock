package mockctl

import (
	"bytes"
	"encoding/json"
	"net/http"
	"runtime"
	"strconv"
	"strings"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hcp"
	"hitachi-mock/internal/hnas"
	"hitachi-mock/internal/middleware"
)

// Handler serves the /_mock/* runtime control plane for test automation:
//   - GET    /_mock/health
//   - GET    /_mock/stats
//   - POST   /_mock/reset
//   - GET    /_mock/faults
//   - POST   /_mock/faults
//   - DELETE /_mock/faults
//   - DELETE /_mock/faults/{id}
//   - GET    /_mock/token?user=...&pass=...
type Handler struct {
	cfg       config.Config
	seed      *config.SeedData
	hcpStore  *hcp.Store
	hnasStore *hnas.Store
	metrics   *middleware.Metrics
	faults    *middleware.FaultInjector
}

func NewHandler(cfg config.Config, seed *config.SeedData, hcpStore *hcp.Store, hnasStore *hnas.Store, metrics *middleware.Metrics, faults *middleware.FaultInjector) *Handler {
	return &Handler{
		cfg:       cfg,
		seed:      seed,
		hcpStore:  hcpStore,
		hnasStore: hnasStore,
		metrics:   metrics,
		faults:    faults,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/_mock")
	sub = strings.Trim(sub, "/")
	segs := strings.Split(sub, "/")
	if sub == "" {
		segs = nil
	}

	if len(segs) == 0 || segs[0] == "health" {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"authMode":    h.cfg.AuthMode,
			"discardBody": h.cfg.DiscardBody,
			"hcpSystem":   h.hcpStore.SystemName(),
			"hcpTenants":  len(h.hcpStore.ListTenants()),
			"hnasCluster": h.hnasStore.ClusterInfo().ClusterName,
		})
		return
	}

	switch segs[0] {
	case "stats":
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		writeJSON(w, http.StatusOK, map[string]any{
			"http": h.metrics.Snapshot(),
			"hcp":  h.hcpStore.SystemStats(),
			"hnas": h.hnasStore.SummaryCounts(),
			"runtime": map[string]any{
				"goroutines":     runtime.NumGoroutine(),
				"heapAllocBytes": mem.HeapAlloc,
				"heapObjects":    mem.HeapObjects,
				"numGC":          mem.NumGC,
			},
		})

	case "reset":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var hcpSeed *config.HCPSeed
		var hnasSeed *config.HNASSeed
		if h.seed != nil {
			hcpSeed = h.seed.HCP
			hnasSeed = h.seed.HNAS
		}
		h.hcpStore.Reset(h.cfg, hcpSeed)
		h.hnasStore.Reset(hnasSeed)
		if !strings.EqualFold(r.URL.Query().Get("keepFaults"), "true") {
			h.faults.Clear()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "reset",
		})

	case "faults":
		h.handleFaults(w, r, segs[1:])

	case "token":
		user := r.URL.Query().Get("user")
		pass := r.URL.Query().Get("pass")
		if user == "" {
			user = h.cfg.DefaultHCPUser
			pass = h.cfg.DefaultHCPPass
		}
		tok := hcp.ComputeHCPToken(user, pass)
		writeJSON(w, http.StatusOK, map[string]string{
			"username":      user,
			"token":         tok,
			"authorization": "HCP " + tok,
			"hnasApiKey":    h.cfg.DefaultHNASAPIKey,
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown /_mock endpoint"})
	}
}

func (h *Handler) handleFaults(w http.ResponseWriter, r *http.Request, segs []string) {
	switch r.Method {
	case http.MethodGet:
		rules := h.faults.List()
		writeJSON(w, http.StatusOK, map[string]any{"faults": rules, "count": len(rules)})
	case http.MethodPost:
		var rule middleware.FaultRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		created := h.faults.Add(rule)
		writeJSON(w, http.StatusCreated, created)
	case http.MethodDelete:
		if len(segs) == 0 {
			h.faults.Clear()
			writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
			return
		}
		if !h.faults.Remove(segs[0]) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "fault not found"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
