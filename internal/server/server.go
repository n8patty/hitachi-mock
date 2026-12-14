package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hcp"
	"hitachi-mock/internal/hnas"
	"hitachi-mock/internal/middleware"
	"hitachi-mock/internal/mockctl"
	"hitachi-mock/internal/tlsutil"
)

// Server wires together the HCP Classic mock, HNAS REST mock, and Mock Control Plane
// across one unified listener and/or dedicated production-like listeners.
type Server struct {
	Cfg       config.Config
	HCPStore  *hcp.Store
	HNASStore *hnas.Store
	Metrics   *middleware.Metrics
	Faults    *middleware.FaultInjector

	unifiedHandler http.Handler
	hcpHandler     http.Handler
	mapiHandler    http.Handler
	hnasHandler    http.Handler

	tlsCfg *tls.Config

	mu      sync.Mutex
	servers []*http.Server
	addrs   map[string]string
}

// New constructs a Server ready to serve or be embedded directly in httptest.
func New(cfg config.Config, seed *config.SeedData) (*Server, error) {
	var hcpSeed *config.HCPSeed
	var hnasSeed *config.HNASSeed
	if seed != nil {
		hcpSeed = seed.HCP
		hnasSeed = seed.HNAS
	}

	tlsCfg, err := tlsutil.BuildTLSConfig(cfg.TLSCert, cfg.TLSKey, cfg.TLSSelfSigned, cfg.TLSHosts)
	if err != nil {
		return nil, err
	}

	hcpStore := hcp.NewStore(cfg, hcpSeed)
	hnasStore := hnas.NewStore(cfg, hnasSeed)
	metrics := middleware.NewMetrics()
	faults := middleware.NewFaultInjector()

	hcpH := hcp.NewHandler(hcpStore)
	hnasH := hnas.NewHandler(hnasStore)
	ctlH := mockctl.NewHandler(cfg, seed, hcpStore, hnasStore, metrics, faults)

	unifiedCore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/_mock" || strings.HasPrefix(p, "/_mock/"):
			ctlH.ServeHTTP(w, r)
		case hnas.IsHNASPath(p):
			hnasH.ServeHTTP(w, r)
		case p == "/rest" || strings.HasPrefix(p, "/rest/") ||
			p == "/mapi" || strings.HasPrefix(p, "/mapi/") ||
			p == "/query" || strings.HasPrefix(p, "/query/") ||
			p == "/hs3" || strings.HasPrefix(p, "/hs3/") ||
			strings.HasPrefix(p, "/namespaces/"):
			hcpH.ServeHTTP(w, r)
		case p == "/":
			writeIndex(w, cfg, hcpStore, hnasStore)
		default:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"route not found; see GET / for available HCP Classic, HNAS, and /_mock endpoints"}`))
		}
	})

	mapiCore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_mock") {
			ctlH.ServeHTTP(w, r)
			return
		}
		hcpH.ServeMAPI(w, r)
	})

	hnasCore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_mock") {
			ctlH.ServeHTTP(w, r)
			return
		}
		hnasH.ServeHTTP(w, r)
	})

	hcpCore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_mock") {
			ctlH.ServeHTTP(w, r)
			return
		}
		hcpH.ServeHTTP(w, r)
	})

	return &Server{
		Cfg:            cfg,
		HCPStore:       hcpStore,
		HNASStore:      hnasStore,
		Metrics:        metrics,
		Faults:         faults,
		unifiedHandler: middleware.Wrap(unifiedCore, metrics, faults, cfg.AccessLog),
		hcpHandler:     middleware.Wrap(hcpCore, metrics, faults, cfg.AccessLog),
		mapiHandler:    middleware.Wrap(mapiCore, metrics, faults, cfg.AccessLog),
		hnasHandler:    middleware.Wrap(hnasCore, metrics, faults, cfg.AccessLog),
		tlsCfg:         tlsCfg,
		addrs:          make(map[string]string),
	}, nil
}

// Handler returns the unified HTTP handler (useful for httptest.NewServer).
func (s *Server) Handler() http.Handler {
	return s.unifiedHandler
}

// Start binds and starts all configured HTTP/HTTPS listeners in background goroutines.
func (s *Server) Start() error {
	type binding struct {
		name    string
		addr    string
		handler http.Handler
	}
	var bindings []binding
	if s.Cfg.HTTPAddr != "" {
		bindings = append(bindings, binding{name: "unified", addr: s.Cfg.HTTPAddr, handler: s.unifiedHandler})
	}
	if s.Cfg.HCPAddr != "" {
		bindings = append(bindings, binding{name: "hcp", addr: s.Cfg.HCPAddr, handler: s.hcpHandler})
	}
	if s.Cfg.MAPIAddr != "" {
		bindings = append(bindings, binding{name: "mapi", addr: s.Cfg.MAPIAddr, handler: s.mapiHandler})
	}
	if s.Cfg.HNASAddr != "" {
		bindings = append(bindings, binding{name: "hnas", addr: s.Cfg.HNASAddr, handler: s.hnasHandler})
	}
	if len(bindings) == 0 {
		return fmt.Errorf("at least one listener address must be configured")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, b := range bindings {
		ln, err := net.Listen("tcp", b.addr)
		if err != nil {
			_ = s.closeAllLocked()
			return fmt.Errorf("listen %s (%s): %w", b.name, b.addr, err)
		}
		actualAddr := ln.Addr().String()
		s.addrs[b.name] = actualAddr

		srv := &http.Server{
			Handler:           b.handler,
			ReadHeaderTimeout: s.Cfg.ReadHeaderTimeout,
			IdleTimeout:       s.Cfg.IdleTimeout,
			MaxHeaderBytes:    1 << 20,
		}
		if s.tlsCfg != nil {
			clonedTLS := s.tlsCfg.Clone()
			srv.TLSConfig = clonedTLS
			ln = tls.NewListener(ln, clonedTLS)
		}
		s.servers = append(s.servers, srv)

		go func(name string, server *http.Server, listener net.Listener) {
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[%s] listener error: %v", name, err)
			}
		}(b.name, srv, ln)
	}
	return nil
}

// ListenAddrs returns the bound addresses keyed by listener name ("unified", "hcp", "mapi", "hnas").
func (s *Server) ListenAddrs() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.addrs))
	for k, v := range s.addrs {
		out[k] = v
	}
	return out
}

// Shutdown gracefully stops all running HTTP/HTTPS listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srvs := append([]*http.Server(nil), s.servers...)
	s.servers = nil
	s.mu.Unlock()

	var firstErr error
	for _, srv := range srvs {
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) closeAllLocked() error {
	for _, srv := range s.servers {
		_ = srv.Close()
	}
	s.servers = nil
	return nil
}

func writeIndex(w http.ResponseWriter, cfg config.Config, hcpStore *hcp.Store, hnasStore *hnas.Store) {
	info := map[string]any{
		"service":  "hitachi-mock",
		"authMode": cfg.AuthMode,
		"hcpClassic": map[string]any{
			"systemDomain":     hcpStore.SystemName(),
			"defaultTenant":    hcpStore.DefaultTenant(),
			"defaultNamespace": hcpStore.DefaultNamespace(),
			"endpoints": []string{
				"PUT/GET/HEAD/POST/DELETE /rest/{path}",
				"GET/PUT/POST/DELETE /mapi/tenants/{tenant}/namespaces/{namespace}/...",
				"POST /query (MQE XML/JSON)",
				"GET/PUT/HEAD/DELETE /hs3/{bucket}/{key}",
			},
		},
		"hnas": map[string]any{
			"cluster":     hnasStore.ClusterInfo().ClusterName,
			"apiVersions": []string{"v7", "v8", "v9"},
			"endpoints": []string{
				"GET /v8/cluster/nodes",
				"GET/POST/PUT/DELETE /v8/storage/virtual-servers",
				"GET/POST/PUT/DELETE /v8/storage/spans",
				"GET/POST/PUT/DELETE /v8/storage/filesystems",
				"GET/POST/PUT/DELETE /v8/storage/virtual-volumes",
				"GET/POST/PUT/DELETE /v8/storage/quotas",
				"GET/POST/PUT/DELETE /v8/storage/cifs-shares",
				"GET/POST/PUT/DELETE /v8/storage/nfs-exports",
				"GET/POST/DELETE /v8/storage/snapshots",
				"GET /v8/jobs",
			},
		},
		"mockControl": []string{
			"GET /_mock/health",
			"GET /_mock/stats",
			"POST /_mock/reset",
			"GET/POST/DELETE /_mock/faults",
			"GET /_mock/token",
		},
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(info)
}
