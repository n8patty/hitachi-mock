package server_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hcp"
	"hitachi-mock/internal/server"
)

func TestMultiListenerSelfSignedTLSAndMockControl(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.HCPAddr = "127.0.0.1:0"
	cfg.MAPIAddr = "127.0.0.1:0"
	cfg.HNASAddr = "127.0.0.1:0"
	cfg.TLSSelfSigned = true

	seed, err := config.LoadSeedFile("../../seed.example.json")
	if err != nil {
		t.Fatalf("load seed.example.json: %v", err)
	}

	srv, err := server.New(cfg, seed)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	addrs := srv.ListenAddrs()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 1. Seeded HCP object reachable over dedicated HTTPS HCP listener
	hcpAuth := "HCP " + hcp.ComputeHCPToken("svc_backup", "backup_password")
	req, _ := http.NewRequest(http.MethodGet, "https://"+addrs["hcp"]+"/rest/reports/2026/q4-summary.txt", nil)
	req.Header.Set("Authorization", hcpAuth)
	req.Header.Set("X-HCP-Tenant", "corp")
	req.Header.Set("X-HCP-Namespace", "compliance")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS HCP GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "Q4 compliance report payload" {
		t.Fatalf("unexpected seeded object: %d %q", resp.StatusCode, string(body))
	}

	// 2. Dedicated HTTPS MAPI listener
	req, _ = http.NewRequest(http.MethodGet, "https://"+addrs["mapi"]+"/mapi/tenants", nil)
	req.Header.Set("Authorization", hcpAuth)
	req.Header.Set("Accept", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS MAPI GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"corp"`) {
		t.Fatalf("unexpected MAPI tenants: %d %s", resp.StatusCode, string(body))
	}

	// 3. Dedicated HTTPS HNAS listener with seeded CI API key
	req, _ = http.NewRequest(http.MethodGet, "https://"+addrs["hnas"]+"/v8/cluster", nil)
	req.Header.Set("X-Api-Key", "hnas-ci-test-key")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS HNAS GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"hnas-lab-cluster"`) {
		t.Fatalf("unexpected HNAS cluster: %d %s", resp.StatusCode, string(body))
	}

	// 4. Mock Control Plane: fault injection + stats + reset
	unified := "https://" + addrs["unified"]
	resp, err = client.Post(unified+"/_mock/faults", "application/json", strings.NewReader(`{"id":"f503","pathPrefix":"/v8/storage/spans","statusCode":503,"rate":1.0}`))
	if err != nil {
		t.Fatalf("POST /_mock/faults: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 adding fault, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, unified+"/v8/storage/spans", nil)
	req.Header.Set("X-Api-Key", "hnas-ci-test-key")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET faulted span: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("X-Mock-Fault") != "f503" {
		t.Fatalf("expected injected 503 fault, got %d (%s)", resp.StatusCode, resp.Header.Get("X-Mock-Fault"))
	}

	// Reset clears faults & restores seeded state
	resp, err = client.Post(unified+"/_mock/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /_mock/reset: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset failed: %d", resp.StatusCode)
	}

	// Spans endpoint works again after reset
	req, _ = http.NewRequest(http.MethodGet, unified+"/v8/storage/spans", nil)
	req.Header.Set("X-Api-Key", "hnas-ci-test-key")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET spans after reset: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after reset, got %d", resp.StatusCode)
	}

	// Stats endpoint reports metrics
	resp, err = client.Get(unified + "/_mock/stats")
	if err != nil {
		t.Fatalf("GET /_mock/stats: %v", err)
	}
	var stats map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&stats)
	resp.Body.Close()
	if stats["http"] == nil || stats["hcp"] == nil || stats["hnas"] == nil {
		t.Fatalf("missing sections in /_mock/stats: %+v", stats)
	}
}
