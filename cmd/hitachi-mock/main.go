package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hcp"
	"hitachi-mock/internal/server"
)

func main() {
	cfg := config.DefaultConfig()

	var authModeStr string
	var tlsHostsCSV string
	var prodPorts bool

	flag.StringVar(&cfg.HTTPAddr, "http-addr", cfg.HTTPAddr, "Unified listener address serving HCP + HNAS + /_mock (empty to disable)")
	flag.StringVar(&cfg.HCPAddr, "hcp-addr", "", "Optional dedicated HCP Data/MQE/HS3 listener address (e.g. :8443)")
	flag.StringVar(&cfg.MAPIAddr, "mapi-addr", "", "Optional dedicated HCP MAPI listener address (e.g. :9090)")
	flag.StringVar(&cfg.HNASAddr, "hnas-addr", "", "Optional dedicated HNAS REST listener address (e.g. :8444)")
	flag.BoolVar(&prodPorts, "prod-ports", false, "Shortcut to also enable dedicated listeners on :8443 (HCP), :9090 (MAPI), :8444 (HNAS)")

	flag.BoolVar(&cfg.TLSSelfSigned, "tls-self-signed", false, "Enable HTTPS with an auto-generated in-memory self-signed certificate")
	flag.StringVar(&cfg.TLSCert, "tls-cert", "", "Path to TLS certificate PEM file")
	flag.StringVar(&cfg.TLSKey, "tls-key", "", "Path to TLS private key PEM file")
	flag.StringVar(&tlsHostsCSV, "tls-hosts", strings.Join(cfg.TLSHosts, ","), "Comma-separated SAN hostnames/IPs for self-signed TLS cert")

	flag.StringVar(&authModeStr, "auth", string(cfg.AuthMode), "Authentication mode: permissive | strict | none")
	flag.StringVar(&cfg.HCPSystemDomain, "hcp-domain", cfg.HCPSystemDomain, "Mock HCP Classic system domain for Host-based routing and X-HCP-ServicedBySystem")
	flag.StringVar(&cfg.DefaultTenant, "default-tenant", cfg.DefaultTenant, "Default HCP tenant when Host header has no tenant prefix")
	flag.StringVar(&cfg.DefaultNamespace, "default-namespace", cfg.DefaultNamespace, "Default HCP namespace when Host header has no namespace prefix")
	flag.BoolVar(&cfg.AutoCreateNS, "auto-create-ns", cfg.AutoCreateNS, "Auto-create unknown HCP tenants/namespaces on REST/HS3 requests")

	flag.StringVar(&cfg.DefaultHCPUser, "hcp-user", cfg.DefaultHCPUser, "Default HCP admin username")
	flag.StringVar(&cfg.DefaultHCPPass, "hcp-pass", cfg.DefaultHCPPass, "Default HCP admin password")
	flag.StringVar(&cfg.DefaultHNASUser, "hnas-user", cfg.DefaultHNASUser, "Default HNAS supervisor username")
	flag.StringVar(&cfg.DefaultHNASPass, "hnas-pass", cfg.DefaultHNASPass, "Default HNAS supervisor password")
	flag.StringVar(&cfg.DefaultHNASAPIKey, "hnas-api-key", cfg.DefaultHNASAPIKey, "Default HNAS X-Api-Key value")

	flag.BoolVar(&cfg.DiscardBody, "discard-body", false, "Benchmark/sink mode: hash and discard uploaded object bytes (zero payload RAM)")
	flag.Int64Var(&cfg.MaxObjectBytes, "max-object-bytes", cfg.MaxObjectBytes, "Max allowed object size in bytes (0 = unlimited)")
	flag.BoolVar(&cfg.AccessLog, "access-log", false, "Log every HTTP request (disabled by default for peak throughput)")
	flag.StringVar(&cfg.SeedFile, "seed", "", "Optional JSON seed file to pre-populate HCP & HNAS fixtures")

	flag.Parse()

	if prodPorts {
		if cfg.HCPAddr == "" {
			cfg.HCPAddr = ":8443"
		}
		if cfg.MAPIAddr == "" {
			cfg.MAPIAddr = ":9090"
		}
		if cfg.HNASAddr == "" {
			cfg.HNASAddr = ":8444"
		}
	}

	switch strings.ToLower(authModeStr) {
	case "none":
		cfg.AuthMode = config.AuthNone
	case "strict":
		cfg.AuthMode = config.AuthStrict
	case "permissive":
		cfg.AuthMode = config.AuthPermissive
	default:
		log.Fatalf("invalid -auth mode %q (expected permissive, strict, or none)", authModeStr)
	}

	if tlsHostsCSV != "" {
		raw := strings.Split(tlsHostsCSV, ",")
		cfg.TLSHosts = make([]string, 0, len(raw))
		for _, h := range raw {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				cfg.TLSHosts = append(cfg.TLSHosts, trimmed)
			}
		}
	}

	var seed *config.SeedData
	if cfg.SeedFile != "" {
		var err error
		seed, err = config.LoadSeedFile(cfg.SeedFile)
		if err != nil {
			log.Fatalf("failed to load seed file: %v", err)
		}
	}

	srv, err := server.New(cfg, seed)
	if err != nil {
		log.Fatalf("failed to initialize server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("failed to start server: %v", err)
	}

	scheme := "http"
	if cfg.TLSSelfSigned || (cfg.TLSCert != "" && cfg.TLSKey != "") {
		scheme = "https"
	}
	hcpToken := hcp.ComputeHCPToken(cfg.DefaultHCPUser, cfg.DefaultHCPPass)

	fmt.Printf("Hitachi HCP Classic & HNAS Mock Server started (auth=%s, discardBody=%v)\n", cfg.AuthMode, cfg.DiscardBody)
	for name, addr := range srv.ListenAddrs() {
		fmt.Printf("  %-8s listener: %s://%s\n", name, scheme, addr)
	}
	fmt.Printf("  HCP Auth Header : Authorization: HCP %s  (user=%s pass=%s)\n", hcpToken, cfg.DefaultHCPUser, cfg.DefaultHCPPass)
	fmt.Printf("  HNAS Auth Header: X-Api-Key: %s  (user=%s pass=%s)\n", cfg.DefaultHNASAPIKey, cfg.DefaultHNASUser, cfg.DefaultHNASPass)
	fmt.Println("Press Ctrl+C to shut down.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nShutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}
