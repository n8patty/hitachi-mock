package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// AuthMode controls authentication strictness across HCP and HNAS APIs.
type AuthMode string

const (
	// AuthNone disables all authentication checks.
	AuthNone AuthMode = "none"
	// AuthPermissive validates header format and verifies known users/keys,
	// while permitting well-formed unknown credentials for easy script testing.
	AuthPermissive AuthMode = "permissive"
	// AuthStrict requires registered users/API keys with matching secrets.
	AuthStrict AuthMode = "strict"
)

// Config holds server configuration and runtime behavior flags.
type Config struct {
	// Listeners
	HTTPAddr string `json:"httpAddr"` // Unified listener serving HCP REST/MAPI/MQE/HS3 + HNAS + /_mock
	HCPAddr  string `json:"hcpAddr"`  // Optional dedicated HCP Data/MQE/HS3 listener (e.g. :8443)
	MAPIAddr string `json:"mapiAddr"` // Optional dedicated HCP MAPI listener (e.g. :9090)
	HNASAddr string `json:"hnasAddr"` // Optional dedicated HNAS REST listener (e.g. :8444)

	// TLS configuration
	TLSCert       string   `json:"tlsCert"`
	TLSKey        string   `json:"tlsKey"`
	TLSSelfSigned bool     `json:"tlsSelfSigned"`
	TLSHosts      []string `json:"tlsHosts"`

	// Auth & routing behavior
	AuthMode          AuthMode `json:"authMode"`
	HCPSystemDomain   string   `json:"hcpSystemDomain"`
	DefaultTenant     string   `json:"defaultTenant"`
	DefaultNamespace  string   `json:"defaultNamespace"`
	AutoCreateNS      bool     `json:"autoCreateNamespace"`
	DefaultHCPUser    string   `json:"defaultHcpUser"`
	DefaultHCPPass    string   `json:"defaultHcpPass"`
	DefaultHNASUser   string   `json:"defaultHnasUser"`
	DefaultHNASPass   string   `json:"defaultHnasPass"`
	DefaultHNASAPIKey string   `json:"defaultHnasApiKey"`

	// Performance & storage tuning
	DiscardBody       bool          `json:"discardBody"`
	MaxObjectBytes    int64         `json:"maxObjectBytes"`
	AccessLog         bool          `json:"accessLog"`
	ReadHeaderTimeout time.Duration `json:"readHeaderTimeout"`
	IdleTimeout       time.Duration `json:"idleTimeout"`

	// Optional fixture file path
	SeedFile string `json:"seedFile"`
}

// DefaultConfig returns sensible high-performance defaults.
func DefaultConfig() Config {
	return Config{
		HTTPAddr:          ":8080",
		AuthMode:          AuthPermissive,
		HCPSystemDomain:   "hcp.mock.local",
		DefaultTenant:     "default",
		DefaultNamespace:  "default",
		AutoCreateNS:      true,
		DefaultHCPUser:    "admin",
		DefaultHCPPass:    "admin",
		DefaultHNASUser:   "supervisor",
		DefaultHNASPass:   "supervisor",
		DefaultHNASAPIKey: "hnas-mock-api-key",
		DiscardBody:       false,
		MaxObjectBytes:    256 << 20, // 256 MiB per object safety cap
		AccessLog:         false,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSHosts:          []string{"localhost", "*.localhost", "*.hcp.mock.local", "*.hcp.local", "127.0.0.1", "::1"},
	}
}

// SeedData allows pre-populating HCP tenants/namespaces/users and HNAS topology from JSON.
type SeedData struct {
	HCP  *HCPSeed  `json:"hcp,omitempty"`
	HNAS *HNASSeed `json:"hnas,omitempty"`
}

type HCPSeed struct {
	SystemName string            `json:"systemName,omitempty"`
	Tenants    []HCPTenantSeed   `json:"tenants,omitempty"`
	Objects    []HCPObjectSeed   `json:"objects,omitempty"`
}

type HCPTenantSeed struct {
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	HardQuota   string             `json:"hardQuota,omitempty"`
	SoftQuota   int                `json:"softQuota,omitempty"`
	Users       []HCPUserSeed      `json:"users,omitempty"`
	Namespaces  []HCPNamespaceSeed `json:"namespaces,omitempty"`
}

type HCPUserSeed struct {
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	FullName    string   `json:"fullName,omitempty"`
	Description string   `json:"description,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

type HCPNamespaceSeed struct {
	Name             string   `json:"name"`
	Description      string   `json:"description,omitempty"`
	HardQuota        string   `json:"hardQuota,omitempty"`
	SoftQuota        int      `json:"softQuota,omitempty"`
	HashScheme       string   `json:"hashScheme,omitempty"`
	EnterpriseMode   *bool    `json:"enterpriseMode,omitempty"`
	Versioning       *bool    `json:"versioning,omitempty"`
	SearchEnabled    *bool    `json:"searchEnabled,omitempty"`
	DPL              int      `json:"dpl,omitempty"`
	RetentionClasses []string `json:"retentionClasses,omitempty"`
}

type HCPObjectSeed struct {
	Tenant      string            `json:"tenant"`
	Namespace   string            `json:"namespace"`
	Path        string            `json:"path"`
	Content     string            `json:"content"`
	ContentType string            `json:"contentType,omitempty"`
	Retention   string            `json:"retention,omitempty"`
	Hold        bool              `json:"hold,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type HNASSeed struct {
	ClusterName string           `json:"clusterName,omitempty"`
	APIKeys     []HNASAPIKeySeed `json:"apiKeys,omitempty"`
}

type HNASAPIKeySeed struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	Role string `json:"role,omitempty"`
}

// LoadSeedFile reads and parses a JSON seed file.
func LoadSeedFile(path string) (*SeedData, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read seed file %q: %w", path, err)
	}
	var sd SeedData
	if err := json.Unmarshal(b, &sd); err != nil {
		return nil, fmt.Errorf("parse seed file %q: %w", path, err)
	}
	return &sd, nil
}
