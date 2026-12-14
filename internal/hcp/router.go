package hcp

import (
	"net"
	"net/http"
	"strings"
)

// Handler dispatches all HCP Classic APIs:
//   - Native REST Data API: /rest/... (and /namespaces/{ns}/rest/...)
//   - Management API (MAPI): /mapi/...
//   - Metadata Query Engine (MQE): /query
//   - HS3 S3-Compatible API: /hs3/...
type Handler struct {
	store *Store
}

// NewHandler creates an HCP HTTP handler backed by store.
func NewHandler(store *Store) *Handler {
	return &Handler{store: store}
}

// ServeHTTP handles any HCP Classic route.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	explicitTenant, explicitNS := h.extractExplicitTenantNamespace(r)
	tenantName := explicitTenant
	if tenantName == "" {
		tenantName = h.store.DefaultTenant()
	}
	nsName := explicitNS
	if nsName == "" {
		nsName = h.store.DefaultNamespace()
	}

	id, authStatus, authErr := h.store.Authenticate(r, tenantName)
	if authStatus != http.StatusOK {
		h.writeHCPError(w, authStatus, authErr)
		return
	}

	switch {
	case path == "/rest" || strings.HasPrefix(path, "/rest/"):
		objPath := strings.TrimPrefix(path, "/rest")
		h.handleREST(w, r, tenantName, nsName, objPath, id)
	case strings.HasPrefix(path, "/namespaces/"):
		// Convenience path-style routing: /namespaces/{ns}/rest/{objPath}
		rest := strings.TrimPrefix(path, "/namespaces/")
		if idx := strings.Index(rest, "/rest"); idx > 0 {
			pathNS := rest[:idx]
			objPath := strings.TrimPrefix(rest[idx:], "/rest")
			h.handleREST(w, r, tenantName, pathNS, objPath, id)
			return
		}
		h.writeHCPError(w, http.StatusNotFound, "Not found")
	case path == "/mapi" || strings.HasPrefix(path, "/mapi/"):
		h.handleMAPI(w, r, id)
	case path == "/query" || strings.HasPrefix(path, "/query/"):
		h.handleQuery(w, r, explicitTenant, explicitNS)
	case path == "/hs3" || strings.HasPrefix(path, "/hs3/"):
		h.handleHS3(w, r, tenantName, id)
	default:
		h.writeHCPError(w, http.StatusNotFound, "Unknown HCP endpoint")
	}
}

// ServeMAPI serves MAPI-only traffic on a dedicated MAPI listener (e.g. :9090).
func (h *Handler) ServeMAPI(w http.ResponseWriter, r *http.Request) {
	tenantName, _ := h.extractExplicitTenantNamespace(r)
	if tenantName == "" {
		tenantName = h.store.DefaultTenant()
	}
	id, authStatus, authErr := h.store.Authenticate(r, tenantName)
	if authStatus != http.StatusOK {
		h.writeHCPError(w, authStatus, authErr)
		return
	}
	if r.URL.Path == "/mapi" || strings.HasPrefix(r.URL.Path, "/mapi/") {
		h.handleMAPI(w, r, id)
		return
	}
	h.writeHCPError(w, http.StatusNotFound, "Expected /mapi/ endpoint")
}

// extractExplicitTenantNamespace extracts tenant & namespace explicitly specified via:
//  1. Headers X-HCP-Tenant / X-HCP-Namespace
//  2. Virtual-hosted FQDN in Host header:
//       - <namespace>.<tenant>.<systemDomain>
//       - <tenant>.<systemDomain>
//       - <namespace>.<tenant>.localhost / <namespace>.<tenant>.<domain>.<tld>
// Returns empty strings when not explicitly specified (e.g. localhost or IP address).
func (h *Handler) extractExplicitTenantNamespace(r *http.Request) (tenant, namespace string) {
	hdrTenant := strings.TrimSpace(r.Header.Get("X-HCP-Tenant"))
	hdrNS := strings.TrimSpace(r.Header.Get("X-HCP-Namespace"))
	if hdrTenant != "" || hdrNS != "" {
		return hdrTenant, hdrNS
	}

	host := r.Host
	if hpart, _, err := net.SplitHostPort(host); err == nil {
		host = hpart
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	if host != "" && host != "localhost" && net.ParseIP(host) == nil {
		sysDomain := strings.ToLower(h.store.SystemName())
		if strings.HasSuffix(host, "."+sysDomain) {
			prefix := strings.TrimSuffix(host, "."+sysDomain)
			parts := strings.Split(prefix, ".")
			switch len(parts) {
			case 1:
				if parts[0] != "admin" {
					return parts[0], ""
				}
			default:
				return parts[1], parts[0]
			}
		} else {
			labels := strings.Split(host, ".")
			if len(labels) == 3 && labels[2] == "localhost" {
				return labels[1], labels[0]
			}
			if len(labels) == 2 && labels[1] == "localhost" && labels[0] != "admin" {
				return labels[0], ""
			}
			if len(labels) >= 4 && labels[0] != "admin" {
				return labels[1], labels[0]
			}
		}
	}

	return "", ""
}
