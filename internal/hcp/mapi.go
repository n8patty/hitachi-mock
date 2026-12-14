package hcp

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MAPI wire representations (dual XML + JSON).

type mapiTenantsList struct {
	XMLName xml.Name        `xml:"tenants" json:"-"`
	Names   []string        `xml:"name,omitempty" json:"name,omitempty"`
	Tenants []mapiTenantDTO `xml:"tenant,omitempty" json:"tenant,omitempty"`
}

type mapiTenantDTO struct {
	XMLName                     xml.Name `xml:"tenant" json:"-"`
	Name                        string   `xml:"name" json:"name"`
	SystemVisibleDescription    string   `xml:"systemVisibleDescription,omitempty" json:"systemVisibleDescription,omitempty"`
	TenantVisibleDescription    string   `xml:"tenantVisibleDescription,omitempty" json:"tenantVisibleDescription,omitempty"`
	HardQuota                   string   `xml:"hardQuota,omitempty" json:"hardQuota,omitempty"`
	SoftQuota                   int      `xml:"softQuota,omitempty" json:"softQuota,omitempty"`
	NamespaceQuota              int      `xml:"namespaceQuota,omitempty" json:"namespaceQuota,omitempty"`
	AuthenticationTypes         []string `xml:"authenticationTypes>authenticationType,omitempty" json:"authenticationTypes,omitempty"`
	Tags                        []string `xml:"tags>tag,omitempty" json:"tags,omitempty"`
	AdministrationAllowed       *bool    `xml:"administrationAllowed,omitempty" json:"administrationAllowed,omitempty"`
	ComplianceConfigEnabled     *bool    `xml:"complianceConfigurationEnabled,omitempty" json:"complianceConfigurationEnabled,omitempty"`
	VersioningConfigEnabled     *bool    `xml:"versioningConfigurationEnabled,omitempty" json:"versioningConfigurationEnabled,omitempty"`
	SearchConfigEnabled         *bool    `xml:"searchConfigurationEnabled,omitempty" json:"searchConfigurationEnabled,omitempty"`
	ReplicationConfigEnabled    *bool    `xml:"replicationConfigurationEnabled,omitempty" json:"replicationConfigurationEnabled,omitempty"`
	ServiceRemoteSystemRequests *bool    `xml:"serviceRemoteSystemRequests,omitempty" json:"serviceRemoteSystemRequests,omitempty"`
	MaxNamespacesPerUser        int      `xml:"maxNamespacesPerUser,omitempty" json:"maxNamespacesPerUser,omitempty"`
	CreationTime                string   `xml:"creationTime,omitempty" json:"creationTime,omitempty"`
}

type mapiNamespacesList struct {
	XMLName    xml.Name           `xml:"namespaces" json:"-"`
	Names      []string           `xml:"name,omitempty" json:"name,omitempty"`
	Namespaces []mapiNamespaceDTO `xml:"namespace,omitempty" json:"namespace,omitempty"`
}

type mapiNamespaceDTO struct {
	XMLName                       xml.Name `xml:"namespace" json:"-"`
	Name                          string   `xml:"name" json:"name"`
	Description                   string   `xml:"description,omitempty" json:"description,omitempty"`
	HardQuota                     string   `xml:"hardQuota,omitempty" json:"hardQuota,omitempty"`
	SoftQuota                     int      `xml:"softQuota,omitempty" json:"softQuota,omitempty"`
	HashScheme                    string   `xml:"hashScheme,omitempty" json:"hashScheme,omitempty"`
	EnterpriseMode                *bool    `xml:"enterpriseMode,omitempty" json:"enterpriseMode,omitempty"`
	SearchEnabled                 *bool    `xml:"searchEnabled,omitempty" json:"searchEnabled,omitempty"`
	IndexingEnabled               *bool    `xml:"indexingEnabled,omitempty" json:"indexingEnabled,omitempty"`
	CustomMetadataIndexingEnabled *bool    `xml:"customMetadataIndexingEnabled,omitempty" json:"customMetadataIndexingEnabled,omitempty"`
	VersioningEnabled             *bool    `xml:"versioningEnabled,omitempty" json:"versioningEnabled,omitempty"`
	DPL                           int      `xml:"dpl,omitempty" json:"dpl,omitempty"`
	OptimizedFor                  string   `xml:"optimizedFor,omitempty" json:"optimizedFor,omitempty"`
	ACLsUsage                     string   `xml:"aclsUsage,omitempty" json:"aclsUsage,omitempty"`
	OwnerType                     string   `xml:"ownerType,omitempty" json:"ownerType,omitempty"`
	Tags                          []string `xml:"tags>tag,omitempty" json:"tags,omitempty"`
	CreationTime                  string   `xml:"creationTime,omitempty" json:"creationTime,omitempty"`
}

type mapiUserAccountsList struct {
	XMLName      xml.Name      `xml:"userAccounts" json:"-"`
	Usernames    []string      `xml:"username,omitempty" json:"username,omitempty"`
	UserAccounts []UserAccount `xml:"userAccount,omitempty" json:"userAccount,omitempty"`
}

type mapiGroupAccountsList struct {
	XMLName       xml.Name       `xml:"groupAccounts" json:"-"`
	Groupnames    []string       `xml:"groupname,omitempty" json:"groupname,omitempty"`
	GroupAccounts []GroupAccount `xml:"groupAccount,omitempty" json:"groupAccount,omitempty"`
}

type mapiRetentionClassList struct {
	XMLName          xml.Name         `xml:"retentionClasses" json:"-"`
	Names            []string         `xml:"name,omitempty" json:"name,omitempty"`
	RetentionClasses []RetentionClass `xml:"retentionClass,omitempty" json:"retentionClass,omitempty"`
}

type mapiDataAccessPerms struct {
	XMLName             xml.Name                `xml:"dataAccessPermissions" json:"-"`
	NamespacePermission []mapiNamespacePermItem `xml:"namespacePermission" json:"namespacePermission"`
}

type mapiNamespacePermItem struct {
	NamespaceName string   `xml:"namespaceName" json:"namespaceName"`
	Permissions   []string `xml:"permissions>permission" json:"permissions"`
}

type mapiStatisticsDTO struct {
	XMLName xml.Name `xml:"statistics" json:"-"`
	StatsSnapshot
}

type mapiChargebackReport struct {
	XMLName xml.Name              `xml:"chargebackReport" json:"-"`
	Data    []mapiChargebackEntry `xml:"chargebackData" json:"chargebackData"`
}

type mapiChargebackEntry struct {
	SystemName          string `xml:"systemName" json:"systemName"`
	TenantName          string `xml:"tenantName,omitempty" json:"tenantName,omitempty"`
	NamespaceName       string `xml:"namespaceName,omitempty" json:"namespaceName,omitempty"`
	StartTime           string `xml:"startTime" json:"startTime"`
	EndTime             string `xml:"endTime" json:"endTime"`
	ObjectCount         int64  `xml:"objectCount" json:"objectCount"`
	IngestedVolume      int64  `xml:"ingestedVolume" json:"ingestedVolume"`
	StorageCapacityUsed int64  `xml:"storageCapacityUsed" json:"storageCapacityUsed"`
	BytesIn             int64  `xml:"bytesIn" json:"bytesIn"`
	BytesOut            int64  `xml:"bytesOut" json:"bytesOut"`
	Reads               int64  `xml:"reads" json:"reads"`
	Writes              int64  `xml:"writes" json:"writes"`
	Deletes             int64  `xml:"deletes" json:"deletes"`
}

func (h *Handler) handleMAPI(w http.ResponseWriter, r *http.Request, id AuthIdentity) {
	sub := strings.TrimPrefix(r.URL.Path, "/mapi")
	sub = strings.TrimPrefix(sub, "/v1")
	sub = strings.Trim(sub, "/")

	segs := splitPath(sub)
	pretty := r.URL.Query().Has("prettyprint")
	verbose := parseBoolParam(r.URL.Query().Get("verbose"))

	if len(segs) == 0 {
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, struct {
			XMLName    xml.Name `xml:"mapi" json:"-"`
			SystemName string   `xml:"systemName" json:"systemName"`
			Version    string   `xml:"version" json:"version"`
			Status     string   `xml:"status" json:"status"`
		}{SystemName: h.store.SystemName(), Version: "9.4.0", Status: "ONLINE"}, pretty)
		return
	}

	switch segs[0] {
	case "services":
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, struct {
			XMLName xml.Name `xml:"services" json:"-"`
			Status  string   `xml:"status" json:"status"`
			MAPI    string   `xml:"mapi" json:"mapi"`
		}{Status: "AVAILABLE", MAPI: "ENABLED"}, pretty)
		return

	case "system":
		h.handleMAPISystem(w, r, segs[1:], pretty)
		return

	case "tenants":
		h.handleMAPITenants(w, r, segs[1:], verbose, pretty)
		return

	default:
		h.writeHCPError(w, http.StatusNotFound, "Unknown MAPI endpoint: /mapi/"+sub)
	}
}

func (h *Handler) handleMAPISystem(w http.ResponseWriter, r *http.Request, segs []string, pretty bool) {
	if len(segs) == 0 {
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, struct {
			XMLName    xml.Name `xml:"system" json:"-"`
			SystemName string   `xml:"systemName" json:"systemName"`
			Version    string   `xml:"softwareVersion" json:"softwareVersion"`
			Status     string   `xml:"status" json:"status"`
		}{SystemName: h.store.SystemName(), Version: "9.4.0.12", Status: "HEALTHY"}, pretty)
		return
	}
	switch segs[0] {
	case "statistics":
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, mapiStatisticsDTO{StatsSnapshot: h.store.SystemStats()}, pretty)
	case "chargebackReport":
		st := h.store.SystemStats()
		h.writeChargeback(w, r, "", "", st, pretty)
	case "nodes", "health":
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, struct {
			XMLName    xml.Name `xml:"nodes" json:"-"`
			SystemName string   `xml:"systemName" json:"systemName"`
			Status     string   `xml:"status" json:"status"`
			NodeCount  int      `xml:"nodeCount" json:"nodeCount"`
		}{SystemName: h.store.SystemName(), Status: "ONLINE", NodeCount: 4}, pretty)
	default:
		h.writeHCPError(w, http.StatusNotFound, "Unknown MAPI system endpoint")
	}
}

func (h *Handler) handleMAPITenants(w http.ResponseWriter, r *http.Request, segs []string, verbose, pretty bool) {
	// /mapi/tenants
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			tenants := h.store.ListTenants()
			resp := mapiTenantsList{}
			if verbose {
				for _, t := range tenants {
					resp.Tenants = append(resp.Tenants, tenantToDTO(t))
				}
			} else {
				for _, t := range tenants {
					resp.Names = append(resp.Names, t.Name)
				}
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
		case http.MethodPut, http.MethodPost:
			var dto mapiTenantDTO
			if err := decodeXMLOrJSON(r, &dto); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			q := r.URL.Query()
			t, err := h.store.CreateTenant(dto.Name, func(t *Tenant) {
				applyTenantDTO(t, &dto)
				if u := q.Get("username"); u != "" {
					p := q.Get("password")
					t.Users[u] = &UserAccount{
						Username:            u,
						LocalAuthentication: true,
						Enabled:             true,
						ForcePasswordChange: parseBoolParam(q.Get("forcePasswordChange")),
						AllowNamespaceMgmt:  true,
						Roles:               []string{"ADMINISTRATOR", "SECURITY", "MONITOR"},
						PasswordMD5:         MD5Hex(p),
					}
				}
			})
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			w.Header().Set("Location", "/mapi/tenants/"+t.Name)
			writeXMLOrJSON(w, r, http.StatusOK, tenantToDTO(t), pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	tenantName := segs[0]
	// /mapi/tenants/{tenant}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			t, err := h.store.GetTenant(tenantName)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, tenantToDTO(t), pretty)
		case http.MethodPost, http.MethodPut:
			var dto mapiTenantDTO
			if err := decodeXMLOrJSON(r, &dto); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			t, err := h.store.GetTenant(tenantName)
			if err != nil {
				if r.Method == http.MethodPut {
					q := r.URL.Query()
					t, err = h.store.CreateTenant(tenantName, func(nt *Tenant) {
						applyTenantDTO(nt, &dto)
						if u := q.Get("username"); u != "" {
							nt.Users[u] = &UserAccount{
								Username:            u,
								LocalAuthentication: true,
								Enabled:             true,
								AllowNamespaceMgmt:  true,
								Roles:               []string{"ADMINISTRATOR", "SECURITY", "MONITOR"},
								PasswordMD5:         MD5Hex(q.Get("password")),
							}
						}
					})
					if err != nil {
						h.writeStoreError(w, err)
						return
					}
					h.setCommonHCPHeaders(w)
					writeXMLOrJSON(w, r, http.StatusOK, tenantToDTO(t), pretty)
					return
				}
				h.writeStoreError(w, err)
				return
			}
			t.mu.Lock()
			applyTenantDTO(t, &dto)
			t.mu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, tenantToDTO(t), pretty)
		case http.MethodDelete:
			if err := h.store.DeleteTenant(tenantName); err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			w.WriteHeader(http.StatusOK)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	t, err := h.store.GetTenant(tenantName)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}

	switch segs[1] {
	case "statistics":
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, mapiStatisticsDTO{StatsSnapshot: t.Stats()}, pretty)
	case "chargebackReport":
		h.writeChargeback(w, r, t.Name, "", t.Stats(), pretty)
	case "namespaceDefaults":
		h.handleMAPINamespaceDefaults(w, r, t, pretty)
	case "namespaces":
		h.handleMAPINamespaces(w, r, t, segs[2:], verbose, pretty)
	case "userAccounts":
		h.handleMAPIUsers(w, r, t, segs[2:], verbose, pretty)
	case "groupAccounts":
		h.handleMAPIGroups(w, r, t, segs[2:], verbose, pretty)
	default:
		h.writeHCPError(w, http.StatusNotFound, "Unknown tenant MAPI subresource: "+segs[1])
	}
}

func (h *Handler) handleMAPINamespaceDefaults(w http.ResponseWriter, r *http.Request, t *Tenant, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		t.mu.RLock()
		d := t.NamespaceDefaults
		t.mu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, d, pretty)
	case http.MethodPost, http.MethodPut:
		var d NamespaceDefaults
		if err := decodeXMLOrJSON(r, &d); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.mu.Lock()
		if d.HardQuota != "" {
			t.NamespaceDefaults.HardQuota = d.HardQuota
		}
		if d.SoftQuota > 0 {
			t.NamespaceDefaults.SoftQuota = d.SoftQuota
		}
		if d.HashScheme != "" {
			t.NamespaceDefaults.HashScheme = strings.ToUpper(d.HashScheme)
		}
		if d.DPL > 0 {
			t.NamespaceDefaults.DPL = d.DPL
		}
		t.NamespaceDefaults.EnterpriseMode = d.EnterpriseMode
		t.NamespaceDefaults.Versioning = d.Versioning
		updated := t.NamespaceDefaults
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, updated, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPINamespaces(w http.ResponseWriter, r *http.Request, t *Tenant, segs []string, verbose, pretty bool) {
	// /mapi/tenants/{t}/namespaces
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.mu.RLock()
			list := make([]*Namespace, 0, len(t.Namespaces))
			for _, ns := range t.Namespaces {
				list = append(list, ns)
			}
			t.mu.RUnlock()
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			resp := mapiNamespacesList{}
			if verbose {
				for _, ns := range list {
					resp.Namespaces = append(resp.Namespaces, namespaceToDTO(ns))
				}
			} else {
				for _, ns := range list {
					resp.Names = append(resp.Names, ns.Name)
				}
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
		case http.MethodPut, http.MethodPost:
			var dto mapiNamespaceDTO
			if err := decodeXMLOrJSON(r, &dto); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			ns, err := h.store.CreateNamespace(t.Name, dto.Name, func(ns *Namespace) {
				applyNamespaceDTO(ns, &dto)
			})
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			w.Header().Set("Location", "/mapi/tenants/"+t.Name+"/namespaces/"+ns.Name)
			writeXMLOrJSON(w, r, http.StatusOK, namespaceToDTO(ns), pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	nsName := segs[0]
	// /mapi/tenants/{t}/namespaces/{ns}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			ns, err := h.store.ResolveNamespace(t.Name, nsName, false)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, namespaceToDTO(ns), pretty)
		case http.MethodPost, http.MethodPut:
			var dto mapiNamespaceDTO
			if err := decodeXMLOrJSON(r, &dto); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			ns, err := h.store.ResolveNamespace(t.Name, nsName, false)
			if err != nil {
				if r.Method == http.MethodPut {
					ns, err = h.store.CreateNamespace(t.Name, nsName, func(n *Namespace) {
						applyNamespaceDTO(n, &dto)
					})
					if err != nil {
						h.writeStoreError(w, err)
						return
					}
					h.setCommonHCPHeaders(w)
					writeXMLOrJSON(w, r, http.StatusOK, namespaceToDTO(ns), pretty)
					return
				}
				h.writeStoreError(w, err)
				return
			}
			ns.cfgMu.Lock()
			applyNamespaceDTO(ns, &dto)
			ns.cfgMu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, namespaceToDTO(ns), pretty)
		case http.MethodDelete:
			if err := h.store.DeleteNamespace(t.Name, nsName); err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.setCommonHCPHeaders(w)
			w.WriteHeader(http.StatusOK)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	ns, err := h.store.ResolveNamespace(t.Name, nsName, false)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}

	switch segs[1] {
	case "statistics":
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, mapiStatisticsDTO{StatsSnapshot: ns.Stats()}, pretty)
	case "chargebackReport":
		h.writeChargeback(w, r, t.Name, ns.Name, ns.Stats(), pretty)
	case "versioningSettings":
		h.handleMAPIVersioningSettings(w, r, ns, pretty)
	case "complianceSettings":
		h.handleMAPIComplianceSettings(w, r, ns, pretty)
	case "indexingSettings":
		h.handleMAPIIndexingSettings(w, r, ns, pretty)
	case "permissions":
		h.handleMAPINamespacePermissions(w, r, ns, pretty)
	case "protocols":
		h.handleMAPIProtocols(w, r, ns, segs[2:], pretty)
	case "retentionClasses":
		h.handleMAPIRetentionClasses(w, r, ns, segs[2:], verbose, pretty)
	default:
		h.writeHCPError(w, http.StatusNotFound, "Unknown namespace MAPI subresource: "+segs[1])
	}
}

func (h *Handler) handleMAPIVersioningSettings(w http.ResponseWriter, r *http.Request, ns *Namespace, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		ns.cfgMu.RLock()
		vs := ns.Versioning
		ns.cfgMu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, vs, pretty)
	case http.MethodPost, http.MethodPut:
		var vs VersioningSettings
		if err := decodeXMLOrJSON(r, &vs); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ns.cfgMu.Lock()
		ns.Versioning = vs
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, vs, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIComplianceSettings(w http.ResponseWriter, r *http.Request, ns *Namespace, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		ns.cfgMu.RLock()
		cs := ns.Compliance
		ns.cfgMu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, cs, pretty)
	case http.MethodPost, http.MethodPut:
		var cs ComplianceSettings
		if err := decodeXMLOrJSON(r, &cs); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ns.cfgMu.Lock()
		ns.Compliance = cs
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, cs, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIIndexingSettings(w http.ResponseWriter, r *http.Request, ns *Namespace, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		ns.cfgMu.RLock()
		is := ns.Indexing
		ns.cfgMu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, is, pretty)
	case http.MethodPost, http.MethodPut:
		var is IndexingSettings
		if err := decodeXMLOrJSON(r, &is); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ns.cfgMu.Lock()
		ns.Indexing = is
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, is, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPINamespacePermissions(w http.ResponseWriter, r *http.Request, ns *Namespace, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		ns.cfgMu.RLock()
		p := ns.Permissions
		ns.cfgMu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, p, pretty)
	case http.MethodPost, http.MethodPut:
		var p NamespacePermissions
		if err := decodeXMLOrJSON(r, &p); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ns.cfgMu.Lock()
		ns.Permissions = p
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, p, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIProtocols(w http.ResponseWriter, r *http.Request, ns *Namespace, segs []string, pretty bool) {
	proto := "http"
	if len(segs) > 0 {
		proto = strings.ToLower(segs[0])
	}
	if proto == "http" {
		switch r.Method {
		case http.MethodGet:
			ns.cfgMu.RLock()
			p := ns.HTTPProtocol
			ns.cfgMu.RUnlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, p, pretty)
		case http.MethodPost, http.MethodPut:
			var p ProtocolHTTPSettings
			if err := decodeXMLOrJSON(r, &p); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			ns.cfgMu.Lock()
			ns.HTTPProtocol = p
			ns.cfgMu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, p, pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}
	// Generic protocol response for cifs/nfs/smtp/webdav
	h.setCommonHCPHeaders(w)
	writeXMLOrJSON(w, r, http.StatusOK, struct {
		XMLName  xml.Name `xml:"protocol" json:"-"`
		Protocol string   `xml:"protocol" json:"protocol"`
		Enabled  bool     `xml:"enabled" json:"enabled"`
	}{Protocol: proto, Enabled: true}, pretty)
}

func (h *Handler) handleMAPIRetentionClasses(w http.ResponseWriter, r *http.Request, ns *Namespace, segs []string, verbose, pretty bool) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			ns.cfgMu.RLock()
			list := make([]*RetentionClass, 0, len(ns.RetentionClasses))
			for _, rc := range ns.RetentionClasses {
				cp := *rc
				list = append(list, &cp)
			}
			ns.cfgMu.RUnlock()
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			resp := mapiRetentionClassList{}
			if verbose {
				for _, rc := range list {
					resp.RetentionClasses = append(resp.RetentionClasses, *rc)
				}
			} else {
				for _, rc := range list {
					resp.Names = append(resp.Names, rc.Name)
				}
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
		case http.MethodPut, http.MethodPost:
			var rc RetentionClass
			if err := decodeXMLOrJSON(r, &rc); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			if rc.Name == "" {
				h.writeHCPError(w, http.StatusBadRequest, "retention class name is required")
				return
			}
			ns.cfgMu.Lock()
			if _, exists := ns.RetentionClasses[rc.Name]; exists {
				ns.cfgMu.Unlock()
				h.writeStoreError(w, ErrClassExists)
				return
			}
			cp := rc
			ns.RetentionClasses[rc.Name] = &cp
			ns.cfgMu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, rc, pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	className := segs[0]
	switch r.Method {
	case http.MethodGet:
		ns.cfgMu.RLock()
		rc, ok := ns.RetentionClasses[className]
		ns.cfgMu.RUnlock()
		if !ok {
			h.writeStoreError(w, ErrClassNotFound)
			return
		}
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, *rc, pretty)
	case http.MethodPost, http.MethodPut:
		var dto RetentionClass
		if err := decodeXMLOrJSON(r, &dto); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ns.cfgMu.Lock()
		rc, ok := ns.RetentionClasses[className]
		if !ok {
			ns.cfgMu.Unlock()
			h.writeStoreError(w, ErrClassNotFound)
			return
		}
		if dto.Value != "" {
			rc.Value = dto.Value
		}
		if dto.Description != "" {
			rc.Description = dto.Description
		}
		rc.AutoDelete = dto.AutoDelete
		updated := *rc
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, updated, pretty)
	case http.MethodDelete:
		ns.cfgMu.Lock()
		if _, ok := ns.RetentionClasses[className]; !ok {
			ns.cfgMu.Unlock()
			h.writeStoreError(w, ErrClassNotFound)
			return
		}
		delete(ns.RetentionClasses, className)
		ns.cfgMu.Unlock()
		h.setCommonHCPHeaders(w)
		w.WriteHeader(http.StatusOK)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIUsers(w http.ResponseWriter, r *http.Request, t *Tenant, segs []string, verbose, pretty bool) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.mu.RLock()
			users := make([]UserAccount, 0, len(t.Users))
			for _, u := range t.Users {
				users = append(users, *u)
			}
			t.mu.RUnlock()
			sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
			resp := mapiUserAccountsList{}
			if verbose {
				resp.UserAccounts = users
			} else {
				for _, u := range users {
					resp.Usernames = append(resp.Usernames, u.Username)
				}
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
		case http.MethodPut, http.MethodPost:
			var u UserAccount
			if err := decodeXMLOrJSON(r, &u); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			if u.Username == "" {
				h.writeHCPError(w, http.StatusBadRequest, "username is required")
				return
			}
			u.LocalAuthentication = true
			if pass := r.URL.Query().Get("password"); pass != "" {
				u.PasswordMD5 = MD5Hex(pass)
			}
			t.mu.Lock()
			if _, exists := t.Users[u.Username]; exists {
				t.mu.Unlock()
				h.writeStoreError(w, ErrUserExists)
				return
			}
			cp := u
			t.Users[u.Username] = &cp
			t.mu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, u, pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	username := segs[0]
	if len(segs) == 2 {
		switch segs[1] {
		case "dataAccessPermissions":
			h.handleMAPIUserPerms(w, r, t, username, pretty)
			return
		case "changePassword":
			pass := r.URL.Query().Get("newPassword")
			if pass == "" {
				var body struct {
					NewPassword string `json:"newPassword" xml:"newPassword"`
				}
				_ = decodeXMLOrJSON(r, &body)
				pass = body.NewPassword
			}
			t.mu.Lock()
			u, ok := t.Users[username]
			if !ok {
				t.mu.Unlock()
				h.writeStoreError(w, ErrUserNotFound)
				return
			}
			u.PasswordMD5 = MD5Hex(pass)
			u.ForcePasswordChange = false
			t.mu.Unlock()
			h.setCommonHCPHeaders(w)
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	switch r.Method {
	case http.MethodGet:
		t.mu.RLock()
		u, ok := t.Users[username]
		t.mu.RUnlock()
		if !ok {
			h.writeStoreError(w, ErrUserNotFound)
			return
		}
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, *u, pretty)
	case http.MethodPost, http.MethodPut:
		var dto UserAccount
		if err := decodeXMLOrJSON(r, &dto); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.mu.Lock()
		u, ok := t.Users[username]
		if !ok {
			t.mu.Unlock()
			h.writeStoreError(w, ErrUserNotFound)
			return
		}
		if dto.FullName != "" {
			u.FullName = dto.FullName
		}
		if dto.Description != "" {
			u.Description = dto.Description
		}
		if len(dto.Roles) > 0 {
			u.Roles = dto.Roles
		}
		u.Enabled = dto.Enabled
		u.AllowNamespaceMgmt = dto.AllowNamespaceMgmt
		if pass := r.URL.Query().Get("password"); pass != "" {
			u.PasswordMD5 = MD5Hex(pass)
		}
		updated := *u
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, updated, pretty)
	case http.MethodDelete:
		t.mu.Lock()
		if _, ok := t.Users[username]; !ok {
			t.mu.Unlock()
			h.writeStoreError(w, ErrUserNotFound)
			return
		}
		delete(t.Users, username)
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		w.WriteHeader(http.StatusOK)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIUserPerms(w http.ResponseWriter, r *http.Request, t *Tenant, username string, pretty bool) {
	switch r.Method {
	case http.MethodGet:
		t.mu.RLock()
		u, ok := t.Users[username]
		if !ok {
			t.mu.RUnlock()
			h.writeStoreError(w, ErrUserNotFound)
			return
		}
		resp := mapiDataAccessPerms{}
		for nsName, perms := range u.DataAccessPermissions {
			resp.NamespacePermission = append(resp.NamespacePermission, mapiNamespacePermItem{
				NamespaceName: nsName,
				Permissions:   perms,
			})
		}
		t.mu.RUnlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
	case http.MethodPost, http.MethodPut:
		var req mapiDataAccessPerms
		if err := decodeXMLOrJSON(r, &req); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.mu.Lock()
		u, ok := t.Users[username]
		if !ok {
			t.mu.Unlock()
			h.writeStoreError(w, ErrUserNotFound)
			return
		}
		if u.DataAccessPermissions == nil {
			u.DataAccessPermissions = make(map[string][]string)
		}
		for _, item := range req.NamespacePermission {
			u.DataAccessPermissions[item.NamespaceName] = item.Permissions
		}
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, req, pretty)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleMAPIGroups(w http.ResponseWriter, r *http.Request, t *Tenant, segs []string, verbose, pretty bool) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.mu.RLock()
			groups := make([]GroupAccount, 0, len(t.Groups))
			for _, g := range t.Groups {
				groups = append(groups, *g)
			}
			t.mu.RUnlock()
			sort.Slice(groups, func(i, j int) bool { return groups[i].Groupname < groups[j].Groupname })
			resp := mapiGroupAccountsList{}
			if verbose {
				resp.GroupAccounts = groups
			} else {
				for _, g := range groups {
					resp.Groupnames = append(resp.Groupnames, g.Groupname)
				}
			}
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, resp, pretty)
		case http.MethodPut, http.MethodPost:
			var g GroupAccount
			if err := decodeXMLOrJSON(r, &g); err != nil {
				h.writeHCPError(w, http.StatusBadRequest, err.Error())
				return
			}
			if g.Groupname == "" {
				h.writeHCPError(w, http.StatusBadRequest, "groupname is required")
				return
			}
			t.mu.Lock()
			if _, exists := t.Groups[g.Groupname]; exists {
				t.mu.Unlock()
				h.writeStoreError(w, ErrGroupExists)
				return
			}
			cp := g
			t.Groups[g.Groupname] = &cp
			t.mu.Unlock()
			h.setCommonHCPHeaders(w)
			writeXMLOrJSON(w, r, http.StatusOK, g, pretty)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	groupname := segs[0]
	switch r.Method {
	case http.MethodGet:
		t.mu.RLock()
		g, ok := t.Groups[groupname]
		t.mu.RUnlock()
		if !ok {
			h.writeStoreError(w, ErrGroupNotFound)
			return
		}
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, *g, pretty)
	case http.MethodPost, http.MethodPut:
		var dto GroupAccount
		if err := decodeXMLOrJSON(r, &dto); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.mu.Lock()
		g, ok := t.Groups[groupname]
		if !ok {
			t.mu.Unlock()
			h.writeStoreError(w, ErrGroupNotFound)
			return
		}
		if len(dto.Roles) > 0 {
			g.Roles = dto.Roles
		}
		g.AllowNamespaceMgmt = dto.AllowNamespaceMgmt
		updated := *g
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		writeXMLOrJSON(w, r, http.StatusOK, updated, pretty)
	case http.MethodDelete:
		t.mu.Lock()
		if _, ok := t.Groups[groupname]; !ok {
			t.mu.Unlock()
			h.writeStoreError(w, ErrGroupNotFound)
			return
		}
		delete(t.Groups, groupname)
		t.mu.Unlock()
		h.setCommonHCPHeaders(w)
		w.WriteHeader(http.StatusOK)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) writeChargeback(w http.ResponseWriter, r *http.Request, tenantName, nsName string, st StatsSnapshot, pretty bool) {
	q := r.URL.Query()
	now := time.Now().UTC()
	endTime := parseFlexibleTime(q.Get("end"), now)
	startTime := parseFlexibleTime(q.Get("start"), endTime.Add(-24*time.Hour))
	granularity := strings.ToLower(q.Get("granularity"))
	if granularity == "" {
		granularity = "total"
	}

	var entries []mapiChargebackEntry
	switch granularity {
	case "hour":
		cur := startTime.Truncate(time.Hour)
		for len(entries) < 168 && cur.Before(endTime) {
			next := cur.Add(time.Hour)
			if next.After(endTime) {
				next = endTime
			}
			entries = append(entries, buildChargebackEntry(h.store.SystemName(), tenantName, nsName, cur, next, st))
			cur = next
		}
	case "day":
		cur := startTime.Truncate(24 * time.Hour)
		for len(entries) < 366 && cur.Before(endTime) {
			next := cur.Add(24 * time.Hour)
			if next.After(endTime) {
				next = endTime
			}
			entries = append(entries, buildChargebackEntry(h.store.SystemName(), tenantName, nsName, cur, next, st))
			cur = next
		}
	default:
		entries = append(entries, buildChargebackEntry(h.store.SystemName(), tenantName, nsName, startTime, endTime, st))
	}
	if len(entries) == 0 {
		entries = append(entries, buildChargebackEntry(h.store.SystemName(), tenantName, nsName, startTime, endTime, st))
	}

	h.setCommonHCPHeaders(w)
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/csv") {
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{
			"systemName", "tenantName", "namespaceName", "startTime", "endTime",
			"objectCount", "ingestedVolume", "storageCapacityUsed",
			"bytesIn", "bytesOut", "reads", "writes", "deletes",
		})
		for _, e := range entries {
			_ = cw.Write([]string{
				e.SystemName, e.TenantName, e.NamespaceName, e.StartTime, e.EndTime,
				strconv.FormatInt(e.ObjectCount, 10),
				strconv.FormatInt(e.IngestedVolume, 10),
				strconv.FormatInt(e.StorageCapacityUsed, 10),
				strconv.FormatInt(e.BytesIn, 10),
				strconv.FormatInt(e.BytesOut, 10),
				strconv.FormatInt(e.Reads, 10),
				strconv.FormatInt(e.Writes, 10),
				strconv.FormatInt(e.Deletes, 10),
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}

	writeXMLOrJSON(w, r, http.StatusOK, mapiChargebackReport{Data: entries}, pretty)
}

func buildChargebackEntry(sys, tenant, ns string, start, end time.Time, st StatsSnapshot) mapiChargebackEntry {
	return mapiChargebackEntry{
		SystemName:          sys,
		TenantName:          tenant,
		NamespaceName:       ns,
		StartTime:           start.UTC().Format("2006-01-02T15:04:05-0000"),
		EndTime:             end.UTC().Format("2006-01-02T15:04:05-0000"),
		ObjectCount:         st.ObjectCount,
		IngestedVolume:      st.IngestedVolume,
		StorageCapacityUsed: st.StorageCapacityUsed,
		BytesIn:             st.BytesIn,
		BytesOut:            st.BytesOut,
		Reads:               st.Reads,
		Writes:              st.Writes,
		Deletes:             st.Deletes,
	}
}

func parseFlexibleTime(s string, fallback time.Time) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05Z",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(sec, 0).UTC()
	}
	return fallback
}

func tenantToDTO(t *Tenant) mapiTenantDTO {
	t.mu.RLock()
	defer t.mu.RUnlock()
	aa := t.AdministrationAllowed
	cc := t.ComplianceConfigEnabled
	vc := t.VersioningConfigEnabled
	sc := t.SearchConfigEnabled
	rc := t.ReplicationConfigEnabled
	sr := t.ServiceRemoteSystemRequests
	return mapiTenantDTO{
		Name:                        t.Name,
		SystemVisibleDescription:    t.SystemVisibleDescription,
		TenantVisibleDescription:    t.TenantVisibleDescription,
		HardQuota:                   t.HardQuota,
		SoftQuota:                   t.SoftQuota,
		NamespaceQuota:              t.NamespaceQuota,
		AuthenticationTypes:         t.AuthenticationTypes,
		Tags:                        t.Tags,
		AdministrationAllowed:       &aa,
		ComplianceConfigEnabled:     &cc,
		VersioningConfigEnabled:     &vc,
		SearchConfigEnabled:         &sc,
		ReplicationConfigEnabled:    &rc,
		ServiceRemoteSystemRequests: &sr,
		MaxNamespacesPerUser:        t.MaxNamespacesPerUser,
		CreationTime:                t.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func applyTenantDTO(t *Tenant, dto *mapiTenantDTO) {
	if dto.SystemVisibleDescription != "" {
		t.SystemVisibleDescription = dto.SystemVisibleDescription
	}
	if dto.TenantVisibleDescription != "" {
		t.TenantVisibleDescription = dto.TenantVisibleDescription
	}
	if dto.HardQuota != "" {
		t.HardQuota = dto.HardQuota
		if b, err := ParseQuotaBytes(dto.HardQuota); err == nil {
			t.HardQuotaBytes = b
		}
	}
	if dto.SoftQuota > 0 {
		t.SoftQuota = dto.SoftQuota
	}
	if dto.NamespaceQuota > 0 {
		t.NamespaceQuota = dto.NamespaceQuota
	}
	if len(dto.AuthenticationTypes) > 0 {
		t.AuthenticationTypes = dto.AuthenticationTypes
	}
	if dto.Tags != nil {
		t.Tags = dto.Tags
	}
	if dto.AdministrationAllowed != nil {
		t.AdministrationAllowed = *dto.AdministrationAllowed
	}
	if dto.ComplianceConfigEnabled != nil {
		t.ComplianceConfigEnabled = *dto.ComplianceConfigEnabled
	}
	if dto.VersioningConfigEnabled != nil {
		t.VersioningConfigEnabled = *dto.VersioningConfigEnabled
	}
	if dto.SearchConfigEnabled != nil {
		t.SearchConfigEnabled = *dto.SearchConfigEnabled
	}
	if dto.ReplicationConfigEnabled != nil {
		t.ReplicationConfigEnabled = *dto.ReplicationConfigEnabled
	}
	if dto.ServiceRemoteSystemRequests != nil {
		t.ServiceRemoteSystemRequests = *dto.ServiceRemoteSystemRequests
	}
	if dto.MaxNamespacesPerUser > 0 {
		t.MaxNamespacesPerUser = dto.MaxNamespacesPerUser
	}
}

func namespaceToDTO(ns *Namespace) mapiNamespaceDTO {
	ns.cfgMu.RLock()
	defer ns.cfgMu.RUnlock()
	em := ns.EnterpriseMode
	se := ns.Indexing.SearchEnabled
	ie := ns.Indexing.IndexingEnabled
	cmi := ns.Indexing.CustomMetadataIndexingEnabled
	ve := ns.Versioning.Enabled
	return mapiNamespaceDTO{
		Name:                          ns.Name,
		Description:                   ns.Description,
		HardQuota:                     ns.HardQuota,
		SoftQuota:                     ns.SoftQuota,
		HashScheme:                    ns.HashScheme,
		EnterpriseMode:                &em,
		SearchEnabled:                 &se,
		IndexingEnabled:               &ie,
		CustomMetadataIndexingEnabled: &cmi,
		VersioningEnabled:             &ve,
		DPL:                           ns.DPL,
		OptimizedFor:                  ns.OptimizedFor,
		ACLsUsage:                     ns.ACLsUsage,
		OwnerType:                     ns.OwnerType,
		Tags:                          ns.Tags,
		CreationTime:                  ns.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func applyNamespaceDTO(ns *Namespace, dto *mapiNamespaceDTO) {
	if dto.Description != "" {
		ns.Description = dto.Description
	}
	if dto.HardQuota != "" {
		ns.HardQuota = dto.HardQuota
		if b, err := ParseQuotaBytes(dto.HardQuota); err == nil {
			ns.HardQuotaBytes = b
		}
	}
	if dto.SoftQuota > 0 {
		ns.SoftQuota = dto.SoftQuota
	}
	if dto.HashScheme != "" {
		ns.HashScheme = strings.ToUpper(dto.HashScheme)
	}
	if dto.EnterpriseMode != nil {
		ns.EnterpriseMode = *dto.EnterpriseMode
	}
	if dto.SearchEnabled != nil {
		ns.Indexing.SearchEnabled = *dto.SearchEnabled
	}
	if dto.IndexingEnabled != nil {
		ns.Indexing.IndexingEnabled = *dto.IndexingEnabled
	}
	if dto.CustomMetadataIndexingEnabled != nil {
		ns.Indexing.CustomMetadataIndexingEnabled = *dto.CustomMetadataIndexingEnabled
	}
	if dto.VersioningEnabled != nil {
		ns.Versioning.Enabled = *dto.VersioningEnabled
	}
	if dto.DPL > 0 {
		ns.DPL = dto.DPL
	}
	if dto.OptimizedFor != "" {
		ns.OptimizedFor = dto.OptimizedFor
	}
	if dto.ACLsUsage != "" {
		ns.ACLsUsage = dto.ACLsUsage
	}
	if dto.OwnerType != "" {
		ns.OwnerType = dto.OwnerType
	}
	if dto.Tags != nil {
		ns.Tags = dto.Tags
	}
}

func decodeXMLOrJSON(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty request body")
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return json.Unmarshal(trimmed, dst)
	}
	return xml.Unmarshal(trimmed, dst)
}

func splitPath(p string) []string {
	if p == "" {
		return nil
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
