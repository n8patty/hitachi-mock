package hnas

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Handler serves the Hitachi NAS (HNAS) REST API (v7, v8, v9).
type Handler struct {
	store *Store
}

// NewHandler creates an HNAS REST HTTP handler backed by store.
func NewHandler(store *Store) *Handler {
	return &Handler{store: store}
}

// IsHNASPath reports whether a request path targets an HNAS versioned REST endpoint.
func IsHNASPath(p string) bool {
	_, ok := stripHNASVersionPrefix(p)
	return ok
}

func stripHNASVersionPrefix(p string) (rest string, ok bool) {
	trimmed := strings.TrimPrefix(p, "/api")
	for _, prefix := range []string{"/v7", "/v8", "/v9"} {
		if trimmed == prefix {
			return "", true
		}
		if strings.HasPrefix(trimmed, prefix+"/") {
			return strings.TrimPrefix(trimmed, prefix+"/"), true
		}
	}
	return "", false
}

// ServeHTTP handles any HNAS v7/v8/v9 REST request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := stripHNASVersionPrefix(r.URL.Path)
	if !ok {
		writeHNASError(w, http.StatusNotFound, "UNKNOWN_ENDPOINT", "Expected /v7, /v8, or /v9 HNAS REST API path")
		return
	}

	segs := splitClean(rest)

	// Allow login/sessions without pre-existing auth headers.
	if len(segs) >= 1 && ((segs[0] == "auth" && len(segs) >= 2 && segs[1] == "login") || segs[0] == "sessions") && r.Method == http.MethodPost {
		h.handleLogin(w, r)
		return
	}

	// Authenticate request.
	_, authCode, authMsg := h.store.Authenticate(r)
	if authCode != http.StatusOK {
		writeHNASError(w, authCode, "UNAUTHORIZED", authMsg)
		return
	}

	if len(segs) == 0 {
		writeJSON(w, http.StatusOK, h.store.ClusterInfo())
		return
	}

	switch segs[0] {
	case "cluster":
		h.handleCluster(w, r, segs[1:])
	case "system":
		h.handleSystem(w, r, segs[1:])
	case "storage":
		h.handleStorage(w, r, segs[1:])
	case "evs", "virtual-servers", "virtualServers":
		h.handleVirtualServers(w, r, segs[1:])
	case "storage-pools", "spans", "pools":
		h.handleSpans(w, r, segs[1:])
	case "filesystems", "file-systems":
		h.handleFilesystems(w, r, segs[1:])
	case "virtual-volumes", "virtualVolumes":
		h.handleVirtualVolumes(w, r, segs[1:])
	case "quotas":
		h.handleQuotas(w, r, segs[1:])
	case "cifs":
		if len(segs) >= 2 && segs[1] == "shares" {
			h.handleCIFSShares(w, r, segs[2:], 0)
			return
		}
		h.handleCIFSShares(w, r, segs[1:], 0)
	case "cifs-shares", "shares":
		h.handleCIFSShares(w, r, segs[1:], 0)
	case "nfs":
		if len(segs) >= 2 && segs[1] == "exports" {
			h.handleNFSExports(w, r, segs[2:], 0)
			return
		}
		h.handleNFSExports(w, r, segs[1:], 0)
	case "nfs-exports", "exports":
		h.handleNFSExports(w, r, segs[1:], 0)
	case "snapshots":
		h.handleSnapshots(w, r, segs[1:], "")
	case "jobs":
		h.handleJobs(w, r, segs[1:])
	case "security":
		h.handleSecurity(w, r, segs[1:])
	case "metrics":
		writeJSON(w, http.StatusOK, h.store.Metrics())
	default:
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown HNAS resource: "+segs[0])
	}
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	sess, code, msg := h.store.CreateSession(body.Username, body.Password)
	if code != http.StatusOK {
		writeHNASError(w, code, "UNAUTHORIZED", msg)
		return
	}
	w.Header().Set("X-Auth-Token", sess.Token)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     sess.Token,
		"username":  sess.Username,
		"role":      sess.Role,
		"expiresAt": sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	})
}

func (h *Handler) handleCluster(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		writeJSON(w, http.StatusOK, h.store.ClusterInfo())
		return
	}
	switch segs[0] {
	case "nodes", "devices":
		if len(segs) == 1 {
			nodes := h.store.ListNodes()
			writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "count": len(nodes)})
			return
		}
		n, err := h.store.GetNode(segs[1])
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, n)
	case "events":
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		evs := h.store.ListEvents(limit)
		writeJSON(w, http.StatusOK, map[string]any{"events": evs, "count": len(evs)})
	default:
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown cluster subresource: "+segs[0])
	}
}

func (h *Handler) handleSystem(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 || segs[0] == "version" {
		info := h.store.ClusterInfo()
		writeJSON(w, http.StatusOK, map[string]any{
			"clusterName":     info.ClusterName,
			"model":           info.Model,
			"firmwareVersion": info.FirmwareVersion,
			"apiVersions":     info.APIVersions,
		})
		return
	}
	switch segs[0] {
	case "nodes":
		h.handleCluster(w, r, segs)
	case "events":
		h.handleCluster(w, r, segs)
	default:
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown system subresource: "+segs[0])
	}
}

func (h *Handler) handleStorage(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		writeJSON(w, http.StatusOK, h.store.ClusterInfo())
		return
	}
	switch segs[0] {
	case "nodes":
		h.handleCluster(w, r, segs)
	case "virtual-servers", "virtualServers", "evs":
		h.handleVirtualServers(w, r, segs[1:])
	case "system-drives", "drives":
		h.handleSystemDrives(w, r, segs[1:])
	case "spans", "pools", "storage-pools":
		h.handleSpans(w, r, segs[1:])
	case "filesystems", "file-systems":
		h.handleFilesystems(w, r, segs[1:])
	case "virtual-volumes", "virtualVolumes":
		h.handleVirtualVolumes(w, r, segs[1:])
	case "quotas":
		h.handleQuotas(w, r, segs[1:])
	case "cifs-shares", "shares":
		h.handleCIFSShares(w, r, segs[1:], 0)
	case "nfs-exports", "exports":
		h.handleNFSExports(w, r, segs[1:], 0)
	case "snapshots":
		h.handleSnapshots(w, r, segs[1:], "")
	case "jobs":
		h.handleJobs(w, r, segs[1:])
	case "performance":
		writeJSON(w, http.StatusOK, h.store.Metrics())
	default:
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown storage subresource: "+segs[0])
	}
}

// --- Virtual Servers (EVS) ---

func (h *Handler) handleVirtualServers(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			nodeID, _ := strconv.Atoi(q.Get("nodeId"))
			list := h.store.ListVirtualServers(nodeID, q.Get("status"), firstNonEmpty(q.Get("name"), q.Get("label")))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"virtualServers": list, "count": len(list)})
		case http.MethodPost:
			var req VirtualServer
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			evs, err := h.store.CreateVirtualServer(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, evs)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	evsKey := segs[0]
	if len(segs) >= 2 {
		// Nested actions & subresources under an EVS.
		evs, err := h.store.GetVirtualServer(evsKey)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		switch segs[1] {
		case "migrate":
			if r.Method != http.MethodPost {
				writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
				return
			}
			var body struct {
				NodeID int `json:"nodeId"`
			}
			if err := decodeJSON(r, &body); err != nil || body.NodeID <= 0 {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", "target nodeId is required")
				return
			}
			updated, err := h.store.UpdateVirtualServer(evsKey, VirtualServer{NodeID: body.NodeID})
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, updated)
			return
		case "enable":
			updated, err := h.store.UpdateVirtualServer(evsKey, VirtualServer{Status: "ONLINE"})
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, updated)
			return
		case "disable":
			updated, err := h.store.UpdateVirtualServer(evsKey, VirtualServer{Status: "DISABLED"})
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, updated)
			return
		case "filesystems", "file-systems":
			list := h.store.ListFilesystems(evs.VirtualServerID, 0, "", "")
			writeJSON(w, http.StatusOK, map[string]any{"filesystems": list, "count": len(list)})
			return
		case "cifs-shares", "shares":
			h.handleCIFSShares(w, r, segs[2:], evs.VirtualServerID)
			return
		case "cifs":
			if len(segs) >= 3 && segs[2] == "shares" {
				h.handleCIFSShares(w, r, segs[3:], evs.VirtualServerID)
				return
			}
		case "nfs-exports", "exports":
			h.handleNFSExports(w, r, segs[2:], evs.VirtualServerID)
			return
		case "nfs":
			if len(segs) >= 3 && segs[2] == "exports" {
				h.handleNFSExports(w, r, segs[3:], evs.VirtualServerID)
				return
			}
		}
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown EVS subresource: "+segs[1])
		return
	}

	switch r.Method {
	case http.MethodGet:
		evs, err := h.store.GetVirtualServer(evsKey)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, evs)
	case http.MethodPut, http.MethodPatch:
		var patch VirtualServer
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		evs, err := h.store.UpdateVirtualServer(evsKey, patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, evs)
	case http.MethodDelete:
		force := strings.EqualFold(r.URL.Query().Get("force"), "true")
		if err := h.store.DeleteVirtualServer(evsKey, force); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- System Drives & Spans ---

func (h *Handler) handleSystemDrives(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		spanID, _ := strconv.Atoi(r.URL.Query().Get("spanId"))
		list := h.store.ListSystemDrives(spanID)
		writeJSON(w, http.StatusOK, map[string]any{"systemDrives": list, "count": len(list)})
		return
	}
	id, err := strconv.Atoi(segs[0])
	if err != nil {
		writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid systemDriveId")
		return
	}
	sd, err := h.store.GetSystemDrive(id)
	if err != nil {
		h.writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sd)
}

func (h *Handler) handleSpans(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			list := h.store.ListSpans(firstNonEmpty(q.Get("name"), q.Get("label")))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"spans": list, "storagePools": list, "count": len(list)})
		case http.MethodPost:
			var req Span
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			sp, err := h.store.CreateSpan(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, sp)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		sp, err := h.store.GetSpan(segs[0])
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sp)
	case http.MethodPut, http.MethodPatch:
		var patch Span
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		sp, err := h.store.UpdateSpan(segs[0], patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sp)
	case http.MethodDelete:
		if err := h.store.DeleteSpan(segs[0]); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- Filesystems ---

func (h *Handler) handleFilesystems(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			evsID, _ := strconv.Atoi(firstNonEmpty(q.Get("virtualServerId"), q.Get("evsId")))
			spanID, _ := strconv.Atoi(q.Get("spanId"))
			list := h.store.ListFilesystems(evsID, spanID, q.Get("status"), firstNonEmpty(q.Get("label"), q.Get("name")))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"filesystems": list, "count": len(list)})
		case http.MethodPost:
			var req CreateFilesystemRequest
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			fs, job, err := h.store.CreateFilesystem(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			w.Header().Set("X-HNAS-Job-Id", job.JobID)
			writeJSON(w, http.StatusCreated, map[string]any{
				"filesystem":   fs,
				"filesystemId": fs.FilesystemID,
				"label":        fs.Label,
				"status":       fs.Status,
				"capacity":     fs.Capacity,
				"jobId":        job.JobID,
			})
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	fsKey := segs[0]
	if len(segs) >= 2 {
		switch segs[1] {
		case "mount":
			fs, job, err := h.store.SetFilesystemMount(fsKey, true)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			w.Header().Set("X-HNAS-Job-Id", job.JobID)
			writeJSON(w, http.StatusOK, map[string]any{"filesystem": fs, "jobId": job.JobID})
			return
		case "unmount":
			fs, job, err := h.store.SetFilesystemMount(fsKey, false)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			w.Header().Set("X-HNAS-Job-Id", job.JobID)
			writeJSON(w, http.StatusOK, map[string]any{"filesystem": fs, "jobId": job.JobID})
			return
		case "expand":
			var body struct {
				Capacity    int64 `json:"capacity"`
				NewCapacity int64 `json:"newCapacity"`
			}
			if err := decodeJSON(r, &body); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			target := body.Capacity
			if target <= 0 {
				target = body.NewCapacity
			}
			fs, job, err := h.store.ExpandFilesystem(fsKey, target)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			w.Header().Set("X-HNAS-Job-Id", job.JobID)
			writeJSON(w, http.StatusOK, map[string]any{"filesystem": fs, "jobId": job.JobID})
			return
		case "snapshots":
			h.handleSnapshots(w, r, segs[2:], fsKey)
			return
		case "virtual-volumes", "virtualVolumes":
			fs, err := h.store.GetFilesystem(fsKey)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			if r.Method == http.MethodGet {
				list := h.store.ListVirtualVolumes(fs.FilesystemID, 0, "")
				writeJSON(w, http.StatusOK, map[string]any{"virtualVolumes": list, "count": len(list)})
				return
			}
			if r.Method == http.MethodPost {
				var req VirtualVolume
				if err := decodeJSON(r, &req); err != nil {
					writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
					return
				}
				req.FilesystemID = fs.FilesystemID
				vv, err := h.store.CreateVirtualVolume(req)
				if err != nil {
					h.writeStoreErr(w, err)
					return
				}
				writeJSON(w, http.StatusCreated, vv)
				return
			}
		case "quotas":
			fs, err := h.store.GetFilesystem(fsKey)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			if r.Method == http.MethodGet {
				list := h.store.ListQuotas(fs.FilesystemID, 0, "")
				writeJSON(w, http.StatusOK, map[string]any{"quotas": list, "count": len(list)})
				return
			}
			if r.Method == http.MethodPost {
				var req Quota
				if err := decodeJSON(r, &req); err != nil {
					writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
					return
				}
				req.FilesystemID = fs.FilesystemID
				q, err := h.store.CreateQuota(req)
				if err != nil {
					h.writeStoreErr(w, err)
					return
				}
				writeJSON(w, http.StatusCreated, q)
				return
			}
		}
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown filesystem subresource: "+segs[1])
		return
	}

	switch r.Method {
	case http.MethodGet:
		fs, err := h.store.GetFilesystem(fsKey)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, fs)
	case http.MethodPut, http.MethodPatch:
		var req CreateFilesystemRequest
		if err := decodeJSON(r, &req); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		fs, err := h.store.UpdateFilesystem(fsKey, req)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, fs)
	case http.MethodDelete:
		force := strings.EqualFold(r.URL.Query().Get("force"), "true")
		if err := h.store.DeleteFilesystem(fsKey, force); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- Virtual Volumes ---

func (h *Handler) handleVirtualVolumes(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			fsID, _ := strconv.Atoi(q.Get("filesystemId"))
			evsID, _ := strconv.Atoi(firstNonEmpty(q.Get("virtualServerId"), q.Get("evsId")))
			list := h.store.ListVirtualVolumes(fsID, evsID, q.Get("name"))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"virtualVolumes": list, "count": len(list)})
		case http.MethodPost:
			var req VirtualVolume
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			vv, err := h.store.CreateVirtualVolume(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, vv)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		vv, err := h.store.GetVirtualVolume(segs[0])
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, vv)
	case http.MethodPut, http.MethodPatch:
		var patch VirtualVolume
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		vv, err := h.store.UpdateVirtualVolume(segs[0], patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, vv)
	case http.MethodDelete:
		if err := h.store.DeleteVirtualVolume(segs[0]); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- Quotas ---

func (h *Handler) handleQuotas(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			fsID, _ := strconv.Atoi(q.Get("filesystemId"))
			vvolID, _ := strconv.Atoi(q.Get("virtualVolumeId"))
			list := h.store.ListQuotas(fsID, vvolID, q.Get("type"))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"quotas": list, "count": len(list)})
		case http.MethodPost:
			var req Quota
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			quota, err := h.store.CreateQuota(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, quota)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	id, err := strconv.Atoi(segs[0])
	if err != nil {
		writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid quotaId")
		return
	}
	switch r.Method {
	case http.MethodGet:
		quota, err := h.store.GetQuota(id)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, quota)
	case http.MethodPut, http.MethodPatch:
		var patch QuotaPatch
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		quota, err := h.store.UpdateQuota(id, patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, quota)
	case http.MethodDelete:
		if err := h.store.DeleteQuota(id); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- CIFS Shares ---

func (h *Handler) handleCIFSShares(w http.ResponseWriter, r *http.Request, segs []string, scopedEVSID int) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			evsID := scopedEVSID
			if evsID == 0 {
				evsID, _ = strconv.Atoi(firstNonEmpty(q.Get("virtualServerId"), q.Get("evsId")))
			}
			fsID, _ := strconv.Atoi(q.Get("filesystemId"))
			list := h.store.ListCIFSShares(evsID, fsID, q.Get("name"))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"cifsShares": list, "shares": list, "count": len(list)})
		case http.MethodPost:
			var req CIFSShare
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			if scopedEVSID > 0 && req.VirtualServerID == 0 {
				req.VirtualServerID = scopedEVSID
			}
			sh, err := h.store.CreateCIFSShare(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, sh)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		sh, err := h.store.GetCIFSShare(segs[0])
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sh)
	case http.MethodPut, http.MethodPatch:
		var patch CIFSSharePatch
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		sh, err := h.store.UpdateCIFSShare(segs[0], patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sh)
	case http.MethodDelete:
		if err := h.store.DeleteCIFSShare(segs[0]); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- NFS Exports ---

func (h *Handler) handleNFSExports(w http.ResponseWriter, r *http.Request, segs []string, scopedEVSID int) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			evsID := scopedEVSID
			if evsID == 0 {
				evsID, _ = strconv.Atoi(firstNonEmpty(q.Get("virtualServerId"), q.Get("evsId")))
			}
			fsID, _ := strconv.Atoi(q.Get("filesystemId"))
			list := h.store.ListNFSExports(evsID, fsID, firstNonEmpty(q.Get("name"), q.Get("exportPath")))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"nfsExports": list, "exports": list, "count": len(list)})
		case http.MethodPost:
			var req NFSExport
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			if scopedEVSID > 0 && req.VirtualServerID == 0 {
				req.VirtualServerID = scopedEVSID
			}
			ex, err := h.store.CreateNFSExport(req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, ex)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		ex, err := h.store.GetNFSExport(segs[0])
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ex)
	case http.MethodPut, http.MethodPatch:
		var patch NFSExportPatch
		if err := decodeJSON(r, &patch); err != nil {
			writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		ex, err := h.store.UpdateNFSExport(segs[0], patch)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ex)
	case http.MethodDelete:
		if err := h.store.DeleteNFSExport(segs[0]); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- Snapshots ---

func (h *Handler) handleSnapshots(w http.ResponseWriter, r *http.Request, segs []string, scopedFSKey string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			fsID := 0
			if scopedFSKey != "" {
				fs, err := h.store.GetFilesystem(scopedFSKey)
				if err != nil {
					h.writeStoreErr(w, err)
					return
				}
				fsID = fs.FilesystemID
			} else {
				fsID, _ = strconv.Atoi(q.Get("filesystemId"))
			}
			list := h.store.ListSnapshots(fsID, q.Get("name"))
			list = paginate(list, q)
			writeJSON(w, http.StatusOK, map[string]any{"snapshots": list, "count": len(list)})
		case http.MethodPost:
			var req Snapshot
			_ = decodeJSON(r, &req) // body optional when auto-naming snapshot
			snap, job, err := h.store.CreateSnapshot(scopedFSKey, req)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			w.Header().Set("X-HNAS-Job-Id", job.JobID)
			writeJSON(w, http.StatusCreated, map[string]any{
				"snapshot":   snap,
				"snapshotId": snap.SnapshotID,
				"name":       snap.Name,
				"jobId":      job.JobID,
			})
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	snapKey := segs[0]
	if len(segs) >= 2 && segs[1] == "revert" {
		if r.Method != http.MethodPost {
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
			return
		}
		job, err := h.store.RevertSnapshot(snapKey)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.Header().Set("X-HNAS-Job-Id", job.JobID)
		writeJSON(w, http.StatusAccepted, job)
		return
	}

	switch r.Method {
	case http.MethodGet:
		snap, err := h.store.GetSnapshot(snapKey)
		if err != nil {
			h.writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodDelete:
		if err := h.store.DeleteSnapshot(snapKey); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// --- Jobs & Security ---

func (h *Handler) handleJobs(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		list := h.store.ListJobs()
		writeJSON(w, http.StatusOK, map[string]any{"jobs": list, "count": len(list)})
		return
	}
	j, err := h.store.GetJob(segs[0])
	if err != nil {
		h.writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}

func (h *Handler) handleSecurity(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 || segs[0] != "api-keys" {
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", "Unknown security subresource")
		return
	}
	sub := segs[1:]
	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			keys := h.store.ListAPIKeys()
			writeJSON(w, http.StatusOK, map[string]any{"apiKeys": keys, "count": len(keys)})
		case http.MethodPost:
			var req struct {
				Name string `json:"name"`
				Role string `json:"role"`
			}
			if err := decodeJSON(r, &req); err != nil {
				writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
				return
			}
			ak, err := h.store.CreateAPIKey(req.Name, req.Role)
			if err != nil {
				h.writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, ak)
		default:
			writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.store.DeleteAPIKey(sub[0]); err != nil {
			h.writeStoreErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeHNASError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
}

// --- Helpers ---

func (h *Handler) writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeHNASError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	case errors.Is(err, ErrConflict), errors.Is(err, ErrMounted), errors.Is(err, ErrInUse):
		writeHNASError(w, http.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, ErrNoSpace):
		writeHNASError(w, http.StatusInsufficientStorage, "INSUFFICIENT_STORAGE", err.Error())
	default:
		writeHNASError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	}
}

func writeHNASError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"statusCode": status,
		"code":       code,
		"message":    msg,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func decodeJSON(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("empty JSON body")
	}
	return json.Unmarshal(trimmed, dst)
}

func splitClean(p string) []string {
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

func paginate[T any](items []T, q interface{ Get(string) string }) []T {
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if offset < 0 {
		offset = 0
	}
	if offset >= len(items) {
		if offset == 0 {
			return items
		}
		return []T{}
	}
	items = items[offset:]
	if limit > 0 && limit < len(items) {
		items = items[:limit]
	}
	return items
}
