package hnas_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hnas"
)

func newTestHNASServer(t *testing.T, mod func(*config.Config)) (*httptest.Server, *hnas.Store, string) {
	t.Helper()
	cfg := config.DefaultConfig()
	if mod != nil {
		mod(&cfg)
	}
	store := hnas.NewStore(cfg, nil)
	ts := httptest.NewServer(hnas.NewHandler(store))
	t.Cleanup(ts.Close)
	return ts, store, cfg.DefaultHNASAPIKey
}

func hnasReq(t *testing.T, method, url, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req %s %s: %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw
}

func TestHNASAuthAndVersions(t *testing.T) {
	ts, _, apiKey := newTestHNASServer(t, func(c *config.Config) {
		c.AuthMode = config.AuthStrict
	})

	// Missing auth -> 401
	resp, _ := hnasReq(t, http.MethodGet, ts.URL+"/v8/cluster/nodes", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// X-Api-Key across v7, v8, v9 and /api/v8
	for _, p := range []string{"/v7/cluster/nodes", "/v8/cluster/nodes", "/v9/storage/nodes", "/api/v8/cluster/nodes"} {
		resp, raw := hnasReq(t, http.MethodGet, ts.URL+p, "", map[string]string{"X-Api-Key": apiKey})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "hnas-node-01") {
			t.Fatalf("GET %s failed: %d %s", p, resp.StatusCode, string(raw))
		}
	}

	// X-Subsystem-User / X-Subsystem-Password
	resp, _ = hnasReq(t, http.MethodGet, ts.URL+"/v8/cluster", "", map[string]string{
		"X-Subsystem-User":     "supervisor",
		"X-Subsystem-Password": "supervisor",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("subsystem headers auth failed: %d", resp.StatusCode)
	}

	// Session login -> X-Auth-Token
	resp, raw := hnasReq(t, http.MethodPost, ts.URL+"/v8/auth/login", `{"username":"supervisor","password":"supervisor"}`, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("login failed: %d %s", resp.StatusCode, string(raw))
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &loginRes)
	resp, _ = hnasReq(t, http.MethodGet, ts.URL+"/v8/storage/spans", "", map[string]string{"X-Auth-Token": loginRes.Token})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session token auth failed: %d", resp.StatusCode)
	}

	// Create new API key and authenticate with it
	resp, raw = hnasReq(t, http.MethodPost, ts.URL+"/v8/security/api-keys", `{"name":"ci-script","role":"SUPERVISOR"}`, map[string]string{"X-Api-Key": apiKey})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", resp.StatusCode, string(raw))
	}
	var newKey hnas.APIKey
	_ = json.Unmarshal(raw, &newKey)
	resp, _ = hnasReq(t, http.MethodGet, ts.URL+"/v8/storage/virtual-servers", "", map[string]string{"X-Api-Key": newKey.Key})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("newly created API key auth failed: %d", resp.StatusCode)
	}
}

func TestHNASFullStorageWorkflow(t *testing.T) {
	ts, _, apiKey := newTestHNASServer(t, nil)
	hdrs := map[string]string{"X-Api-Key": apiKey, "Content-Type": "application/json"}

	// 1. Create a new EVS + migrate + disable/enable
	resp, raw := hnasReq(t, http.MethodPost, ts.URL+"/v8/storage/virtual-servers", `{"name":"evs-lab-03","nodeId":1,"ipAddresses":["192.168.100.73"]}`, hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create EVS failed: %d %s", resp.StatusCode, string(raw))
	}
	var evs hnas.VirtualServer
	_ = json.Unmarshal(raw, &evs)

	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/virtual-servers/%d/migrate", ts.URL, evs.VirtualServerID), `{"nodeId":2}`, hdrs)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"nodeId":2`) {
		t.Fatalf("migrate EVS failed: %d %s", resp.StatusCode, string(raw))
	}

	// 2. Create a filesystem on span 101 & new EVS
	fsReq := fmt.Sprintf(`{"label":"fs_lab_work","spanId":101,"virtualServerId":%d,"capacity":107374182400,"blockSize":4}`, evs.VirtualServerID)
	resp, raw = hnasReq(t, http.MethodPost, ts.URL+"/v8/storage/filesystems", fsReq, hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create filesystem failed: %d %s", resp.StatusCode, string(raw))
	}
	var fsResp struct {
		Filesystem hnas.Filesystem `json:"filesystem"`
		JobID      string          `json:"jobId"`
	}
	_ = json.Unmarshal(raw, &fsResp)
	fsID := fsResp.Filesystem.FilesystemID
	if fsResp.JobID == "" {
		t.Fatalf("expected jobId on create filesystem")
	}

	// Verify job exists & completed
	resp, raw = hnasReq(t, http.MethodGet, ts.URL+"/v8/jobs/"+fsResp.JobID, "", hdrs)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"COMPLETED"`) {
		t.Fatalf("job lookup failed: %d %s", resp.StatusCode, string(raw))
	}

	// 3. Expand filesystem
	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/filesystems/%d/expand", ts.URL, fsID), `{"capacity":214748364800}`, hdrs)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"capacity":214748364800`) {
		t.Fatalf("expand filesystem failed: %d %s", resp.StatusCode, string(raw))
	}

	// 4. Create Virtual Volume + Quota (and verify PATCH preserves booleans)
	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/filesystems/%d/virtual-volumes", ts.URL, fsID), `{"name":"vvol_team","rootPath":"/team"}`, hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create vivol failed: %d %s", resp.StatusCode, string(raw))
	}
	var vv hnas.VirtualVolume
	_ = json.Unmarshal(raw, &vv)

	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/filesystems/%d/quotas", ts.URL, fsID), fmt.Sprintf(`{"virtualVolumeId":%d,"target":"vvol_team","usageLimit":53687091200,"isHardLimit":true}`, vv.VirtualVolumeID), hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quota failed: %d %s", resp.StatusCode, string(raw))
	}
	var q hnas.Quota
	_ = json.Unmarshal(raw, &q)
	resp, raw = hnasReq(t, http.MethodPatch, fmt.Sprintf("%s/v8/storage/quotas/%d", ts.URL, q.QuotaID), `{"usageWarningThreshold":85}`, hdrs)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"isHardLimit":true`) {
		t.Fatalf("PATCH quota should preserve isHardLimit=true: %d %s", resp.StatusCode, string(raw))
	}

	// 5. Create CIFS Share & NFS Export
	resp, raw = hnasReq(t, http.MethodPost, ts.URL+"/v8/storage/cifs-shares", fmt.Sprintf(`{"name":"team_smb","virtualServerId":%d,"filesystemId":%d,"path":"/team","encryptData":true}`, evs.VirtualServerID, fsID), hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create CIFS share failed: %d %s", resp.StatusCode, string(raw))
	}
	var sh hnas.CIFSShare
	_ = json.Unmarshal(raw, &sh)
	// Partial PATCH preserves encryptData=true
	resp, raw = hnasReq(t, http.MethodPatch, fmt.Sprintf("%s/v8/storage/cifs-shares/%d", ts.URL, sh.ShareID), `{"comment":"updated comment"}`, hdrs)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"encryptData":true`) {
		t.Fatalf("PATCH CIFS share should preserve encryptData=true: %d %s", resp.StatusCode, string(raw))
	}

	resp, raw = hnasReq(t, http.MethodPost, ts.URL+"/v8/storage/nfs-exports", fmt.Sprintf(`{"name":"team_nfs","virtualServerId":%d,"filesystemId":%d,"exportPath":"/exports/team","fileSystemPath":"/team","readOnly":true}`, evs.VirtualServerID, fsID), hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create NFS export failed: %d %s", resp.StatusCode, string(raw))
	}

	// 6. Snapshot create + list + revert + delete
	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/filesystems/%d/snapshots", ts.URL, fsID), `{"name":"snap_pre_upgrade"}`, hdrs)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create snapshot failed: %d %s", resp.StatusCode, string(raw))
	}
	var snapRes struct {
		SnapshotID int `json:"snapshotId"`
	}
	_ = json.Unmarshal(raw, &snapRes)

	resp, raw = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/snapshots/%d/revert", ts.URL, snapRes.SnapshotID), "", hdrs)
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(string(raw), `"REVERT_SNAPSHOT"`) {
		t.Fatalf("revert snapshot failed: %d %s", resp.StatusCode, string(raw))
	}
	resp, _ = hnasReq(t, http.MethodDelete, fmt.Sprintf("%s/v8/storage/snapshots/%d", ts.URL, snapRes.SnapshotID), "", hdrs)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete snapshot failed: %d", resp.StatusCode)
	}

	// 7. Mounted filesystem delete rejected (409), then unmount + delete succeeds (204)
	resp, _ = hnasReq(t, http.MethodDelete, fmt.Sprintf("%s/v8/storage/filesystems/%d", ts.URL, fsID), "", hdrs)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 deleting mounted filesystem, got %d", resp.StatusCode)
	}
	resp, _ = hnasReq(t, http.MethodPost, fmt.Sprintf("%s/v8/storage/filesystems/%d/unmount", ts.URL, fsID), "", hdrs)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unmount failed: %d", resp.StatusCode)
	}
	resp, _ = hnasReq(t, http.MethodDelete, fmt.Sprintf("%s/v8/storage/filesystems/%d", ts.URL, fsID), "", hdrs)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete unmounted filesystem failed: %d", resp.StatusCode)
	}

	// 8. Delete EVS now that filesystem is gone
	resp, _ = hnasReq(t, http.MethodDelete, fmt.Sprintf("%s/v8/storage/virtual-servers/%d", ts.URL, evs.VirtualServerID), "", hdrs)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete EVS failed: %d", resp.StatusCode)
	}
}

func BenchmarkHNASListFilesystemsParallel(b *testing.B) {
	cfg := config.DefaultConfig()
	store := hnas.NewStore(cfg, nil)
	handler := hnas.NewHandler(store)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/v8/storage/filesystems", nil)
			req.Header.Set("X-Api-Key", cfg.DefaultHNASAPIKey)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
		}
	})
}

func BenchmarkHNASCreateDeleteSnapshot(b *testing.B) {
	cfg := config.DefaultConfig()
	store := hnas.NewStore(cfg, nil)
	handler := hnas.NewHandler(store)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		body := fmt.Sprintf(`{"name":"bench_snap_%d"}`, i)
		req := httptest.NewRequest(http.MethodPost, "/v8/storage/filesystems/1001/snapshots", bytes.NewBufferString(body))
		req.Header.Set("X-Api-Key", cfg.DefaultHNASAPIKey)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		dreq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v8/storage/snapshots/bench_snap_%d", i), nil)
		dreq.Header.Set("X-Api-Key", cfg.DefaultHNASAPIKey)
		drec := httptest.NewRecorder()
		handler.ServeHTTP(drec, dreq)
	}
}
