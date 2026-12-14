package hcp_test

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"hitachi-mock/internal/config"
	"hitachi-mock/internal/hcp"
)

func newTestHCPServer(t *testing.T, mod func(*config.Config)) (*httptest.Server, *hcp.Store, string) {
	t.Helper()
	cfg := config.DefaultConfig()
	if mod != nil {
		mod(&cfg)
	}
	store := hcp.NewStore(cfg, nil)
	handler := hcp.NewHandler(store)
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	auth := "HCP " + hcp.ComputeHCPToken(cfg.DefaultHCPUser, cfg.DefaultHCPPass)
	return ts, store, auth
}

func doReq(t *testing.T, method, url string, body io.Reader, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	return resp
}

func TestHCPAuthModes(t *testing.T) {
	// Strict mode tests
	ts, _, adminAuth := newTestHCPServer(t, func(c *config.Config) {
		c.AuthMode = config.AuthStrict
	})

	// Missing auth -> 403
	resp := doReq(t, http.MethodGet, ts.URL+"/rest/", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without auth, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-HCP-ErrorMessage") == "" {
		t.Fatalf("expected X-HCP-ErrorMessage header")
	}

	// Wrong password -> 403
	badAuth := "HCP " + hcp.ComputeHCPToken("admin", "wrong")
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/", nil, map[string]string{"Authorization": badAuth})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong password, got %d", resp.StatusCode)
	}

	// Valid HCP token -> 200
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/", nil, map[string]string{"Authorization": adminAuth})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid auth, got %d", resp.StatusCode)
	}

	// Cookie auth hcp-ns-auth -> 200
	tok := hcp.ComputeHCPToken("admin", "admin")
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/", nil, map[string]string{"Cookie": "hcp-ns-auth=" + tok})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with cookie auth, got %d", resp.StatusCode)
	}

	// AD auth -> 200
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/", nil, map[string]string{"Authorization": "AD admin:admin"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with AD auth, got %d", resp.StatusCode)
	}

	// Unknown user rejected in strict mode
	unknownAuth := "HCP " + hcp.ComputeHCPToken("ghost", "pass")
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/", nil, map[string]string{"Authorization": unknownAuth})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown user in strict mode, got %d", resp.StatusCode)
	}
}

func TestHCPRESTFullLifecycle(t *testing.T) {
	ts, _, auth := newTestHCPServer(t, nil)
	hdrs := map[string]string{
		"Authorization": auth,
		"Host":          "archive.finance.hcp.mock.local",
	}

	payload := []byte("hitachi content platform classic object payload 1234567890")
	md5Sum := md5.Sum(payload)
	goodMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])

	// 1. PUT with bad Content-MD5 fails with 400
	badHdrs := map[string]string{
		"Authorization": auth,
		"Host":          "archive.finance.hcp.mock.local",
		"Content-MD5":   base64.StdEncoding.EncodeToString(make([]byte, 16)),
	}
	resp := doReq(t, http.MethodPut, ts.URL+"/rest/docs/report.txt", bytes.NewReader(payload), badHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on Content-MD5 mismatch, got %d", resp.StatusCode)
	}

	// 2. PUT with valid Content-MD5 + retention + hold
	putHdrs := map[string]string{
		"Authorization": auth,
		"Host":          "archive.finance.hcp.mock.local",
		"Content-Type":  "text/plain",
		"Content-MD5":   goodMD5,
	}
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/docs/report.txt?retention=A+30d&hold=true&shred=true", bytes.NewReader(payload), putHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", resp.StatusCode)
	}
	ver1 := resp.Header.Get("X-HCP-VersionId")
	if ver1 == "" || !strings.HasPrefix(resp.Header.Get("X-HCP-Hash"), "SHA-256 ") {
		t.Fatalf("missing expected HCP headers: ver=%q hash=%q", ver1, resp.Header.Get("X-HCP-Hash"))
	}

	// 3. HEAD returns authentic metadata headers
	resp = doReq(t, http.MethodHead, ts.URL+"/rest/docs/report.txt", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD failed: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-HCP-RetentionHold") != "true" || resp.Header.Get("X-HCP-Shred") != "true" {
		t.Fatalf("unexpected hold/shred headers: hold=%s shred=%s", resp.Header.Get("X-HCP-RetentionHold"), resp.Header.Get("X-HCP-Shred"))
	}
	if resp.Header.Get("X-HCP-Size") != fmt.Sprintf("%d", len(payload)) {
		t.Fatalf("unexpected size header: %s", resp.Header.Get("X-HCP-Size"))
	}

	// 4. GET with Range header -> 206 Partial Content
	rangeHdrs := map[string]string{
		"Authorization": auth,
		"Host":          "archive.finance.hcp.mock.local",
		"Range":         "bytes=0-6",
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/report.txt", nil, rangeHdrs)
	part, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(part) != "hitachi" {
		t.Fatalf("expected 206 'hitachi', got %d %q", resp.StatusCode, string(part))
	}

	// 5. Custom metadata PUT + GET + HEAD
	metaXML := `<docMeta><department>Treasury</department><quarter>Q4</quarter></docMeta>`
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/docs/report.txt?type=custom-metadata&annotation=finance", strings.NewReader(metaXML), putHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT custom-metadata failed: %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/report.txt?type=custom-metadata&annotation=finance", nil, hdrs)
	gotMeta, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotMeta) != metaXML {
		t.Fatalf("GET custom-metadata mismatch: %d %q", resp.StatusCode, string(gotMeta))
	}
	if !strings.Contains(resp.Header.Get("X-HCP-CustomMetadataAnnotations"), "finance;") {
		t.Fatalf("expected annotation in X-HCP-CustomMetadataAnnotations, got %q", resp.Header.Get("X-HCP-CustomMetadataAnnotations"))
	}

	// 6. ACL PUT + GET
	aclXML := `<accessControlList><grant><grantee><type>all_users</type></grantee><permissions><permission>READ</permission></permissions></grant></accessControlList>`
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/docs/report.txt?type=acl", strings.NewReader(aclXML), putHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT acl failed: %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/report.txt?type=acl", nil, hdrs)
	gotACL, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotACL) != aclXML {
		t.Fatalf("GET acl mismatch: %d %q", resp.StatusCode, string(gotACL))
	}

	// 7. Directory listing XML
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/?type=directory", nil, hdrs)
	dirBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(dirBytes), `urlName="report.txt"`) {
		t.Fatalf("directory listing failed: %d %s", resp.StatusCode, string(dirBytes))
	}

	// 8. Versioning: overwrite creates version 2, old version still accessible, version=list shows both
	payloadV2 := []byte("version 2 payload")
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/docs/report.txt", bytes.NewReader(payloadV2), hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT v2 failed: %d", resp.StatusCode)
	}
	ver2 := resp.Header.Get("X-HCP-VersionId")
	if ver2 == ver1 {
		t.Fatalf("expected new version ID, got same %s", ver2)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/report.txt?version="+ver1, nil, hdrs)
	gotV1, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(gotV1) != string(payload) {
		t.Fatalf("expected v1 payload, got %q", string(gotV1))
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/docs/report.txt?version=list", nil, hdrs)
	verListBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(verListBody), ver1) || !strings.Contains(string(verListBody), ver2) {
		t.Fatalf("expected both versions in version=list: %s", string(verListBody))
	}

	// 9. Server-side copy via X-HCP-CopySource
	copyHdrs := map[string]string{
		"Authorization":    auth,
		"Host":             "archive.finance.hcp.mock.local",
		"X-HCP-CopySource": "/rest/docs/report.txt",
	}
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/docs/report-copy.txt", nil, copyHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("copy failed: %d", resp.StatusCode)
	}

	// 10. Retention/hold enforcement + privileged delete
	// Put an object with hold and retention
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/locked.txt?retention=A+365d&hold=true", strings.NewReader("worm"), hdrs)
	resp.Body.Close()
	// Delete fails due to hold
	resp = doReq(t, http.MethodDelete, ts.URL+"/rest/locked.txt", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 deleting held object, got %d", resp.StatusCode)
	}
	// Release hold via POST
	resp = doReq(t, http.MethodPost, ts.URL+"/rest/locked.txt?hold=false", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST hold=false failed: %d", resp.StatusCode)
	}
	// Attempting to shorten retention via POST -> 400
	resp = doReq(t, http.MethodPost, ts.URL+"/rest/locked.txt?retention=0", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 shortening retention, got %d", resp.StatusCode)
	}
	// Normal delete still fails due to retention
	resp = doReq(t, http.MethodDelete, ts.URL+"/rest/locked.txt", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 deleting retained object, got %d", resp.StatusCode)
	}
	// Privileged delete with reason succeeds in Enterprise mode
	resp = doReq(t, http.MethodDelete, ts.URL+"/rest/locked.txt?privileged=true&reason=audit-cleanup", nil, hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("privileged delete failed: %d", resp.StatusCode)
	}
	// Soft-deleted object shows up with deleted=true
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/?type=directory&deleted=true", nil, hdrs)
	delList, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(delList), `urlName="locked.txt"`) || !strings.Contains(string(delList), `state="deleted"`) {
		t.Fatalf("expected deleted entry in listing: %s", string(delList))
	}
}

func TestHCPMAPIAndChargeback(t *testing.T) {
	ts, _, auth := newTestHCPServer(t, nil)
	jsonHdrs := map[string]string{
		"Authorization": auth,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
	}

	// Create tenant
	resp := doReq(t, http.MethodPut, ts.URL+"/mapi/tenants?username=tadmin&password=secret", strings.NewReader(`{"name":"acme","hardQuota":"5.00 TB","softQuota":80}`), jsonHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create tenant failed: %d", resp.StatusCode)
	}

	// Create namespace under acme
	resp = doReq(t, http.MethodPut, ts.URL+"/mapi/tenants/acme/namespaces", strings.NewReader(`{"name":"vault","hardQuota":"1.00 TB","hashScheme":"SHA-256","versioningEnabled":true}`), jsonHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create namespace failed: %d", resp.StatusCode)
	}

	// Create retention class
	resp = doReq(t, http.MethodPut, ts.URL+"/mapi/tenants/acme/namespaces/vault/retentionClasses", strings.NewReader(`{"name":"Retain90","value":"A+90d","description":"90 days"}`), jsonHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create retention class failed: %d", resp.StatusCode)
	}

	// Upload object using the new retention class C+Retain90
	putHdrs := map[string]string{
		"Authorization":   auth,
		"X-HCP-Tenant":    "acme",
		"X-HCP-Namespace": "vault",
	}
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/item.bin?retention=C+Retain90", strings.NewReader("0123456789"), putHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT with retention class failed: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-HCP-RetentionClass") != "Retain90" {
		t.Fatalf("expected X-HCP-RetentionClass=Retain90, got %q", resp.Header.Get("X-HCP-RetentionClass"))
	}

	// Verify live statistics
	resp = doReq(t, http.MethodGet, ts.URL+"/mapi/tenants/acme/namespaces/vault/statistics", nil, jsonHdrs)
	var stats struct {
		ObjectCount    int64 `json:"objectCount"`
		IngestedVolume int64 `json:"ingestedVolume"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&stats)
	resp.Body.Close()
	if stats.ObjectCount != 1 || stats.IngestedVolume != 10 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Verify CSV chargeback report
	csvHdrs := map[string]string{"Authorization": auth, "Accept": "text/csv"}
	resp = doReq(t, http.MethodGet, ts.URL+"/mapi/tenants/acme/namespaces/vault/chargebackReport?start=2026-12-13T00:00:00Z&end=2026-12-13T03:00:00Z&granularity=hour", nil, csvHdrs)
	csvBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(csvBody), "systemName,tenantName,namespaceName") {
		t.Fatalf("chargeback CSV failed: %d %s", resp.StatusCode, string(csvBody))
	}
	lines := strings.Split(strings.TrimSpace(string(csvBody)), "\n")
	if len(lines) != 4 { // header + 3 hourly buckets
		t.Fatalf("expected 4 CSV lines (header + 3 hours), got %d:\n%s", len(lines), string(csvBody))
	}

	// User accounts CRUD
	resp = doReq(t, http.MethodPut, ts.URL+"/mapi/tenants/acme/userAccounts?password=p1", strings.NewReader(`{"username":"jdoe","fullName":"Jane Doe","enabled":true,"roles":["MONITOR"]}`), jsonHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create user failed: %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/mapi/tenants/acme/userAccounts/jdoe", nil, jsonHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get user failed: %d", resp.StatusCode)
	}
}

func TestHCPMQEAndHS3(t *testing.T) {
	ts, _, auth := newTestHCPServer(t, nil)
	hdrs := map[string]string{
		"Authorization":   auth,
		"X-HCP-Tenant":    "finance",
		"X-HCP-Namespace": "archive",
	}

	// Seed two objects with custom metadata
	resp := doReq(t, http.MethodPut, ts.URL+"/rest/patients/a.pdf?hold=true", strings.NewReader("alpha-data-12345"), hdrs)
	resp.Body.Close()
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/patients/a.pdf?type=custom-metadata", strings.NewReader("<meta><department>Cardiology</department></meta>"), hdrs)
	resp.Body.Close()
	resp = doReq(t, http.MethodPut, ts.URL+"/rest/patients/b.pdf", strings.NewReader("beta"), hdrs)
	resp.Body.Close()

	// MQE XML query matching hold:true AND customMetadata
	mqeXML := `<queryRequest><object><query>namespace:archive.finance AND hold:true AND customMetadata:department[value = 'Cardiology']</query><count>10</count><facets>hold,namespace</facets></object></queryRequest>`
	resp = doReq(t, http.MethodPost, ts.URL+"/query", strings.NewReader(mqeXML), map[string]string{
		"Authorization": auth,
		"Content-Type":  "application/xml",
		"Accept":        "application/xml",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("MQE XML query failed: %d %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		Status struct {
			TotalResults int `xml:"totalResults,attr"`
		} `xml:"status"`
		Objects []struct {
			UTF8Name string `xml:"utf8Name,attr"`
		} `xml:"resultSet>object"`
	}
	if err := xml.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("unmarshal MQE XML: %v\n%s", err, string(body))
	}
	if parsed.Status.TotalResults != 1 || len(parsed.Objects) != 1 || parsed.Objects[0].UTF8Name != "a.pdf" {
		t.Fatalf("unexpected MQE result: %+v", parsed)
	}

	// MQE operation query (JSON)
	opReq := `{"operation":{"count":50,"systemMetadata":{"transactions":["CREATED"]}}}`
	resp = doReq(t, http.MethodPost, ts.URL+"/query", strings.NewReader(opReq), map[string]string{
		"Authorization": auth,
		"Content-Type":  "application/json",
		"Accept":        "application/json",
	})
	var opRes struct {
		Status struct {
			TotalResults int `json:"totalResults"`
		} `json:"status"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&opRes)
	resp.Body.Close()
	if opRes.Status.TotalResults < 2 {
		t.Fatalf("expected >= 2 CREATED ops, got %d", opRes.Status.TotalResults)
	}

	// HS3 compatibility: read the object uploaded via /rest/ through /hs3/!
	hs3Hdrs := map[string]string{
		"Authorization": auth,
		"X-HCP-Tenant":  "finance",
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/hs3/archive/patients/a.pdf", nil, hs3Hdrs)
	gotHS3, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotHS3) != "alpha-data-12345" {
		t.Fatalf("HS3 read of REST object failed: %d %q", resp.StatusCode, string(gotHS3))
	}

	// HS3 ListObjectsV2
	resp = doReq(t, http.MethodGet, ts.URL+"/hs3/archive?list-type=2&prefix=patients/", nil, hs3Hdrs)
	listXML, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(listXML), "<Key>patients/a.pdf</Key>") {
		t.Fatalf("HS3 list failed: %d %s", resp.StatusCode, string(listXML))
	}
}

func TestHCPDiscardBodyMode(t *testing.T) {
	ts, _, auth := newTestHCPServer(t, func(c *config.Config) {
		c.DiscardBody = true
	})
	hdrs := map[string]string{"Authorization": auth}
	big := bytes.Repeat([]byte("A"), 128*1024)
	resp := doReq(t, http.MethodPut, ts.URL+"/rest/big.bin", bytes.NewReader(big), hdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT discard mode failed: %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/rest/big.bin", nil, hdrs)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(got) != len(big) {
		t.Fatalf("GET discard mode expected %d bytes, got %d (%d)", len(big), len(got), resp.StatusCode)
	}
}

func TestHCPConcurrentRaceSafety(t *testing.T) {
	ts, _, auth := newTestHCPServer(t, nil)
	hdrs := map[string]string{"Authorization": auth}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				p := fmt.Sprintf("/rest/worker-%d/obj-%d.txt", id, i)
				resp := doReq(t, http.MethodPut, ts.URL+p, strings.NewReader("concurrent-payload"), hdrs)
				resp.Body.Close()
				if resp.StatusCode != http.StatusCreated {
					t.Errorf("PUT %s: %d", p, resp.StatusCode)
				}
				resp = doReq(t, http.MethodGet, ts.URL+p, nil, hdrs)
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(g)
	}
	wg.Wait()
}

// --- Benchmarks ---

func BenchmarkHCPPutGetParallel(b *testing.B) {
	cfg := config.DefaultConfig()
	cfg.AuthMode = config.AuthPermissive
	store := hcp.NewStore(cfg, nil)
	handler := hcp.NewHandler(store)
	auth := "HCP " + hcp.ComputeHCPToken(cfg.DefaultHCPUser, cfg.DefaultHCPPass)
	payload := bytes.Repeat([]byte("x"), 4096)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			key := fmt.Sprintf("/rest/bench/obj-%d.bin", i%1024)
			req := httptest.NewRequest(http.MethodPut, key, bytes.NewReader(payload))
			req.Header.Set("Authorization", auth)
			req.ContentLength = int64(len(payload))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			greq := httptest.NewRequest(http.MethodGet, key, nil)
			greq.Header.Set("Authorization", auth)
			grec := httptest.NewRecorder()
			handler.ServeHTTP(grec, greq)
		}
	})
}

func BenchmarkHCPHeadParallel(b *testing.B) {
	cfg := config.DefaultConfig()
	store := hcp.NewStore(cfg, nil)
	handler := hcp.NewHandler(store)
	auth := "HCP " + hcp.ComputeHCPToken(cfg.DefaultHCPUser, cfg.DefaultHCPPass)
	ns, _ := store.ResolveNamespace(cfg.DefaultTenant, cfg.DefaultNamespace, true)
	_, _ = store.PutObject(ns, "hot/object.dat", strings.NewReader("benchmark-data"), 14, hcp.PutObjectOptions{})

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodHead, "/rest/hot/object.dat", nil)
			req.Header.Set("Authorization", auth)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
		}
	})
}

func BenchmarkHCPDirectoryListWith10kObjects(b *testing.B) {
	cfg := config.DefaultConfig()
	store := hcp.NewStore(cfg, nil)
	handler := hcp.NewHandler(store)
	auth := "HCP " + hcp.ComputeHCPToken(cfg.DefaultHCPUser, cfg.DefaultHCPPass)
	ns, _ := store.ResolveNamespace(cfg.DefaultTenant, cfg.DefaultNamespace, true)

	// Populate 10,000 objects across 500 directories to verify O(k) listing speed.
	for i := 0; i < 10000; i++ {
		p := fmt.Sprintf("dir-%03d/item-%02d.txt", i%500, i/500)
		_, _ = store.PutObject(ns, p, strings.NewReader("x"), 1, hcp.PutObjectOptions{})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "/rest/dir-042/?type=directory", nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
}
