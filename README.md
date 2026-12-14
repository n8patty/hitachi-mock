# Hitachi HCP Classic & HNAS High-Performance Mock Server

A fast, zero-dependency Go 1.22 mock server implementing both **Hitachi Content Platform (HCP) Classic** (Native REST, Management API / MAPI, Metadata Query Engine / MQE, and HS3) and **Hitachi NAS (HNAS) Platform REST API** (`v7`, `v8`, `v9`), plus a runtime control plane for instant resets and fault injection.

Designed so you can safely test production automation, backup, migration, and monitoring scripts locally or in CI without pointing them at production clusters.

## Key Features

- **Zero external modules**: Pure Go 1.22 standard library only (`go build ./cmd/hitachi-mock`).
- **High performance**:
  - 64-way sharded per-namespace concurrent object store (inline zero-alloc FNV-1a sharding).
  - $O(k)$ directory child index for fast directory listings even with tens of thousands of objects.
  - Lock-free atomic statistics counters (`objectCount`, `ingestedVolume`, `storageCapacityUsed`, `reads`/`writes`/`deletes`).
  - Pooled `hash.Hash` instances (`SHA-256`, `MD5`, `SHA-1`, `SHA-384`, `SHA-512`) and 64 KiB I/O buffers.
  - Single-allocation ingest when `Content-Length` is known, plus `-discard-body` sink mode for multi-GB load/stress tests without RAM pressure.
- **Flexible listener & TLS topology**:
  - Unified listener on `:8080` by default serving all APIs.
  - Optional `-prod-ports` (or `-hcp-addr`, `-mapi-addr`, `-hnas-addr`) to mirror production ports (`:8443`, `:9090`, `:8444`).
  - Built-in in-memory ECDSA self-signed TLS (`-tls-self-signed`) with wildcard SAN support (`*.hcp.mock.local`, `*.localhost`) or custom PEM certs.
- **Test automation control plane (`/_mock/*`)**:
  - Instant state reset (`POST /_mock/reset`), runtime fault/latency injection (`POST /_mock/faults`), live telemetry (`GET /_mock/stats`), and HCP auth token generator (`GET /_mock/token`).

---

## Build & Run

```bash
# Build with Go 1.22+ (no external modules downloaded)
go build -o hitachi-mock ./cmd/hitachi-mock

# Run unified HTTP server on :8080 (permissive auth by default)
./hitachi-mock

# Mirror production ports with self-signed HTTPS and a seed fixture
./hitachi-mock -prod-ports -tls-self-signed -seed seed.example.json

# Strict authentication mode (rejects unknown users/API keys)
./hitachi-mock -auth strict

# Benchmark/sink mode (hashes payloads without retaining bytes in memory)
./hitachi-mock -discard-body -auth none
```

### CLI Flags

| Flag | Default | Description |
|---|---|---|
| `-http-addr` | `:8080` | Unified listener serving HCP, HNAS, and `/_mock` (set `""` to disable) |
| `-hcp-addr` | `""` | Optional dedicated HCP Data/MQE/HS3 listener (e.g. `:8443`) |
| `-mapi-addr` | `""` | Optional dedicated HCP MAPI listener (e.g. `:9090`) |
| `-hnas-addr` | `""` | Optional dedicated HNAS REST listener (e.g. `:8444`) |
| `-prod-ports` | `false` | Enables `:8443` (HCP), `:9090` (MAPI), `:8444` (HNAS) alongside `-http-addr` |
| `-tls-self-signed` | `false` | Generate an in-memory ECDSA self-signed HTTPS certificate |
| `-tls-cert` / `-tls-key` | `""` | Paths to PEM certificate and private key |
| `-tls-hosts` | `localhost,*.localhost,...` | SAN hostnames/IPs for self-signed cert |
| `-auth` | `permissive` | `permissive` (validate format + known creds), `strict`, or `none` |
| `-hcp-domain` | `hcp.mock.local` | HCP system FQDN for Host-header routing & `X-HCP-ServicedBySystem` |
| `-default-tenant` | `default` | Fallback tenant when no Host prefix or `X-HCP-Tenant` is provided |
| `-default-namespace` | `default` | Fallback namespace when no Host prefix or `X-HCP-Namespace` is provided |
| `-auto-create-ns` | `true` | Automatically create unknown tenants/namespaces on REST/HS3 requests |
| `-hcp-user` / `-hcp-pass` | `admin` / `admin` | Default HCP administrator credentials |
| `-hnas-user` / `-hnas-pass` | `supervisor` / `supervisor` | Default HNAS credentials |
| `-hnas-api-key` | `hnas-mock-api-key` | Default HNAS `X-Api-Key` value |
| `-discard-body` | `false` | Hash & discard object payloads (zero payload RAM for stress tests) |
| `-max-object-bytes` | `268435456` | Maximum single object size in bytes (0 = unlimited) |
| `-access-log` | `false` | Print per-request access logs |
| `-seed` | `""` | Path to JSON fixture file (see `seed.example.json`) |

---

## Supported APIs & Quick Examples

### 1. HCP Classic Native REST API (`/rest/...`)

Supports `Authorization: HCP <base64(user)>:<md5(pass)>`, `Cookie: hcp-ns-auth=...`, `Authorization: AD <user>:<pass>`, and `Authorization: Basic ...`.

Tenant & namespace are resolved from virtual-hosted `Host: <namespace>.<tenant>.<domain>` **or** convenience headers `X-HCP-Tenant` and `X-HCP-Namespace`.

```bash
# Default admin token: base64("admin"):md5("admin")
HCP_AUTH="HCP YWRtaW4=:21232f297a57a5a743894a0e4a801fc3"

# Upload an object with 30-day retention and hold
curl -i -X PUT \
  -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  -d "hello hcp classic" \
  "http://localhost:8080/rest/reports/2026/q4.txt?retention=A+30d&hold=true"

# Inspect X-HCP-* metadata headers
curl -I -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  "http://localhost:8080/rest/reports/2026/q4.txt"

# Attach custom metadata annotation
curl -i -X PUT \
  -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  -H "Content-Type: application/xml" \
  -d '<meta><dept>Finance</dept></meta>' \
  "http://localhost:8080/rest/reports/2026/q4.txt?type=custom-metadata&annotation=dept"

# List directory contents (XML, or pass Accept: application/json)
curl -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  "http://localhost:8080/rest/reports/2026/?type=directory&prettyprint"

# Release hold & perform privileged delete
curl -X POST -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  "http://localhost:8080/rest/reports/2026/q4.txt?hold=false"

curl -X DELETE -H "Authorization: $HCP_AUTH" \
  -H "Host: archive.finance.hcp.mock.local" \
  "http://localhost:8080/rest/reports/2026/q4.txt?privileged=true&reason=test-cleanup"
```

### 2. HCP Management API — MAPI (`/mapi/...`)

Supports XML (default), JSON (`Accept: application/json`), and CSV (`Accept: text/csv` for `chargebackReport`).

- `/mapi/system/statistics`, `/mapi/system/chargebackReport`, `/mapi/system/nodes`, `/mapi/services`
- `/mapi/tenants`, `/mapi/tenants/{tenant}`, `/mapi/tenants/{tenant}/statistics`, `/mapi/tenants/{tenant}/chargebackReport`, `/mapi/tenants/{tenant}/namespaceDefaults`
- `/mapi/tenants/{tenant}/namespaces`, `/mapi/tenants/{tenant}/namespaces/{ns}`
- `/mapi/tenants/{tenant}/namespaces/{ns}/statistics`, `/chargebackReport`, `/versioningSettings`, `/complianceSettings`, `/indexingSettings`, `/permissions`, `/protocols/http`, `/retentionClasses`
- `/mapi/tenants/{tenant}/userAccounts`, `/userAccounts/{user}/dataAccessPermissions`, `/changePassword`
- `/mapi/tenants/{tenant}/groupAccounts`

```bash
# List tenants as JSON
curl -H "Authorization: $HCP_AUTH" -H "Accept: application/json" \
  "http://localhost:8080/mapi/tenants?verbose=true&prettyprint"

# Pull hourly CSV chargeback report
curl -H "Authorization: $HCP_AUTH" -H "Accept: text/csv" \
  "http://localhost:8080/mapi/tenants/finance/namespaces/archive/chargebackReport?granularity=hour"
```

### 3. HCP Metadata Query Engine — MQE (`/query`) & HS3 (`/hs3/...`)

```bash
# MQE object query (XML or JSON)
curl -X POST -H "Authorization: $HCP_AUTH" -H "Content-Type: application/xml" \
  -d '<queryRequest><object><query>namespace:archive.finance AND hold:true</query><count>50</count><facets>namespace,hold</facets></object></queryRequest>' \
  "http://localhost:8080/query?prettyprint"

# HS3 access to the same backing namespaces & objects
curl -H "Authorization: $HCP_AUTH" -H "X-HCP-Tenant: finance" \
  "http://localhost:8080/hs3/archive?list-type=2"
```

### 4. Hitachi NAS (HNAS) REST API (`v7`, `v8`, `v9`)

Supports `/v7/...`, `/v8/...`, `/v9/...` and `/api/v{7|8|9}/...` with `X-Api-Key`, `X-Subsystem-User`/`X-Subsystem-Password`, HTTP Basic, or session tokens from `POST /v8/auth/login`.

- **Cluster & Hardware**: `/v8/cluster`, `/v8/cluster/nodes`, `/v8/storage/nodes`, `/v8/cluster/events`, `/v8/system/version`, `/v8/metrics`
- **Virtual Servers (EVS)**: `/v8/storage/virtual-servers` (+ `/migrate`, `/enable`, `/disable`, `/filesystems`, `/cifs-shares`, `/nfs-exports`)
- **System Drives & Spans**: `/v8/storage/system-drives`, `/v8/storage/spans` (aliases: `/storage/pools`, `/storage-pools`)
- **Filesystems**: `/v8/storage/filesystems` (+ `/mount`, `/unmount`, `/expand`, `/snapshots`, `/virtual-volumes`, `/quotas`)
- **Virtual Volumes & Quotas**: `/v8/storage/virtual-volumes`, `/v8/storage/quotas`
- **CIFS Shares & NFS Exports**: `/v8/storage/cifs-shares`, `/v8/storage/nfs-exports`
- **Snapshots & Jobs**: `/v8/storage/snapshots` (+ `/{id}/revert`), `/v8/jobs`, `/v8/security/api-keys`

```bash
# List cluster nodes
curl -H "X-Api-Key: hnas-mock-api-key" "http://localhost:8080/v8/cluster/nodes"

# Create a filesystem
curl -X POST -H "X-Api-Key: hnas-mock-api-key" -H "Content-Type: application/json" \
  -d '{"label":"fs_test","spanId":101,"virtualServerId":1,"capacity":107374182400}' \
  "http://localhost:8080/v8/storage/filesystems"

# Take a snapshot
curl -X POST -H "X-Api-Key: hnas-mock-api-key" -H "Content-Type: application/json" \
  -d '{"name":"snap_before_script"}' \
  "http://localhost:8080/v8/storage/filesystems/1001/snapshots"
```

### 5. Mock Control Plane (`/_mock/*`)

```bash
# Inject 250ms latency and 503 errors on 50% of HCP REST writes
curl -X POST -H "Content-Type: application/json" \
  -d '{"pathPrefix":"/rest/","method":"PUT","delayMs":250,"statusCode":503,"rate":0.5}' \
  "http://localhost:8080/_mock/faults"

# Inspect live server throughput, latency, HCP/HNAS counts, and Go memory stats
curl "http://localhost:8080/_mock/stats"

# Reset all HCP & HNAS state and clear faults between test runs
curl -X POST "http://localhost:8080/_mock/reset"
```

---

## Testing & Benchmarks

```bash
make vet     # go vet ./... (verifies Go 1.22 stdlib compatibility)
make race    # go test -race ./...
make bench   # go test -bench=. -benchmem ./...
```
