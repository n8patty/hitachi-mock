package hcp

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hitachi-mock/internal/config"
)

var (
	ErrTenantNotFound    = errors.New("tenant not found")
	ErrTenantExists      = errors.New("tenant already exists")
	ErrTenantNotEmpty    = errors.New("tenant still has namespaces")
	ErrNamespaceNotFound = errors.New("namespace not found")
	ErrNamespaceExists   = errors.New("namespace already exists")
	ErrNamespaceNotEmpty = errors.New("namespace is not empty")
	ErrObjectNotFound    = errors.New("object not found")
	ErrObjectExists      = errors.New("object already exists and versioning is disabled")
	ErrDirNotEmpty       = errors.New("directory is not empty")
	ErrUnderRetention    = errors.New("object is under retention")
	ErrOnHold            = errors.New("object is on retention hold")
	ErrQuotaExceeded     = errors.New("namespace hard quota exceeded")
	ErrObjectTooLarge    = errors.New("object exceeds configured max size")
	ErrUserNotFound      = errors.New("user account not found")
	ErrUserExists        = errors.New("user account already exists")
	ErrGroupNotFound     = errors.New("group account not found")
	ErrGroupExists       = errors.New("group account already exists")
	ErrClassNotFound     = errors.New("retention class not found")
	ErrClassExists       = errors.New("retention class already exists")
	ErrMetadataNotFound  = errors.New("custom metadata annotation not found")
	ErrACLNotFound       = errors.New("ACL not found")
)

const opLogCapacity = 16384

// Store is the concurrent, shard-optimized in-memory HCP Classic state engine.
type Store struct {
	mu               sync.RWMutex
	tenants          map[string]*Tenant
	systemName       string
	defaultTenant    string
	defaultNamespace string
	autoCreateNS     bool
	authMode         config.AuthMode
	defaultUser      string
	defaultPassMD5   string
	discardBody      bool
	maxObjectBytes   int64
	nextVersionID    atomic.Uint64

	// Ring buffer of recent operations for MQE operation queries.
	opMu    sync.RWMutex
	opRing  []OperationEvent
	opHead  int
	opCount int
}

// Buffer & hasher pools for low-allocation streaming ingest.
var (
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
	sha256Pool = sync.Pool{New: func() any { return sha256.New() }}
	md5Pool    = sync.Pool{New: func() any { return md5.New() }}
	sha1Pool   = sync.Pool{New: func() any { return sha1.New() }}
	sha384Pool = sync.Pool{New: func() any { return sha512.New384() }}
	sha512Pool = sync.Pool{New: func() any { return sha512.New() }}
)

func getHasher(scheme string) (hash.Hash, *sync.Pool) {
	switch strings.ToUpper(scheme) {
	case "MD5":
		h := md5Pool.Get().(hash.Hash)
		h.Reset()
		return h, &md5Pool
	case "SHA-1", "SHA1":
		h := sha1Pool.Get().(hash.Hash)
		h.Reset()
		return h, &sha1Pool
	case "SHA-384", "SHA384":
		h := sha384Pool.Get().(hash.Hash)
		h.Reset()
		return h, &sha384Pool
	case "SHA-512", "SHA512":
		h := sha512Pool.Get().(hash.Hash)
		h.Reset()
		return h, &sha512Pool
	default:
		h := sha256Pool.Get().(hash.Hash)
		h.Reset()
		return h, &sha256Pool
	}
}

// NewStore creates and seeds an HCP Store according to cfg and optional seed data.
func NewStore(cfg config.Config, seed *config.HCPSeed) *Store {
	s := &Store{
		tenants:          make(map[string]*Tenant),
		systemName:       cfg.HCPSystemDomain,
		defaultTenant:    cfg.DefaultTenant,
		defaultNamespace: cfg.DefaultNamespace,
		autoCreateNS:     cfg.AutoCreateNS,
		authMode:         cfg.AuthMode,
		defaultUser:      cfg.DefaultHCPUser,
		defaultPassMD5:   MD5Hex(cfg.DefaultHCPPass),
		discardBody:      cfg.DiscardBody,
		maxObjectBytes:   cfg.MaxObjectBytes,
		opRing:           make([]OperationEvent, opLogCapacity),
	}
	if s.systemName == "" {
		s.systemName = "hcp.mock.local"
	}
	if s.defaultTenant == "" {
		s.defaultTenant = "default"
	}
	if s.defaultNamespace == "" {
		s.defaultNamespace = "default"
	}
	// Seed version IDs to resemble real HCP 17-digit monotonic version IDs.
	s.nextVersionID.Store(uint64(time.Now().UnixMilli()) * 10000)

	s.seedTopologyLocked(cfg, seed)
	s.seedObjects(cfg, seed)
	return s
}

func (s *Store) seedTopologyLocked(cfg config.Config, seed *config.HCPSeed) {
	// Always ensure default tenant + default namespace exist.
	defTenant := s.newTenantLocked(s.defaultTenant)
	defTenant.SystemVisibleDescription = "Default mock HCP tenant"
	defTenant.TenantVisibleDescription = "Default tenant for local script testing"
	defTenant.Users[cfg.DefaultHCPUser] = &UserAccount{
		Username:            cfg.DefaultHCPUser,
		FullName:            "HCP Mock Administrator",
		Description:         "Default administrator account",
		LocalAuthentication: true,
		Enabled:             true,
		AllowNamespaceMgmt:  true,
		Roles:               []string{"ADMINISTRATOR", "SECURITY", "MONITOR", "COMPLIANCE"},
		PasswordMD5:         MD5Hex(cfg.DefaultHCPPass),
	}
	defTenant.Users["hcpuser"] = &UserAccount{
		Username:            "hcpuser",
		FullName:            "HCP Data Access User",
		Description:         "Standard data access account",
		LocalAuthentication: true,
		Enabled:             true,
		Roles:               []string{"MONITOR"},
		PasswordMD5:         MD5Hex("hcppass"),
	}
	s.tenants[s.defaultTenant] = defTenant

	defNS := newNamespace(s.defaultTenant, s.defaultNamespace)
	defNS.Description = "Default mock namespace"
	defNS.RetentionClasses["LegalHold"] = &RetentionClass{
		Name:        "LegalHold",
		Value:       "-1",
		Description: "Indefinite legal hold retention class",
	}
	defNS.RetentionClasses["7Years"] = &RetentionClass{
		Name:        "7Years",
		Value:       "A+7y",
		Description: "7-year financial compliance retention",
		AutoDelete:  false,
	}
	defNS.RetentionClasses["30Days"] = &RetentionClass{
		Name:        "30Days",
		Value:       "A+30d",
		Description: "30-day short-term retention",
		AutoDelete:  true,
	}
	defTenant.Namespaces[s.defaultNamespace] = defNS

	// Also seed a realistic sample tenant "finance" with namespaces "archive" and "staging"
	// when no custom seed overrides it.
	if seed == nil {
		fin := s.newTenantLocked("finance")
		fin.SystemVisibleDescription = "Sample finance tenant"
		fin.HardQuota = "10.00 TB"
		fin.HardQuotaBytes = 10 << 40
		fin.SoftQuota = 85
		fin.Users["finadmin"] = &UserAccount{
			Username:            "finadmin",
			FullName:            "Finance Admin",
			LocalAuthentication: true,
			Enabled:             true,
			AllowNamespaceMgmt:  true,
			Roles:               []string{"ADMINISTRATOR", "MONITOR"},
			PasswordMD5:         MD5Hex("finpass"),
		}
		arch := newNamespace("finance", "archive")
		arch.Description = "Long-term immutable archive"
		arch.HardQuota = "5.00 TB"
		arch.HardQuotaBytes = 5 << 40
		arch.Versioning.Enabled = true
		arch.RetentionClasses["7Years"] = &RetentionClass{Name: "7Years", Value: "A+7y", Description: "7-year compliance"}
		fin.Namespaces["archive"] = arch

		stg := newNamespace("finance", "staging")
		stg.Description = "Transient ETL staging namespace"
		stg.HardQuota = "1.00 TB"
		stg.HardQuotaBytes = 1 << 40
		fin.Namespaces["staging"] = stg

		s.tenants["finance"] = fin
		return
	}

	// Apply custom seed data.
	if seed.SystemName != "" {
		s.systemName = seed.SystemName
	}
	for _, ts := range seed.Tenants {
		t, ok := s.tenants[ts.Name]
		if !ok {
			t = s.newTenantLocked(ts.Name)
			s.tenants[ts.Name] = t
		}
		if ts.Description != "" {
			t.SystemVisibleDescription = ts.Description
			t.TenantVisibleDescription = ts.Description
		}
		if ts.HardQuota != "" {
			t.HardQuota = ts.HardQuota
			if b, err := ParseQuotaBytes(ts.HardQuota); err == nil {
				t.HardQuotaBytes = b
			}
		}
		if ts.SoftQuota > 0 {
			t.SoftQuota = ts.SoftQuota
		}
		for _, us := range ts.Users {
			enabled := true
			if us.Enabled != nil {
				enabled = *us.Enabled
			}
			roles := us.Roles
			if len(roles) == 0 {
				roles = []string{"ADMINISTRATOR", "MONITOR"}
			}
			t.Users[us.Username] = &UserAccount{
				Username:            us.Username,
				FullName:            us.FullName,
				Description:         us.Description,
				LocalAuthentication: true,
				Enabled:             enabled,
				AllowNamespaceMgmt:  true,
				Roles:               roles,
				PasswordMD5:         MD5Hex(us.Password),
			}
		}
		for _, nss := range ts.Namespaces {
			ns, ok := t.Namespaces[nss.Name]
			if !ok {
				ns = newNamespace(ts.Name, nss.Name)
				t.Namespaces[nss.Name] = ns
			}
			if nss.Description != "" {
				ns.Description = nss.Description
			}
			if nss.HardQuota != "" {
				ns.HardQuota = nss.HardQuota
				if b, err := ParseQuotaBytes(nss.HardQuota); err == nil {
					ns.HardQuotaBytes = b
				}
			}
			if nss.SoftQuota > 0 {
				ns.SoftQuota = nss.SoftQuota
			}
			if nss.HashScheme != "" {
				ns.HashScheme = strings.ToUpper(nss.HashScheme)
			}
			if nss.EnterpriseMode != nil {
				ns.EnterpriseMode = *nss.EnterpriseMode
			}
			if nss.Versioning != nil {
				ns.Versioning.Enabled = *nss.Versioning
			}
			if nss.SearchEnabled != nil {
				ns.Indexing.SearchEnabled = *nss.SearchEnabled
			}
			if nss.DPL > 0 {
				ns.DPL = nss.DPL
			}
			for _, rc := range nss.RetentionClasses {
				ns.RetentionClasses[rc] = &RetentionClass{Name: rc, Value: "A+1y"}
			}
		}
	}
}

func (s *Store) seedObjects(cfg config.Config, seed *config.HCPSeed) {
	if seed == nil {
		return
	}
	for _, os := range seed.Objects {
		tenantName := os.Tenant
		if tenantName == "" {
			tenantName = s.defaultTenant
		}
		nsName := os.Namespace
		if nsName == "" {
			nsName = s.defaultNamespace
		}
		ns, err := s.ResolveNamespace(tenantName, nsName, true)
		if err != nil {
			continue
		}
		ct := os.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		_, _ = s.PutObject(ns, os.Path, strings.NewReader(os.Content), int64(len(os.Content)), PutObjectOptions{
			ContentType: ct,
			Retention:   os.Retention,
			Hold:        os.Hold,
			Owner:       cfg.DefaultHCPUser,
		})
		for ann, val := range os.Metadata {
			_, _ = s.PutCustomMetadata(ns, os.Path, ann, "application/xml", []byte(val))
		}
	}
}

func (s *Store) newTenantLocked(name string) *Tenant {
	return &Tenant{
		Name:                        name,
		CreatedAt:                   time.Now().UTC(),
		HardQuota:                   "100.00 TB",
		HardQuotaBytes:              0,
		SoftQuota:                   85,
		NamespaceQuota:              1000,
		AuthenticationTypes:         []string{"LOCAL", "ACTIVE_DIRECTORY"},
		AdministrationAllowed:       true,
		ComplianceConfigEnabled:     true,
		VersioningConfigEnabled:     true,
		SearchConfigEnabled:         true,
		ReplicationConfigEnabled:    true,
		ServiceRemoteSystemRequests: true,
		MaxNamespacesPerUser:        100,
		NamespaceDefaults: NamespaceDefaults{
			HardQuota:      "1.00 TB",
			SoftQuota:      85,
			HashScheme:     "SHA-256",
			EnterpriseMode: true,
			DPL:            2,
			Versioning:     true,
		},
		Namespaces: make(map[string]*Namespace),
		Users:      make(map[string]*UserAccount),
		Groups:     make(map[string]*GroupAccount),
	}
}

func newNamespace(tenantName, nsName string) *Namespace {
	ns := &Namespace{
		Name:           nsName,
		TenantName:     tenantName,
		CreatedAt:      time.Now().UTC(),
		HardQuota:      "10.00 TB",
		HardQuotaBytes: 0,
		SoftQuota:      85,
		HashScheme:     "SHA-256",
		EnterpriseMode: true,
		DPL:            2,
		OptimizedFor:   "CLOUD",
		ACLsUsage:      "ENFORCED",
		OwnerType:      "LOCAL",
		Versioning: VersioningSettings{
			Enabled:       true,
			Prune:         false,
			PruneDays:     0,
			KeepDeletion:  true,
			UseDeleteMark: true,
		},
		Compliance: ComplianceSettings{
			RetentionDefault:    "0",
			MinimumRetention:    "0",
			ShredDefault:        false,
			CustomMetadataIndex: true,
			DispositionEnabled:  true,
		},
		Indexing: IndexingSettings{
			IndexingEnabled:               true,
			CustomMetadataIndexingEnabled: true,
			SearchEnabled:                 true,
		},
		Permissions: NamespacePermissions{
			BrowseAllowed:           true,
			ReadAllowed:             true,
			WriteAllowed:            true,
			DeleteAllowed:           true,
			PurgeAllowed:            true,
			PrivilegedDeleteAllowed: true,
			SearchAllowed:           true,
			ReadACLAllowed:          true,
			WriteACLAllowed:         true,
		},
		HTTPProtocol: ProtocolHTTPSettings{
			RestEnabled:         true,
			Hs3Enabled:          true,
			HTTPActiveDirectory: true,
			HTTPEnabled:         true,
			HTTPSEnabled:        true,
			RestRequiresAuth:    true,
		},
		RetentionClasses: make(map[string]*RetentionClass),
		dirs:             make(map[string]*DirNode),
	}
	for i := range ns.shards {
		ns.shards[i].objects = make(map[string]*ObjectRecord)
	}
	ns.dirs[""] = &DirNode{
		Path:       "",
		ChangeTime: ns.CreatedAt,
		Children:   make(map[string]ObjectType),
	}
	return ns
}

// SystemName returns the configured HCP system FQDN.
func (s *Store) SystemName() string { return s.systemName }

// DefaultTenant returns the default tenant name.
func (s *Store) DefaultTenant() string { return s.defaultTenant }

// DefaultNamespace returns the default namespace name.
func (s *Store) DefaultNamespace() string { return s.defaultNamespace }

// Reset wipes all state and restores initial seed data.
func (s *Store) Reset(cfg config.Config, seed *config.HCPSeed) {
	s.mu.Lock()
	s.tenants = make(map[string]*Tenant)
	s.seedTopologyLocked(cfg, seed)
	s.mu.Unlock()

	s.opMu.Lock()
	s.opHead = 0
	s.opCount = 0
	s.opMu.Unlock()

	s.seedObjects(cfg, seed)
}

// ResolveNamespace returns the target namespace, optionally auto-creating it if AutoCreateNS is enabled.
func (s *Store) ResolveNamespace(tenantName, nsName string, allowAutoCreate bool) (*Namespace, error) {
	if tenantName == "" {
		tenantName = s.defaultTenant
	}
	if nsName == "" {
		nsName = s.defaultNamespace
	}

	s.mu.RLock()
	t, tok := s.tenants[tenantName]
	if tok {
		t.mu.RLock()
		ns, nok := t.Namespaces[nsName]
		t.mu.RUnlock()
		if nok {
			s.mu.RUnlock()
			return ns, nil
		}
	}
	s.mu.RUnlock()

	if !allowAutoCreate || !s.autoCreateNS {
		if !tok {
			return nil, ErrTenantNotFound
		}
		return nil, ErrNamespaceNotFound
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	t, tok = s.tenants[tenantName]
	if !tok {
		t = s.newTenantLocked(tenantName)
		s.tenants[tenantName] = t
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ns, nok := t.Namespaces[nsName]
	if !nok {
		ns = newNamespace(tenantName, nsName)
		t.Namespaces[nsName] = ns
	}
	return ns, nil
}

// CleanObjectPath normalizes an HCP object path to have no leading or trailing slashes.
func CleanObjectPath(p string) string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ""
	}
	cleaned := path.Clean("/" + p)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

// shardIndex computes a zero-allocation FNV-1a hash of the object path.
func shardIndex(key string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return h & (numObjectShards - 1)
}

func (ns *Namespace) shardFor(cleanPath string) *objectShard {
	return &ns.shards[shardIndex(cleanPath)]
}

func (ns *Namespace) ensureParentDirs(cleanPath string, now time.Time, entryType ObjectType) {
	ns.dirMu.Lock()
	defer ns.dirMu.Unlock()

	// Walk segments from root downwards.
	cur := ""
	start := 0
	for i := 0; i <= len(cleanPath); i++ {
		if i == len(cleanPath) || cleanPath[i] == '/' {
			seg := cleanPath[start:i]
			if seg == "" {
				start = i + 1
				continue
			}
			isLeaf := i == len(cleanPath)
			parentNode := ns.dirs[cur]
			if parentNode == nil {
				parentNode = &DirNode{Path: cur, ChangeTime: now, Children: make(map[string]ObjectType)}
				ns.dirs[cur] = parentNode
			}
			var nextPath string
			if cur == "" {
				nextPath = seg
			} else {
				nextPath = cur + "/" + seg
			}
			if isLeaf {
				parentNode.Children[seg] = entryType
				parentNode.ChangeTime = now
				if entryType == ObjectTypeDirectory {
					if _, exists := ns.dirs[nextPath]; !exists {
						ns.dirs[nextPath] = &DirNode{Path: nextPath, ChangeTime: now, Children: make(map[string]ObjectType)}
					}
				}
			} else {
				parentNode.Children[seg] = ObjectTypeDirectory
				parentNode.ChangeTime = now
				if _, exists := ns.dirs[nextPath]; !exists {
					ns.dirs[nextPath] = &DirNode{Path: nextPath, ChangeTime: now, Children: make(map[string]ObjectType)}
				}
			}
			cur = nextPath
			start = i + 1
		}
	}
}

func (ns *Namespace) removeFromParentDir(cleanPath string, now time.Time) {
	parent := path.Dir(cleanPath)
	if parent == "." || parent == "/" {
		parent = ""
	}
	base := path.Base(cleanPath)
	ns.dirMu.Lock()
	if dn, ok := ns.dirs[parent]; ok {
		delete(dn.Children, base)
		dn.ChangeTime = now
	}
	ns.dirMu.Unlock()
}

// PutObjectOptions holds optional HCP system metadata parameters for PUT /rest/{path}.
type PutObjectOptions struct {
	ContentType string
	Retention   string
	Hold        bool
	Shred       bool
	Index       *bool
	Owner       string
	Domain      string
	ExpectedMD5 string // optional hex MD5 from Content-MD5 header
}

// PutObject ingests an object stream into the namespace, hashing on the fly.
func (s *Store) PutObject(ns *Namespace, rawPath string, body io.Reader, contentLength int64, opts PutObjectOptions) (*ObjectVersion, error) {
	cleanPath := CleanObjectPath(rawPath)
	if cleanPath == "" {
		return nil, fmt.Errorf("empty object path")
	}
	if s.maxObjectBytes > 0 && contentLength > s.maxObjectBytes {
		return nil, ErrObjectTooLarge
	}

	now := time.Now().UTC()

	// Snapshot relevant namespace settings under read lock.
	ns.cfgMu.RLock()
	hashScheme := ns.HashScheme
	versioningEnabled := ns.Versioning.Enabled
	dpl := ns.DPL
	hardQuota := ns.HardQuotaBytes
	defaultRet := ns.Compliance.RetentionDefault
	shredDefault := ns.Compliance.ShredDefault
	indexDefault := ns.Indexing.IndexingEnabled
	classesCopy := make(map[string]*RetentionClass, len(ns.RetentionClasses))
	for k, v := range ns.RetentionClasses {
		classesCopy[k] = v
	}
	ns.cfgMu.RUnlock()

	if hardQuota > 0 && contentLength > 0 && ns.Counters.IngestedVolume.Load()+contentLength > hardQuota {
		return nil, ErrQuotaExceeded
	}

	// Stream and hash body concurrently (primary hash + MD5 ETag).
	primaryHasher, primaryPool := getHasher(hashScheme)
	defer primaryPool.Put(primaryHasher)

	var etagHasher hash.Hash
	var etagPool *sync.Pool
	if strings.EqualFold(hashScheme, "MD5") {
		etagHasher = primaryHasher
	} else {
		etagHasher, etagPool = getHasher("MD5")
		defer etagPool.Put(etagHasher)
	}

	var data []byte
	var totalSize int64
	bufPtr := copyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer copyBufPool.Put(bufPtr)

	if s.discardBody {
		var dst io.Writer = primaryHasher
		if etagHasher != primaryHasher {
			dst = io.MultiWriter(primaryHasher, etagHasher)
		}
		var reader io.Reader = body
		if s.maxObjectBytes > 0 {
			reader = io.LimitReader(body, s.maxObjectBytes+1)
		}
		n, err := io.CopyBuffer(dst, reader, buf)
		if err != nil {
			return nil, err
		}
		if s.maxObjectBytes > 0 && n > s.maxObjectBytes {
			return nil, ErrObjectTooLarge
		}
		totalSize = n
	} else {
		// Pre-allocate exact slice when Content-Length is known for single-allocation ingest!
		if contentLength >= 0 {
			data = make([]byte, contentLength)
			n, err := io.ReadFull(body, data)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, err
			}
			data = data[:n]
			totalSize = int64(n)
			_, _ = primaryHasher.Write(data)
			if etagHasher != primaryHasher {
				_, _ = etagHasher.Write(data)
			}
		} else {
			var chunks []byte
			for {
				n, rerr := body.Read(buf)
				if n > 0 {
					totalSize += int64(n)
					if s.maxObjectBytes > 0 && totalSize > s.maxObjectBytes {
						return nil, ErrObjectTooLarge
					}
					chunks = append(chunks, buf[:n]...)
					_, _ = primaryHasher.Write(buf[:n])
					if etagHasher != primaryHasher {
						_, _ = etagHasher.Write(buf[:n])
					}
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					return nil, rerr
				}
			}
			data = chunks
		}
	}

	if hardQuota > 0 && ns.Counters.IngestedVolume.Load()+totalSize > hardQuota {
		return nil, ErrQuotaExceeded
	}

	// Evaluate retention specification.
	retSpec := opts.Retention
	if retSpec == "" {
		retSpec = defaultRet
	}
	retVal, retClass, err := ParseRetention(retSpec, now, 0, classesCopy)
	if err != nil {
		return nil, err
	}

	idxFlag := indexDefault
	if opts.Index != nil {
		idxFlag = *opts.Index
	}
	shredFlag := opts.Shred || shredDefault
	ct := opts.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}

	verID := s.nextVersionID.Add(1)
	primaryHex := strings.ToUpper(hex.EncodeToString(primaryHasher.Sum(nil)))
	etagHex := hex.EncodeToString(etagHasher.Sum(nil))
	if opts.ExpectedMD5 != "" && !strings.EqualFold(opts.ExpectedMD5, etagHex) {
		return nil, fmt.Errorf("Content-MD5 mismatch: expected %s, got %s", opts.ExpectedMD5, etagHex)
	}

	ver := &ObjectVersion{
		VersionID:       verID,
		Path:            cleanPath,
		Name:            path.Base(cleanPath),
		Size:            totalSize,
		Data:            data,
		Discarded:       s.discardBody,
		ContentType:     ct,
		HashScheme:      hashScheme,
		HashValue:       primaryHex,
		ETag:            etagHex,
		IngestTime:      now,
		ChangeTime:      now,
		Retention:       retVal,
		RetentionClass:  retClass,
		RetentionString: FormatRetentionString(retVal, retClass),
		Hold:            opts.Hold,
		Shred:           shredFlag,
		Index:           idxFlag,
		DPL:             dpl,
		Replicated:      true,
		Owner:           opts.Owner,
		Domain:          opts.Domain,
	}

	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	rec, exists := sh.objects[cleanPath]
	if exists && rec.Current != nil && !rec.Current.Deleted {
		if !versioningEnabled {
			sh.mu.Unlock()
			return nil, ErrObjectExists
		}
	}
	if !exists {
		rec = &ObjectRecord{}
		sh.objects[cleanPath] = rec
	}
	rec.Current = ver
	rec.Versions = append(rec.Versions, ver)
	sh.mu.Unlock()

	ns.ensureParentDirs(cleanPath, now, ObjectTypeObject)

	// Update lock-free counters.
	storageUsed := totalSize * int64(dpl)
	if storageUsed == 0 && totalSize > 0 {
		storageUsed = totalSize
	}
	ns.Counters.ObjectCount.Add(1)
	ns.Counters.IngestedVolume.Add(totalSize)
	ns.Counters.StorageCapacityUsed.Add(storageUsed)
	ns.Counters.BytesIn.Add(totalSize)
	ns.Counters.Writes.Add(1)
	if shredFlag {
		ns.Counters.ShredCount.Add(1)
		ns.Counters.ShredSize.Add(totalSize)
	}

	s.recordOp(OperationEvent{
		Operation:              "CREATED",
		Tenant:                 ns.TenantName,
		Namespace:              ns.Name,
		ObjectPath:             "/" + cleanPath,
		URLName:                "/" + cleanPath,
		UTF8Name:               ver.Name,
		VersionID:              ver.VersionID,
		ChangeTimeMilliseconds: now.UnixMilli(),
		Size:                   ver.Size,
		Hash:                   ver.HashValue,
		HashScheme:             ver.HashScheme,
		Type:                   ObjectTypeObject,
		Hold:                   ver.Hold,
		Shred:                  ver.Shred,
		Retention:              ver.Retention,
		RetentionString:        ver.RetentionString,
		RetentionClass:         ver.RetentionClass,
		IngestTime:             ver.IngestTime.Unix(),
		Owner:                  ver.Owner,
	})

	return ver, nil
}

// CreateDirectory explicitly creates an HCP directory path.
func (s *Store) CreateDirectory(ns *Namespace, rawPath string) (time.Time, error) {
	cleanPath := CleanObjectPath(rawPath)
	now := time.Now().UTC()
	if cleanPath == "" {
		return now, nil
	}
	ns.ensureParentDirs(cleanPath, now, ObjectTypeDirectory)
	return now, nil
}

// GetObject retrieves an object version (latest if versionID==0, or a specific version).
func (s *Store) GetObject(ns *Namespace, rawPath string, versionID uint64, allowDeleted bool) (*ObjectVersion, error) {
	cleanPath := CleanObjectPath(rawPath)
	if cleanPath == "" {
		return nil, ErrObjectNotFound
	}
	sh := ns.shardFor(cleanPath)
	sh.mu.RLock()
	rec, ok := sh.objects[cleanPath]
	if !ok {
		sh.mu.RUnlock()
		return nil, ErrObjectNotFound
	}
	var target *ObjectVersion
	if versionID == 0 {
		target = rec.Current
	} else {
		for i := len(rec.Versions) - 1; i >= 0; i-- {
			if rec.Versions[i].VersionID == versionID {
				target = rec.Versions[i]
				break
			}
		}
	}
	if target == nil || target.Purged || (target.Deleted && !allowDeleted && versionID == 0) {
		sh.mu.RUnlock()
		return nil, ErrObjectNotFound
	}
	// Shallow copy header fields so caller can inspect safely without holding shard lock.
	cp := *target
	if len(target.CustomMetadata) > 0 {
		cp.CustomMetadata = make(map[string]*CustomMetadataEntry, len(target.CustomMetadata))
		for k, v := range target.CustomMetadata {
			entryCopy := *v
			cp.CustomMetadata[k] = &entryCopy
		}
	}
	sh.mu.RUnlock()
	return &cp, nil
}

// ListObjectVersions returns all versions recorded for a given object path.
func (s *Store) ListObjectVersions(ns *Namespace, rawPath string) ([]*ObjectVersion, error) {
	cleanPath := CleanObjectPath(rawPath)
	sh := ns.shardFor(cleanPath)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	rec, ok := sh.objects[cleanPath]
	if !ok || len(rec.Versions) == 0 {
		return nil, ErrObjectNotFound
	}
	out := make([]*ObjectVersion, len(rec.Versions))
	for i, v := range rec.Versions {
		cp := *v
		out[i] = &cp
	}
	return out, nil
}

// IsDirectory reports whether cleanPath is a known directory in ns.
func (s *Store) IsDirectory(ns *Namespace, rawPath string) (bool, time.Time) {
	cleanPath := CleanObjectPath(rawPath)
	ns.dirMu.RLock()
	dn, ok := ns.dirs[cleanPath]
	var ct time.Time
	if ok {
		ct = dn.ChangeTime
	}
	ns.dirMu.RUnlock()
	return ok, ct
}

// DirEntryInfo represents a single entry in an HCP directory listing.
type DirEntryInfo struct {
	Name                   string
	Path                   string
	Type                   ObjectType
	Size                   int64
	HashScheme             string
	Hash                   string
	VersionID              uint64
	Retention              int64
	RetentionString        string
	RetentionClass         string
	Hold                   bool
	Shred                  bool
	Index                  bool
	DPL                    int
	IngestTime             int64
	ChangeTimeMilliseconds int64
	CustomMetadata         bool
	State                  string
}

// ListDirectory returns the direct children of rawPath in O(k) time.
func (s *Store) ListDirectory(ns *Namespace, rawPath string, includeDeleted bool) ([]DirEntryInfo, time.Time, error) {
	cleanPath := CleanObjectPath(rawPath)
	ns.dirMu.RLock()
	dn, ok := ns.dirs[cleanPath]
	if !ok {
		ns.dirMu.RUnlock()
		return nil, time.Time{}, ErrObjectNotFound
	}
	dirChange := dn.ChangeTime
	type childRef struct {
		name string
		typ  ObjectType
	}
	refs := make([]childRef, 0, len(dn.Children))
	for name, typ := range dn.Children {
		refs = append(refs, childRef{name: name, typ: typ})
	}
	ns.dirMu.RUnlock()

	sort.Slice(refs, func(i, j int) bool { return refs[i].name < refs[j].name })

	entries := make([]DirEntryInfo, 0, len(refs))
	for _, ref := range refs {
		childPath := ref.name
		if cleanPath != "" {
			childPath = cleanPath + "/" + ref.name
		}
		if ref.typ == ObjectTypeDirectory {
			_, ct := s.IsDirectory(ns, childPath)
			entries = append(entries, DirEntryInfo{
				Name:                   ref.name,
				Path:                   childPath,
				Type:                   ObjectTypeDirectory,
				ChangeTimeMilliseconds: ct.UnixMilli(),
				State:                  "created",
			})
			continue
		}
		v, err := s.GetObject(ns, childPath, 0, includeDeleted)
		if err != nil {
			continue
		}
		state := "created"
		if v.Deleted {
			state = "deleted"
		}
		entries = append(entries, DirEntryInfo{
			Name:                   ref.name,
			Path:                   childPath,
			Type:                   ObjectTypeObject,
			Size:                   v.Size,
			HashScheme:             v.HashScheme,
			Hash:                   v.HashValue,
			VersionID:              v.VersionID,
			Retention:              v.Retention,
			RetentionString:        v.RetentionString,
			RetentionClass:         v.RetentionClass,
			Hold:                   v.Hold,
			Shred:                  v.Shred,
			Index:                  v.Index,
			DPL:                    v.DPL,
			IngestTime:             v.IngestTime.Unix(),
			ChangeTimeMilliseconds: v.ChangeTime.UnixMilli(),
			CustomMetadata:         len(v.CustomMetadata) > 0,
			State:                  state,
		})
	}
	return entries, dirChange, nil
}

// UpdateSystemMetadataOptions holds mutable HCP system metadata parameters for POST /rest/{path}.
type UpdateSystemMetadataOptions struct {
	Retention *string
	Hold      *bool
	Shred     *bool
	Index     *bool
	Owner     *string
	Domain    *string
}

// UpdateSystemMetadata applies HCP POST /rest/{path} metadata changes with retention/hold validation.
func (s *Store) UpdateSystemMetadata(ns *Namespace, rawPath string, opts UpdateSystemMetadataOptions) (*ObjectVersion, error) {
	cleanPath := CleanObjectPath(rawPath)
	now := time.Now().UTC()

	ns.cfgMu.RLock()
	enterpriseMode := ns.EnterpriseMode
	classesCopy := make(map[string]*RetentionClass, len(ns.RetentionClasses))
	for k, v := range ns.RetentionClasses {
		classesCopy[k] = v
	}
	ns.cfgMu.RUnlock()

	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	rec, ok := sh.objects[cleanPath]
	if !ok || rec.Current == nil || rec.Current.Deleted || rec.Current.Purged {
		return nil, ErrObjectNotFound
	}
	v := rec.Current

	if opts.Retention != nil {
		newRet, newClass, err := ParseRetention(*opts.Retention, now, v.Retention, classesCopy)
		if err != nil {
			return nil, err
		}
		// Enforce HCP retention rule: cannot shorten active retention (unless Enterprise mode allows special transitions;
		// even in Enterprise mode, shortening via standard POST is prohibited unless moving from Initial Unspecified).
		if v.Retention != RetentionInitialUnspecified {
			if v.Retention == RetentionDeletionProhibited && newRet != RetentionDeletionProhibited {
				return nil, fmt.Errorf("cannot shorten Deletion Prohibited retention")
			}
			if v.Retention > 0 && newRet >= 0 && newRet < v.Retention && !enterpriseMode {
				return nil, fmt.Errorf("cannot shorten retention in compliance mode")
			}
			if v.Retention > 0 && newRet >= 0 && newRet < v.Retention {
				return nil, fmt.Errorf("cannot shorten retention period")
			}
		}
		v.Retention = newRet
		v.RetentionClass = newClass
		v.RetentionString = FormatRetentionString(newRet, newClass)
	}
	if opts.Hold != nil {
		v.Hold = *opts.Hold
	}
	if opts.Shred != nil {
		if *opts.Shred && !v.Shred {
			ns.Counters.ShredCount.Add(1)
			ns.Counters.ShredSize.Add(v.Size)
		} else if !*opts.Shred && v.Shred {
			ns.Counters.ShredCount.Add(-1)
			ns.Counters.ShredSize.Add(-v.Size)
		}
		v.Shred = *opts.Shred
	}
	if opts.Index != nil {
		v.Index = *opts.Index
	}
	if opts.Owner != nil {
		v.Owner = *opts.Owner
	}
	if opts.Domain != nil {
		v.Domain = *opts.Domain
	}
	v.ChangeTime = now

	cp := *v
	return &cp, nil
}

// PutCustomMetadata attaches or replaces a named custom metadata annotation on an object.
func (s *Store) PutCustomMetadata(ns *Namespace, rawPath, annotation, contentType string, data []byte) (*ObjectVersion, error) {
	if annotation == "" {
		annotation = "default"
	}
	if contentType == "" {
		contentType = "application/xml"
	}
	cleanPath := CleanObjectPath(rawPath)
	now := time.Now().UTC()

	sum := sha256.Sum256(data)
	hashHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	copied := make([]byte, len(data))
	copy(copied, data)

	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	rec, ok := sh.objects[cleanPath]
	if !ok || rec.Current == nil || rec.Current.Deleted || rec.Current.Purged {
		return nil, ErrObjectNotFound
	}
	v := rec.Current
	if v.CustomMetadata == nil {
		v.CustomMetadata = make(map[string]*CustomMetadataEntry)
	}
	if prev, existed := v.CustomMetadata[annotation]; existed {
		ns.Counters.CustomMetadataSize.Add(int64(len(copied)) - int64(len(prev.Data)))
	} else {
		ns.Counters.CustomMetadataCount.Add(1)
		ns.Counters.CustomMetadataSize.Add(int64(len(copied)))
	}
	v.CustomMetadata[annotation] = &CustomMetadataEntry{
		Name:        annotation,
		ContentType: contentType,
		Data:        copied,
		Hash:        hashHex,
		ChangeTime:  now,
	}
	v.ChangeTime = now
	cp := *v
	return &cp, nil
}

// GetCustomMetadata retrieves a named custom metadata annotation.
func (s *Store) GetCustomMetadata(ns *Namespace, rawPath, annotation string, versionID uint64) (*CustomMetadataEntry, *ObjectVersion, error) {
	if annotation == "" {
		annotation = "default"
	}
	v, err := s.GetObject(ns, rawPath, versionID, false)
	if err != nil {
		return nil, nil, err
	}
	if v.CustomMetadata == nil {
		return nil, nil, ErrMetadataNotFound
	}
	entry, ok := v.CustomMetadata[annotation]
	if !ok {
		return nil, nil, ErrMetadataNotFound
	}
	return entry, v, nil
}

// DeleteCustomMetadata removes a named annotation (or all annotations if annotation=="").
func (s *Store) DeleteCustomMetadata(ns *Namespace, rawPath, annotation string) error {
	cleanPath := CleanObjectPath(rawPath)
	now := time.Now().UTC()
	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	rec, ok := sh.objects[cleanPath]
	if !ok || rec.Current == nil || rec.Current.Deleted {
		return ErrObjectNotFound
	}
	v := rec.Current
	if annotation == "" || annotation == "all" {
		for k, entry := range v.CustomMetadata {
			ns.Counters.CustomMetadataCount.Add(-1)
			ns.Counters.CustomMetadataSize.Add(-int64(len(entry.Data)))
			delete(v.CustomMetadata, k)
		}
		v.ChangeTime = now
		return nil
	}
	entry, exists := v.CustomMetadata[annotation]
	if !exists {
		return ErrMetadataNotFound
	}
	ns.Counters.CustomMetadataCount.Add(-1)
	ns.Counters.CustomMetadataSize.Add(-int64(len(entry.Data)))
	delete(v.CustomMetadata, annotation)
	v.ChangeTime = now
	return nil
}

// PutACL attaches or updates an object's ACL payload.
func (s *Store) PutACL(ns *Namespace, rawPath, contentType string, data []byte) (*ObjectVersion, error) {
	if contentType == "" {
		contentType = "application/xml"
	}
	cleanPath := CleanObjectPath(rawPath)
	now := time.Now().UTC()
	copied := make([]byte, len(data))
	copy(copied, data)

	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	rec, ok := sh.objects[cleanPath]
	if !ok || rec.Current == nil || rec.Current.Deleted {
		return nil, ErrObjectNotFound
	}
	rec.Current.ACL = copied
	rec.Current.ACLContentType = contentType
	rec.Current.ChangeTime = now
	cp := *rec.Current
	return &cp, nil
}

// DeleteACL clears an object's ACL payload.
func (s *Store) DeleteACL(ns *Namespace, rawPath string) error {
	cleanPath := CleanObjectPath(rawPath)
	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	rec, ok := sh.objects[cleanPath]
	if !ok || rec.Current == nil || rec.Current.Deleted {
		return ErrObjectNotFound
	}
	rec.Current.ACL = nil
	rec.Current.ACLContentType = ""
	rec.Current.ChangeTime = time.Now().UTC()
	return nil
}

// DeleteOptions controls HCP object deletion semantics.
type DeleteOptions struct {
	VersionID  uint64
	Purge      bool
	Privileged bool
	Reason     string
	Shred      bool
}

// DeleteObject deletes an object, specific version, or empty directory.
func (s *Store) DeleteObject(ns *Namespace, rawPath string, opts DeleteOptions) error {
	cleanPath := CleanObjectPath(rawPath)
	if cleanPath == "" {
		return ErrObjectNotFound
	}
	now := time.Now().UTC()

	// Check if path is an object first.
	ns.cfgMu.RLock()
	enterpriseMode := ns.EnterpriseMode
	privAllowed := ns.Permissions.PrivilegedDeleteAllowed
	dpl := ns.DPL
	ns.cfgMu.RUnlock()

	sh := ns.shardFor(cleanPath)
	sh.mu.Lock()
	rec, ok := sh.objects[cleanPath]
	if ok && rec.Current != nil {
		var targets []*ObjectVersion
		if opts.Purge {
			targets = rec.Versions
		} else if opts.VersionID > 0 {
			for _, v := range rec.Versions {
				if v.VersionID == opts.VersionID {
					targets = []*ObjectVersion{v}
					break
				}
			}
		} else if !rec.Current.Deleted {
			targets = []*ObjectVersion{rec.Current}
		}

		if len(targets) == 0 {
			sh.mu.Unlock()
			return ErrObjectNotFound
		}

		// Check hold and retention on every targeted version.
		for _, v := range targets {
			if v.Deleted && !opts.Purge {
				continue
			}
			if v.Hold {
				sh.mu.Unlock()
				return ErrOnHold
			}
			if IsUnderRetention(v.Retention, now) {
				if !(opts.Privileged && enterpriseMode && privAllowed && opts.Reason != "") {
					sh.mu.Unlock()
					return ErrUnderRetention
				}
			}
		}

		opName := "DELETED"
		if opts.Purge {
			opName = "PURGED"
		}
		var lastVer *ObjectVersion
		for _, v := range targets {
			if !v.Deleted {
				ns.Counters.ObjectCount.Add(-1)
				ns.Counters.IngestedVolume.Add(-v.Size)
				storageUsed := v.Size * int64(dpl)
				if storageUsed == 0 && v.Size > 0 {
					storageUsed = v.Size
				}
				ns.Counters.StorageCapacityUsed.Add(-storageUsed)
				ns.Counters.Deletes.Add(1)
				if v.Shred || opts.Shred {
					if v.Shred {
						ns.Counters.ShredCount.Add(-1)
						ns.Counters.ShredSize.Add(-v.Size)
					}
				}
				for _, cm := range v.CustomMetadata {
					ns.Counters.CustomMetadataCount.Add(-1)
					ns.Counters.CustomMetadataSize.Add(-int64(len(cm.Data)))
				}
			}
			v.Deleted = true
			v.DeleteTime = now
			v.ChangeTime = now
			if opts.Purge {
				v.Purged = true
				v.Data = nil
				v.CustomMetadata = nil
			}
			lastVer = v
		}

		if opts.Purge {
			delete(sh.objects, cleanPath)
			sh.mu.Unlock()
			ns.removeFromParentDir(cleanPath, now)
		} else {
			// Retain child ref in dir index when KeepDeletion is enabled so ?deleted=true
			// directory listings return deleted entries with state="deleted".
			ns.cfgMu.RLock()
			keepDel := ns.Versioning.KeepDeletion
			ns.cfgMu.RUnlock()
			sh.mu.Unlock()
			if !keepDel {
				ns.removeFromParentDir(cleanPath, now)
			}
		}

		if lastVer != nil {
			s.recordOp(OperationEvent{
				Operation:              opName,
				Tenant:                 ns.TenantName,
				Namespace:              ns.Name,
				ObjectPath:             "/" + cleanPath,
				URLName:                "/" + cleanPath,
				UTF8Name:               lastVer.Name,
				VersionID:              lastVer.VersionID,
				ChangeTimeMilliseconds: now.UnixMilli(),
				Size:                   lastVer.Size,
				Hash:                   lastVer.HashValue,
				HashScheme:             lastVer.HashScheme,
				Type:                   ObjectTypeObject,
				IngestTime:             lastVer.IngestTime.Unix(),
				Owner:                  lastVer.Owner,
			})
		}
		return nil
	}
	sh.mu.Unlock()

	// Otherwise check if it's an empty directory (no active children).
	ns.dirMu.Lock()
	dn, dirOK := ns.dirs[cleanPath]
	if !dirOK {
		ns.dirMu.Unlock()
		return ErrObjectNotFound
	}
	hasActive := false
	for childName, childType := range dn.Children {
		if childType == ObjectTypeDirectory {
			hasActive = true
			break
		}
		childPath := childName
		if cleanPath != "" {
			childPath = cleanPath + "/" + childName
		}
		csh := ns.shardFor(childPath)
		csh.mu.RLock()
		if crec, cok := csh.objects[childPath]; cok && crec.Current != nil && !crec.Current.Deleted && !crec.Current.Purged {
			hasActive = true
		}
		csh.mu.RUnlock()
		if hasActive {
			break
		}
	}
	if hasActive {
		ns.dirMu.Unlock()
		return ErrDirNotEmpty
	}
	delete(ns.dirs, cleanPath)
	parent := path.Dir(cleanPath)
	if parent == "." || parent == "/" {
		parent = ""
	}
	if pnode, pok := ns.dirs[parent]; pok {
		delete(pnode.Children, path.Base(cleanPath))
		pnode.ChangeTime = now
	}
	ns.dirMu.Unlock()
	return nil
}

// CopyObject performs a server-side copy between HCP namespaces/paths.
func (s *Store) CopyObject(srcNS *Namespace, srcPath string, dstNS *Namespace, dstPath string, copyMetadata bool, owner string) (*ObjectVersion, error) {
	srcVer, err := s.GetObject(srcNS, srcPath, 0, false)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if srcVer.Discarded {
		reader = io.LimitReader(zeroReader{}, srcVer.Size)
	} else {
		reader = &bytesSliceReader{b: srcVer.Data}
	}
	ret := fmt.Sprintf("%d", srcVer.Retention)
	idx := srcVer.Index
	dstVer, err := s.PutObject(dstNS, dstPath, reader, srcVer.Size, PutObjectOptions{
		ContentType: srcVer.ContentType,
		Retention:   ret,
		Hold:        srcVer.Hold,
		Shred:       srcVer.Shred,
		Index:       &idx,
		Owner:       owner,
		Domain:      srcVer.Domain,
	})
	if err != nil {
		return nil, err
	}
	if copyMetadata {
		for ann, entry := range srcVer.CustomMetadata {
			_, _ = s.PutCustomMetadata(dstNS, dstPath, ann, entry.ContentType, entry.Data)
		}
		if len(srcVer.ACL) > 0 {
			_, _ = s.PutACL(dstNS, dstPath, srcVer.ACLContentType, srcVer.ACL)
		}
	}
	return dstVer, nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type bytesSliceReader struct {
	b   []byte
	off int
}

func (r *bytesSliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}

func (s *Store) recordOp(ev OperationEvent) {
	s.opMu.Lock()
	s.opRing[s.opHead] = ev
	s.opHead = (s.opHead + 1) % len(s.opRing)
	if s.opCount < len(s.opRing) {
		s.opCount++
	}
	s.opMu.Unlock()
}

// RecentOperations returns recorded operations in chronological order.
func (s *Store) RecentOperations() []OperationEvent {
	s.opMu.RLock()
	defer s.opMu.RUnlock()
	out := make([]OperationEvent, s.opCount)
	start := (s.opHead - s.opCount + len(s.opRing)) % len(s.opRing)
	for i := 0; i < s.opCount; i++ {
		out[i] = s.opRing[(start+i)%len(s.opRing)]
	}
	return out
}

// NamespaceStats returns an atomic point-in-time StatsSnapshot for ns.
func (ns *Namespace) Stats() StatsSnapshot {
	ns.cfgMu.RLock()
	hq := ns.HardQuota
	sq := ns.SoftQuota
	ns.cfgMu.RUnlock()
	return StatsSnapshot{
		ObjectCount:         ns.Counters.ObjectCount.Load(),
		StorageCapacityUsed: ns.Counters.StorageCapacityUsed.Load(),
		IngestedVolume:      ns.Counters.IngestedVolume.Load(),
		CustomMetadataCount: ns.Counters.CustomMetadataCount.Load(),
		CustomMetadataSize:  ns.Counters.CustomMetadataSize.Load(),
		ShredCount:          ns.Counters.ShredCount.Load(),
		ShredSize:           ns.Counters.ShredSize.Load(),
		SoftQuotaPercent:    sq,
		HardQuota:           hq,
		BytesIn:             ns.Counters.BytesIn.Load(),
		BytesOut:            ns.Counters.BytesOut.Load(),
		Reads:               ns.Counters.Reads.Load(),
		Writes:              ns.Counters.Writes.Load(),
		Deletes:             ns.Counters.Deletes.Load(),
	}
}

// TenantStats rolls up stats across all namespaces in tenant t.
func (t *Tenant) Stats() StatsSnapshot {
	t.mu.RLock()
	namespaces := make([]*Namespace, 0, len(t.Namespaces))
	for _, ns := range t.Namespaces {
		namespaces = append(namespaces, ns)
	}
	hq := t.HardQuota
	sq := t.SoftQuota
	t.mu.RUnlock()

	agg := StatsSnapshot{HardQuota: hq, SoftQuotaPercent: sq}
	for _, ns := range namespaces {
		st := ns.Stats()
		agg.ObjectCount += st.ObjectCount
		agg.StorageCapacityUsed += st.StorageCapacityUsed
		agg.IngestedVolume += st.IngestedVolume
		agg.CustomMetadataCount += st.CustomMetadataCount
		agg.CustomMetadataSize += st.CustomMetadataSize
		agg.ShredCount += st.ShredCount
		agg.ShredSize += st.ShredSize
		agg.BytesIn += st.BytesIn
		agg.BytesOut += st.BytesOut
		agg.Reads += st.Reads
		agg.Writes += st.Writes
		agg.Deletes += st.Deletes
	}
	return agg
}

// SystemStats rolls up stats across all tenants in the store.
func (s *Store) SystemStats() StatsSnapshot {
	s.mu.RLock()
	tenants := make([]*Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		tenants = append(tenants, t)
	}
	s.mu.RUnlock()

	var agg StatsSnapshot
	for _, t := range tenants {
		st := t.Stats()
		agg.ObjectCount += st.ObjectCount
		agg.StorageCapacityUsed += st.StorageCapacityUsed
		agg.IngestedVolume += st.IngestedVolume
		agg.CustomMetadataCount += st.CustomMetadataCount
		agg.CustomMetadataSize += st.CustomMetadataSize
		agg.ShredCount += st.ShredCount
		agg.ShredSize += st.ShredSize
		agg.BytesIn += st.BytesIn
		agg.BytesOut += st.BytesOut
		agg.Reads += st.Reads
		agg.Writes += st.Writes
		agg.Deletes += st.Deletes
	}
	return agg
}

// --- MAPI CRUD helpers on Store ---

func (s *Store) ListTenants() []*Tenant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetTenant(name string) (*Tenant, error) {
	s.mu.RLock()
	t, ok := s.tenants[name]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrTenantNotFound
	}
	return t, nil
}

func (s *Store) CreateTenant(name string, initFn func(t *Tenant)) (*Tenant, error) {
	if name == "" {
		return nil, fmt.Errorf("tenant name is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tenants[name]; exists {
		return nil, ErrTenantExists
	}
	t := s.newTenantLocked(name)
	if initFn != nil {
		initFn(t)
	}
	s.tenants[name] = t
	return t, nil
}

func (s *Store) DeleteTenant(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[name]
	if !ok {
		return ErrTenantNotFound
	}
	t.mu.RLock()
	nCount := len(t.Namespaces)
	t.mu.RUnlock()
	if nCount > 0 {
		return ErrTenantNotEmpty
	}
	delete(s.tenants, name)
	return nil
}

func (s *Store) CreateNamespace(tenantName, nsName string, initFn func(ns *Namespace)) (*Namespace, error) {
	t, err := s.GetTenant(tenantName)
	if err != nil {
		return nil, err
	}
	if nsName == "" {
		return nil, fmt.Errorf("namespace name is required")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.Namespaces[nsName]; exists {
		return nil, ErrNamespaceExists
	}
	ns := newNamespace(tenantName, nsName)
	// Inherit tenant defaults.
	ns.HardQuota = t.NamespaceDefaults.HardQuota
	if b, err := ParseQuotaBytes(ns.HardQuota); err == nil {
		ns.HardQuotaBytes = b
	}
	ns.SoftQuota = t.NamespaceDefaults.SoftQuota
	if t.NamespaceDefaults.HashScheme != "" {
		ns.HashScheme = t.NamespaceDefaults.HashScheme
	}
	ns.EnterpriseMode = t.NamespaceDefaults.EnterpriseMode
	if t.NamespaceDefaults.DPL > 0 {
		ns.DPL = t.NamespaceDefaults.DPL
	}
	ns.Versioning.Enabled = t.NamespaceDefaults.Versioning
	if initFn != nil {
		initFn(ns)
	}
	t.Namespaces[nsName] = ns
	return ns, nil
}

func (s *Store) DeleteNamespace(tenantName, nsName string) error {
	t, err := s.GetTenant(tenantName)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ns, ok := t.Namespaces[nsName]
	if !ok {
		return ErrNamespaceNotFound
	}
	if ns.Counters.ObjectCount.Load() > 0 {
		return ErrNamespaceNotEmpty
	}
	delete(t.Namespaces, nsName)
	return nil
}

// IterateActiveObjects calls fn for each non-deleted object in the namespace.
// Used by MQE object queries and HS3 bucket listings.
func (ns *Namespace) IterateActiveObjects(fn func(v *ObjectVersion) bool) {
	for i := range ns.shards {
		sh := &ns.shards[i]
		sh.mu.RLock()
		for _, rec := range sh.objects {
			if rec.Current != nil && !rec.Current.Deleted && !rec.Current.Purged {
				cp := *rec.Current
				if len(rec.Current.CustomMetadata) > 0 {
					cp.CustomMetadata = make(map[string]*CustomMetadataEntry, len(rec.Current.CustomMetadata))
					for k, m := range rec.Current.CustomMetadata {
						mc := *m
						cp.CustomMetadata[k] = &mc
					}
				}
				if !fn(&cp) {
					sh.mu.RUnlock()
					return
				}
			}
		}
		sh.mu.RUnlock()
	}
}
