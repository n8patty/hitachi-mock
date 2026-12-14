package hcp

import (
	"sync"
	"sync/atomic"
	"time"
)

const numObjectShards = 64

// ObjectType distinguishes HCP objects from directories.
type ObjectType string

const (
	ObjectTypeObject    ObjectType = "object"
	ObjectTypeDirectory ObjectType = "directory"
)

// CustomMetadataEntry holds a named custom metadata annotation attached to an object.
type CustomMetadataEntry struct {
	Name        string
	ContentType string
	Data        []byte
	Hash        string
	ChangeTime  time.Time
}

// ObjectVersion stores a single version of an HCP object.
type ObjectVersion struct {
	VersionID       uint64
	Path            string
	Name            string
	Size            int64
	Data            []byte // nil when discardBody=true
	Discarded       bool
	ContentType     string
	HashScheme      string
	HashValue       string // uppercase hex
	ETag            string // MD5 hex
	IngestTime      time.Time
	ChangeTime      time.Time
	Retention       int64  // unix seconds, 0=Deletion Allowed, -1=Deletion Prohibited, -2=Initial Unspecified
	RetentionClass  string
	RetentionString string
	Hold            bool
	Shred           bool
	Index           bool
	DPL             int
	Replicated      bool
	Owner           string
	Domain          string
	Deleted         bool
	Purged          bool
	DeleteTime      time.Time
	CustomMetadata  map[string]*CustomMetadataEntry
	ACL             []byte
	ACLContentType  string
}

// ObjectRecord holds the current version and historical versions for an object path.
type ObjectRecord struct {
	Current  *ObjectVersion
	Versions []*ObjectVersion // chronological oldest -> newest (last element == Current when active)
}

type objectShard struct {
	mu      sync.RWMutex
	objects map[string]*ObjectRecord
}

// DirNode tracks direct children of a directory path for O(k) listings.
type DirNode struct {
	Path       string
	ChangeTime time.Time
	Children   map[string]ObjectType // child basename -> object or directory
}

// NamespaceCounters uses lock-free atomics for hot-path telemetry and MAPI statistics.
type NamespaceCounters struct {
	ObjectCount         atomic.Int64
	IngestedVolume      atomic.Int64
	StorageCapacityUsed atomic.Int64
	CustomMetadataCount atomic.Int64
	CustomMetadataSize  atomic.Int64
	ShredCount          atomic.Int64
	ShredSize           atomic.Int64
	BytesIn             atomic.Int64
	BytesOut            atomic.Int64
	Reads               atomic.Int64
	Writes              atomic.Int64
	Deletes             atomic.Int64
}

// RetentionClass defines a named retention policy on a namespace.
type RetentionClass struct {
	Name        string `json:"name" xml:"name"`
	Value       string `json:"value" xml:"value"` // e.g. "A+7y", "A+30d", "0", "-1"
	Description string `json:"description,omitempty" xml:"description,omitempty"`
	AutoDelete  bool   `json:"autoDelete" xml:"autoDelete"`
}

// VersioningSettings configures namespace versioning behavior.
type VersioningSettings struct {
	Enabled       bool `json:"enabled" xml:"enabled"`
	Prune         bool `json:"prune" xml:"prune"`
	PruneDays     int  `json:"pruneDays" xml:"pruneDays"`
	KeepDeletion  bool `json:"keepDeletionRecords" xml:"keepDeletionRecords"`
	UseDeleteMark bool `json:"useDeleteMarkers" xml:"useDeleteMarkers"`
}

// ComplianceSettings configures namespace retention & WORM behavior.
type ComplianceSettings struct {
	RetentionDefault    string `json:"retentionDefault" xml:"retentionDefault"`
	MinimumRetention    string `json:"minimumRetentionAfterInitialUnspecified" xml:"minimumRetentionAfterInitialUnspecified"`
	ShredDefault        bool   `json:"shredDefault" xml:"shredDefault"`
	CustomMetadataIndex bool   `json:"customMetadataChanges" xml:"customMetadataChanges"`
	DispositionEnabled  bool   `json:"dispositionEnabled" xml:"dispositionEnabled"`
}

// IndexingSettings configures MQE indexing behavior.
type IndexingSettings struct {
	IndexingEnabled               bool `json:"indexingEnabled" xml:"indexingEnabled"`
	CustomMetadataIndexingEnabled bool `json:"customMetadataIndexingEnabled" xml:"customMetadataIndexingEnabled"`
	SearchEnabled                 bool `json:"searchEnabled" xml:"searchEnabled"`
}

// NamespacePermissions configures default namespace access permissions.
type NamespacePermissions struct {
	BrowseAllowed           bool `json:"browseAllowed" xml:"browseAllowed"`
	ReadAllowed             bool `json:"readAllowed" xml:"readAllowed"`
	WriteAllowed            bool `json:"writeAllowed" xml:"writeAllowed"`
	DeleteAllowed           bool `json:"deleteAllowed" xml:"deleteAllowed"`
	PurgeAllowed            bool `json:"purgeAllowed" xml:"purgeAllowed"`
	PrivilegedDeleteAllowed bool `json:"privilegedDeleteAllowed" xml:"privilegedDeleteAllowed"`
	SearchAllowed           bool `json:"searchAllowed" xml:"searchAllowed"`
	ReadACLAllowed          bool `json:"readAclAllowed" xml:"readAclAllowed"`
	WriteACLAllowed         bool `json:"writeAclAllowed" xml:"writeAclAllowed"`
}

// ProtocolHTTPSettings models HCP HTTP/REST/HS3 protocol settings.
type ProtocolHTTPSettings struct {
	RestEnabled         bool `json:"restEnabled" xml:"restEnabled"`
	Hs3Enabled          bool `json:"hs3Enabled" xml:"hs3Enabled"`
	HTTPActiveDirectory bool `json:"httpActiveDirectorySSOEnabled" xml:"httpActiveDirectorySSOEnabled"`
	HTTPEnabled         bool `json:"httpEnabled" xml:"httpEnabled"`
	HTTPSEnabled        bool `json:"httpsEnabled" xml:"httpsEnabled"`
	RestRequiresAuth    bool `json:"restRequiresAuthentication" xml:"restRequiresAuthentication"`
}

// Namespace represents an HCP Classic namespace inside a tenant.
type Namespace struct {
	Name       string
	TenantName string
	CreatedAt  time.Time

	cfgMu              sync.RWMutex
	Description        string
	HardQuota          string // e.g. "100.00 GB" or "None"
	HardQuotaBytes     int64  // 0 = unlimited
	SoftQuota          int    // percentage 0..100
	HashScheme         string // SHA-256, MD5, SHA-1, SHA-384, SHA-512
	EnterpriseMode     bool
	DPL                int
	OptimizedFor       string
	ACLsUsage          string
	OwnerType          string
	Tags               []string
	Versioning         VersioningSettings
	Compliance         ComplianceSettings
	Indexing           IndexingSettings
	Permissions        NamespacePermissions
	HTTPProtocol       ProtocolHTTPSettings
	RetentionClasses   map[string]*RetentionClass

	shards [numObjectShards]objectShard

	dirMu sync.RWMutex
	dirs  map[string]*DirNode

	Counters NamespaceCounters
}

// UserAccount represents an HCP tenant local user account.
type UserAccount struct {
	Username              string              `json:"username" xml:"username"`
	FullName              string              `json:"fullName,omitempty" xml:"fullName,omitempty"`
	Description           string              `json:"description,omitempty" xml:"description,omitempty"`
	LocalAuthentication   bool                `json:"localAuthentication" xml:"localAuthentication"`
	Enabled               bool                `json:"enabled" xml:"enabled"`
	ForcePasswordChange   bool                `json:"forcePasswordChange" xml:"forcePasswordChange"`
	AllowNamespaceMgmt    bool                `json:"allowNamespaceManagement" xml:"allowNamespaceManagement"`
	Roles                 []string            `json:"roles" xml:"roles>role"`
	PasswordMD5           string              `json:"-" xml:"-"`
	DataAccessPermissions map[string][]string `json:"-" xml:"-"` // namespace -> permissions
}

// GroupAccount represents an HCP tenant group account.
type GroupAccount struct {
	Groupname             string              `json:"groupname" xml:"groupname"`
	ExternalGroupID       string              `json:"externalGroupID,omitempty" xml:"externalGroupID,omitempty"`
	Roles                 []string            `json:"roles" xml:"roles>role"`
	AllowNamespaceMgmt    bool                `json:"allowNamespaceManagement" xml:"allowNamespaceManagement"`
	DataAccessPermissions map[string][]string `json:"-" xml:"-"`
}

// Tenant represents an HCP Classic tenant.
type Tenant struct {
	Name      string
	CreatedAt time.Time

	mu                           sync.RWMutex
	SystemVisibleDescription     string
	TenantVisibleDescription     string
	HardQuota                    string
	HardQuotaBytes               int64
	SoftQuota                    int
	NamespaceQuota               int
	AuthenticationTypes          []string
	Tags                         []string
	AdministrationAllowed        bool
	ComplianceConfigEnabled      bool
	VersioningConfigEnabled      bool
	SearchConfigEnabled          bool
	ReplicationConfigEnabled     bool
	ServiceRemoteSystemRequests  bool
	MaxNamespacesPerUser         int
	NamespaceDefaults            NamespaceDefaults

	Namespaces map[string]*Namespace
	Users      map[string]*UserAccount
	Groups     map[string]*GroupAccount
}

// NamespaceDefaults holds tenant-level default settings for new namespaces.
type NamespaceDefaults struct {
	HardQuota      string `json:"hardQuota" xml:"hardQuota"`
	SoftQuota      int    `json:"softQuota" xml:"softQuota"`
	HashScheme     string `json:"hashScheme" xml:"hashScheme"`
	EnterpriseMode bool   `json:"enterpriseMode" xml:"enterpriseMode"`
	DPL            int    `json:"dpl" xml:"dpl"`
	Versioning     bool   `json:"versioningEnabled" xml:"versioningEnabled"`
}

// OperationEvent records object lifecycle operations for MQE operation queries.
type OperationEvent struct {
	Operation              string
	Tenant                 string
	Namespace              string
	ObjectPath             string
	URLName                string
	UTF8Name               string
	VersionID              uint64
	ChangeTimeMilliseconds int64
	Size                   int64
	Hash                   string
	HashScheme             string
	Type                   ObjectType
	Hold                   bool
	Shred                  bool
	Retention              int64
	RetentionString        string
	RetentionClass         string
	IngestTime             int64
	CustomMetadata         bool
	Owner                  string
}

// StatsSnapshot is a point-in-time snapshot of HCP namespace/tenant/system metrics.
type StatsSnapshot struct {
	ObjectCount         int64  `json:"objectCount" xml:"objectCount"`
	StorageCapacityUsed int64  `json:"storageCapacityUsed" xml:"storageCapacityUsed"`
	IngestedVolume      int64  `json:"ingestedVolume" xml:"ingestedVolume"`
	CustomMetadataCount int64  `json:"customMetadataCount" xml:"customMetadataCount"`
	CustomMetadataSize  int64  `json:"customMetadataSize" xml:"customMetadataSize"`
	ShredCount          int64  `json:"shredCount" xml:"shredCount"`
	ShredSize           int64  `json:"shredSize" xml:"shredSize"`
	SoftQuotaPercent    int    `json:"softQuotaPercent,omitempty" xml:"softQuotaPercent,omitempty"`
	HardQuota           string `json:"hardQuota,omitempty" xml:"hardQuota,omitempty"`
	BytesIn             int64  `json:"bytesIn,omitempty" xml:"bytesIn,omitempty"`
	BytesOut            int64  `json:"bytesOut,omitempty" xml:"bytesOut,omitempty"`
	Reads               int64  `json:"reads,omitempty" xml:"reads,omitempty"`
	Writes              int64  `json:"writes,omitempty" xml:"writes,omitempty"`
	Deletes             int64  `json:"deletes,omitempty" xml:"deletes,omitempty"`
}
