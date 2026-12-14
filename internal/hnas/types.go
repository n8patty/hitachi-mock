package hnas

import "time"

// ClusterInfo describes top-level HNAS cluster metadata.
type ClusterInfo struct {
	ClusterID       string `json:"clusterId"`
	ClusterName     string `json:"clusterName"`
	Model           string `json:"model"`
	FirmwareVersion string `json:"firmwareVersion"`
	APIVersions     []string `json:"apiVersions"`
	Status          string `json:"status"`
	NodeCount       int    `json:"nodeCount"`
	EVSCount        int    `json:"evsCount"`
	SpanCount       int    `json:"spanCount"`
	FilesystemCount int    `json:"filesystemCount"`
	UptimeSeconds   int64  `json:"uptimeSeconds"`
}

// HardwareSensor represents a PSU, fan, or temperature probe on an HNAS node.
type HardwareSensor struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"` // PSU, FAN, TEMPERATURE
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
}

// ClusterNode represents a physical or virtual node in the HNAS cluster.
type ClusterNode struct {
	NodeID             int              `json:"nodeId"`
	Name               string           `json:"name"`
	Model              string           `json:"model"`
	SerialNumber       string           `json:"serialNumber"`
	FirmwareVersion    string           `json:"firmwareVersion"`
	Status             string           `json:"status"` // ONLINE, DEGRADED, OFFLINE
	IPAddress          string           `json:"ipAddress"`
	IsPrimary          bool             `json:"isPrimary"`
	UptimeSeconds      int64            `json:"uptimeSeconds"`
	CPUUsagePercent    float64          `json:"cpuUsagePercent"`
	MemoryUsagePercent float64          `json:"memoryUsagePercent"`
	Sensors            []HardwareSensor `json:"sensors,omitempty"`
}

// VirtualServer models an HNAS Enterprise Virtual Server (EVS).
type VirtualServer struct {
	VirtualServerID int      `json:"virtualServerId"`
	EvsID           int      `json:"evsId"`
	Name            string   `json:"name"`
	Label           string   `json:"label"`
	Status          string   `json:"status"` // ONLINE, OFFLINE, DISABLED, NOT_CONFIGURED
	NodeID          int      `json:"nodeId"`
	IPAddresses     []string `json:"ipAddresses"`
	SubnetMask      string   `json:"subnetMask,omitempty"`
	Port            string   `json:"port,omitempty"`
	SecurityContext string   `json:"securityContext,omitempty"`
	CreatedAt       string   `json:"createdAt"`
}

// SystemDrive models a backend LUN / System Drive mapped to an HNAS cluster.
type SystemDrive struct {
	SystemDriveID int    `json:"systemDriveId"`
	Name          string `json:"name"`
	Capacity      int64  `json:"capacity"`
	Status        string `json:"status"`      // ONLINE, OFFLINE, FAILED
	AccessState   string `json:"accessState"` // ALLOW_ACCESS, DENY_ACCESS
	SpanID        int    `json:"spanId"`
	StripeSet     int    `json:"stripeSet"`
	Tier          string `json:"tier"`
	WWN           string `json:"wwn"`
}

// Span models an HNAS Storage Pool / Span.
type Span struct {
	SpanID          int    `json:"spanId"`
	Name            string `json:"name"`
	Label           string `json:"label"`
	TotalCapacity   int64  `json:"totalCapacity"`
	UsedCapacity    int64  `json:"usedCapacity"`
	FreeCapacity    int64  `json:"freeCapacity"`
	ChunkSize       int64  `json:"chunkSize"`
	HealthState     string `json:"healthState"` // HEALTHY, DEGRADED, FAILED
	ThinProvisioned bool   `json:"thinProvisioned"`
	StripeSets      int    `json:"stripeSets"`
	SystemDriveIDs  []int  `json:"systemDriveIds"`
	FilesystemCount int    `json:"filesystemCount"`
	CreatedAt       string `json:"createdAt"`
}

// FileSystemTraits captures SiliconFS / WFS feature flags on an HNAS filesystem.
type FileSystemTraits struct {
	ReadOnly        bool `json:"readOnly"`
	SysLocked       bool `json:"sysLocked"`
	WORM            bool `json:"worm"`
	DedupeEnabled   bool `json:"dedupeEnabled"`
	ThinProvisioned bool `json:"thinProvisioned"`
	SnapEnabled     bool `json:"snapEnabled"`
}

// Filesystem models an HNAS WFS-1/WFS-2 filesystem.
type Filesystem struct {
	FilesystemID         int              `json:"filesystemId"`
	Label                string           `json:"label"`
	Name                 string           `json:"name"`
	SpanID               int              `json:"spanId"`
	VirtualServerID      int              `json:"virtualServerId"`
	EvsID                int              `json:"evsId"`
	Status               string           `json:"status"` // Mounted, Unmounted, Formatting
	BlockSize            int              `json:"blockSize"` // 4 or 32 (KiB)
	Capacity             int64            `json:"capacity"`
	UsedCapacity         int64            `json:"usedCapacity"`
	FreeCapacity         int64            `json:"freeCapacity"`
	SnapshotCount        int              `json:"snapshotCount"`
	SnapshotUsedCapacity int64            `json:"snapshotUsedCapacity"`
	FileSystemTraits     FileSystemTraits `json:"fileSystemTraits"`
	Format               string           `json:"format"` // WFS-2
	CreatedAt            string           `json:"createdAt"`
}

// VirtualVolume models an HNAS Virtual Volume (ViVol) inside a filesystem.
type VirtualVolume struct {
	VirtualVolumeID int    `json:"virtualVolumeId"`
	Name            string `json:"name"`
	FilesystemID    int    `json:"filesystemId"`
	FilesystemLabel string `json:"filesystemLabel"`
	VirtualServerID int    `json:"virtualServerId"`
	RootPath        string `json:"rootPath"`
	UsedCapacity    int64  `json:"usedCapacity"`
	FileCount       int64  `json:"fileCount"`
	CreatedAt       string `json:"createdAt"`
}

// Quota models a Virtual Volume, User, or Group quota on an HNAS filesystem.
type Quota struct {
	QuotaID               int    `json:"quotaId"`
	FilesystemID          int    `json:"filesystemId"`
	VirtualVolumeID       int    `json:"virtualVolumeId,omitempty"`
	Type                  string `json:"type"` // VIRTUAL_VOLUME, USER, GROUP
	Target                string `json:"target"`
	UsageLimit            int64  `json:"usageLimit"`
	CurrentUsage          int64  `json:"currentUsage"`
	UsageWarningThreshold int    `json:"usageWarningThreshold"` // percent
	UsageSevereThreshold  int    `json:"usageSevereThreshold"`  // percent
	UsageResetThreshold   int    `json:"usageResetThreshold"`
	FileCountLimit        int64  `json:"fileCountLimit"`
	CurrentFileCount      int64  `json:"currentFileCount"`
	IsHardLimit           bool   `json:"isHardLimit"`
	Status                string `json:"status"` // OK, WARNING, EXCEEDED
	CreatedAt             string `json:"createdAt"`
}

// CIFSAuthentication models a share-level permission entry.
type CIFSAuthentication struct {
	Principal  string `json:"principal"`  // e.g. "DOMAIN\\FinanceGroup" or "Everyone"
	Permission string `json:"permission"` // FULL_CONTROL, CHANGE, READ, DENY
}

// CIFSShare models an HNAS SMB/CIFS share.
type CIFSShare struct {
	ShareID                int                  `json:"shareId"`
	Name                   string               `json:"name"`
	VirtualServerID        int                  `json:"virtualServerId"`
	FilesystemID           int                  `json:"filesystemId"`
	FilesystemLabel        string               `json:"filesystemLabel"`
	Path                   string               `json:"path"`
	Comment                string               `json:"comment,omitempty"`
	CacheOptions           string               `json:"cacheOptions"` // MANUAL, AUTO_DOC, AUTO_PROG, NONE
	AccessBasedEnumeration bool                 `json:"accessBasedEnumeration"`
	EncryptData            bool                 `json:"encryptData"`
	MaxUsers               int                  `json:"maxUsers"`
	CIFSAuthentications    []CIFSAuthentication `json:"cifsAuthentications,omitempty"`
	CreatedAt              string               `json:"createdAt"`
}

// NFSExport models an HNAS NFS export.
type NFSExport struct {
	ExportID            int      `json:"exportId"`
	Name                string   `json:"name"`
	VirtualServerID     int      `json:"virtualServerId"`
	FilesystemID        int      `json:"filesystemId"`
	FilesystemLabel     string   `json:"filesystemLabel"`
	ExportPath          string   `json:"exportPath"`
	FileSystemPath      string   `json:"fileSystemPath"`
	AccessConfiguration []string `json:"accessConfiguration"` // e.g. ["10.0.0.0/24(rw,no_root_squash)"]
	SnapshotOption      string   `json:"snapshotOption"`      // HIDE_AND_DISABLE, SHOW_AND_ALLOW, HIDE_AND_ALLOW
	ReadOnly            bool     `json:"readOnly"`
	RootSquash          bool     `json:"rootSquash"`
	CreatedAt           string   `json:"createdAt"`
}

// Snapshot models a point-in-time snapshot on an HNAS filesystem.
type Snapshot struct {
	SnapshotID      int    `json:"snapshotId"`
	Name            string `json:"name"`
	FilesystemID    int    `json:"filesystemId"`
	FilesystemLabel string `json:"filesystemLabel"`
	RuleName        string `json:"ruleName,omitempty"`
	State           string `json:"state"` // ACTIVE, DELETING, REVERTING
	ReadOnly        bool   `json:"readOnly"`
	UsedCapacity    int64  `json:"usedCapacity"`
	CreatedAt       string `json:"createdAt"`
	CreatedUnix     int64  `json:"-"`
	AgeSeconds      int64  `json:"ageSeconds"`
}

// Job models an asynchronous HNAS operation job.
type Job struct {
	JobID           string `json:"jobId"`
	Operation       string `json:"operation"`
	ResourceType    string `json:"resourceType"`
	ResourceID      string `json:"resourceId"`
	Status          string `json:"status"` // RUNNING, COMPLETED, FAILED
	ProgressPercent int    `json:"progressPercent"`
	Message         string `json:"message,omitempty"`
	StartedAt       string `json:"startedAt"`
	CompletedAt     string `json:"completedAt,omitempty"`
}

// Event models a cluster event log entry.
type Event struct {
	EventID   int    `json:"eventId"`
	Severity  string `json:"severity"` // INFO, WARNING, SEVERE
	Category  string `json:"category"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// APIKey models an HNAS REST API key.
type APIKey struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Key       string `json:"key,omitempty"`
	Role      string `json:"role"` // SUPERVISOR, ADMINISTRATOR, MONITOR
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"createdAt"`
}

// SessionToken tracks an active HNAS auth session.
type SessionToken struct {
	Token     string
	Username  string
	Role      string
	ExpiresAt time.Time
}

// PerformanceMetrics provides simulated cluster-wide IOPS & throughput telemetry.
type PerformanceMetrics struct {
	Timestamp     string  `json:"timestamp"`
	ReadIOPS      int64   `json:"readIops"`
	WriteIOPS     int64   `json:"writeIops"`
	TotalIOPS     int64   `json:"totalIops"`
	ReadBytesSec  int64   `json:"readBytesPerSec"`
	WriteBytesSec int64   `json:"writeBytesPerSec"`
	AvgLatencyMs  float64 `json:"avgLatencyMs"`
	ActiveClients int     `json:"activeClients"`
}
