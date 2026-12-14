package hnas

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hitachi-mock/internal/config"
)

var (
	ErrNotFound  = errors.New("resource not found")
	ErrConflict  = errors.New("resource conflict")
	ErrBadInput  = errors.New("invalid request parameter")
	ErrNoSpace   = errors.New("insufficient free capacity on storage span")
	ErrMounted   = errors.New("filesystem must be unmounted before deletion")
	ErrInUse     = errors.New("resource is currently in use")
)

const (
	giB int64 = 1 << 30
	tiB int64 = 1 << 40
)

// Store is the thread-safe in-memory HNAS platform state engine.
type Store struct {
	mu           sync.RWMutex
	startedAt    time.Time
	clusterName  string
	clusterID    string
	model        string
	firmwareVer  string
	authMode     config.AuthMode
	defaultUser  string
	defaultPass  string
	defaultKey   string

	nodes           map[int]*ClusterNode
	virtualServers  map[int]*VirtualServer
	systemDrives    map[int]*SystemDrive
	spans           map[int]*Span
	filesystems     map[int]*Filesystem
	virtualVolumes  map[int]*VirtualVolume
	quotas          map[int]*Quota
	cifsShares      map[int]*CIFSShare
	nfsExports      map[int]*NFSExport
	snapshots       map[int]*Snapshot
	jobs            map[string]*Job
	events          []Event
	apiKeys         map[string]*APIKey
	apiKeysBySecret map[string]*APIKey
	sessions        map[string]SessionToken

	nextEVSID   int
	nextSpanID  int
	nextFSID    int
	nextViVolID int
	nextQuotaID int
	nextShareID int
	nextExpID   int
	nextSnapID  int
	nextJobSeq  int
	nextEventID int
	nextKeySeq  int
}

// NewStore builds and seeds a realistic HNAS 5300 dual-node cluster.
func NewStore(cfg config.Config, seed *config.HNASSeed) *Store {
	s := &Store{
		startedAt:   time.Now().UTC(),
		clusterName: "hnas-mock-cluster",
		clusterID:   "HNAS-5300-MOCK-001",
		model:       "Hitachi NAS Platform 5300",
		firmwareVer: "14.8.7810.02",
		authMode:    cfg.AuthMode,
		defaultUser: cfg.DefaultHNASUser,
		defaultPass: cfg.DefaultHNASPass,
		defaultKey:  cfg.DefaultHNASAPIKey,
	}
	s.seedDefaults(seed)
	return s
}

// Reset wipes all HNAS state and re-seeds the default topology.
func (s *Store) Reset(seed *config.HNASSeed) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seedDefaults(seed)
}

func (s *Store) seedDefaults(seed *config.HNASSeed) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	s.nodes = make(map[int]*ClusterNode)
	s.virtualServers = make(map[int]*VirtualServer)
	s.systemDrives = make(map[int]*SystemDrive)
	s.spans = make(map[int]*Span)
	s.filesystems = make(map[int]*Filesystem)
	s.virtualVolumes = make(map[int]*VirtualVolume)
	s.quotas = make(map[int]*Quota)
	s.cifsShares = make(map[int]*CIFSShare)
	s.nfsExports = make(map[int]*NFSExport)
	s.snapshots = make(map[int]*Snapshot)
	s.jobs = make(map[string]*Job)
	s.events = nil
	s.apiKeys = make(map[string]*APIKey)
	s.apiKeysBySecret = make(map[string]*APIKey)
	s.sessions = make(map[string]SessionToken)

	if seed != nil && seed.ClusterName != "" {
		s.clusterName = seed.ClusterName
	}

	// API Keys
	defKey := &APIKey{
		ID:        "key-1",
		Name:      "default-mock-key",
		Key:       s.defaultKey,
		Role:      "SUPERVISOR",
		Enabled:   true,
		CreatedAt: nowStr,
	}
	s.apiKeys[defKey.ID] = defKey
	s.apiKeysBySecret[defKey.Key] = defKey
	s.nextKeySeq = 1
	if seed != nil {
		for _, k := range seed.APIKeys {
			s.nextKeySeq++
			role := k.Role
			if role == "" {
				role = "SUPERVISOR"
			}
			ak := &APIKey{
				ID:        fmt.Sprintf("key-%d", s.nextKeySeq),
				Name:      k.Name,
				Key:       k.Key,
				Role:      role,
				Enabled:   true,
				CreatedAt: nowStr,
			}
			s.apiKeys[ak.ID] = ak
			s.apiKeysBySecret[ak.Key] = ak
		}
	}

	// 2 Cluster Nodes
	s.nodes[1] = &ClusterNode{
		NodeID:             1,
		Name:               "hnas-node-01",
		Model:              s.model,
		SerialNumber:       "HV-5300-000101",
		FirmwareVersion:    s.firmwareVer,
		Status:             "ONLINE",
		IPAddress:          "192.168.100.11",
		IsPrimary:          true,
		UptimeSeconds:      864000,
		CPUUsagePercent:    14.5,
		MemoryUsagePercent: 38.2,
		Sensors: []HardwareSensor{
			{ID: "psu-1", Name: "PSU 1", Type: "PSU", Status: "OK"},
			{ID: "psu-2", Name: "PSU 2", Type: "PSU", Status: "OK"},
			{ID: "fan-1", Name: "Chassis Fan 1", Type: "FAN", Status: "OK", Value: "4200 RPM"},
			{ID: "temp-1", Name: "Board Inlet", Type: "TEMPERATURE", Status: "OK", Value: "27 C"},
		},
	}
	s.nodes[2] = &ClusterNode{
		NodeID:             2,
		Name:               "hnas-node-02",
		Model:              s.model,
		SerialNumber:       "HV-5300-000102",
		FirmwareVersion:    s.firmwareVer,
		Status:             "ONLINE",
		IPAddress:          "192.168.100.12",
		IsPrimary:          false,
		UptimeSeconds:      863940,
		CPUUsagePercent:    11.2,
		MemoryUsagePercent: 34.7,
		Sensors: []HardwareSensor{
			{ID: "psu-1", Name: "PSU 1", Type: "PSU", Status: "OK"},
			{ID: "psu-2", Name: "PSU 2", Type: "PSU", Status: "OK"},
			{ID: "fan-1", Name: "Chassis Fan 1", Type: "FAN", Status: "OK", Value: "4150 RPM"},
			{ID: "temp-1", Name: "Board Inlet", Type: "TEMPERATURE", Status: "OK", Value: "26 C"},
		},
	}

	// 2 Enterprise Virtual Servers (EVS)
	s.virtualServers[1] = &VirtualServer{
		VirtualServerID: 1,
		EvsID:           1,
		Name:            "evs-prod-01",
		Label:           "evs-prod-01",
		Status:          "ONLINE",
		NodeID:          1,
		IPAddresses:     []string{"192.168.100.51", "192.168.100.52"},
		SubnetMask:      "255.255.255.0",
		Port:            "ag1",
		SecurityContext: "GLOBAL",
		CreatedAt:       nowStr,
	}
	s.virtualServers[2] = &VirtualServer{
		VirtualServerID: 2,
		EvsID:           2,
		Name:            "evs-apps-02",
		Label:           "evs-apps-02",
		Status:          "ONLINE",
		NodeID:          2,
		IPAddresses:     []string{"192.168.100.61"},
		SubnetMask:      "255.255.255.0",
		Port:            "ag1",
		SecurityContext: "GLOBAL",
		CreatedAt:       nowStr,
	}
	s.nextEVSID = 2

	// 4 System Drives
	s.systemDrives[0] = &SystemDrive{SystemDriveID: 0, Name: "sd-00", Capacity: 10 * tiB, Status: "ONLINE", AccessState: "ALLOW_ACCESS", SpanID: 101, StripeSet: 0, Tier: "TIER1_SSD", WWN: "60060E80070001000030000100000000"}
	s.systemDrives[1] = &SystemDrive{SystemDriveID: 1, Name: "sd-01", Capacity: 10 * tiB, Status: "ONLINE", AccessState: "ALLOW_ACCESS", SpanID: 101, StripeSet: 0, Tier: "TIER1_SSD", WWN: "60060E80070001000030000100000001"}
	s.systemDrives[2] = &SystemDrive{SystemDriveID: 2, Name: "sd-02", Capacity: 25 * tiB, Status: "ONLINE", AccessState: "ALLOW_ACCESS", SpanID: 102, StripeSet: 0, Tier: "TIER2_SAS", WWN: "60060E80070001000030000100000002"}
	s.systemDrives[3] = &SystemDrive{SystemDriveID: 3, Name: "sd-03", Capacity: 25 * tiB, Status: "ONLINE", AccessState: "ALLOW_ACCESS", SpanID: 102, StripeSet: 0, Tier: "TIER2_SAS", WWN: "60060E80070001000030000100000003"}

	// 2 Storage Spans
	s.spans[101] = &Span{
		SpanID:          101,
		Name:            "span_tier1_ssd",
		Label:           "span_tier1_ssd",
		TotalCapacity:   20 * tiB,
		UsedCapacity:    6 * tiB,
		FreeCapacity:    14 * tiB,
		ChunkSize:       4 << 20,
		HealthState:     "HEALTHY",
		ThinProvisioned: true,
		StripeSets:      1,
		SystemDriveIDs:  []int{0, 1},
		FilesystemCount: 2,
		CreatedAt:       nowStr,
	}
	s.spans[102] = &Span{
		SpanID:          102,
		Name:            "span_tier2_sas",
		Label:           "span_tier2_sas",
		TotalCapacity:   50 * tiB,
		UsedCapacity:    10 * tiB,
		FreeCapacity:    40 * tiB,
		ChunkSize:       4 << 20,
		HealthState:     "HEALTHY",
		ThinProvisioned: false,
		StripeSets:      1,
		SystemDriveIDs:  []int{2, 3},
		FilesystemCount: 1,
		CreatedAt:       nowStr,
	}
	s.nextSpanID = 102

	// 3 Filesystems
	s.filesystems[1001] = &Filesystem{
		FilesystemID:         1001,
		Label:                "fs_finance_data",
		Name:                 "fs_finance_data",
		SpanID:               101,
		VirtualServerID:      1,
		EvsID:                1,
		Status:               "Mounted",
		BlockSize:            4,
		Capacity:             4 * tiB,
		UsedCapacity:         1500 * giB,
		FreeCapacity:         (4 * tiB) - (1500 * giB),
		SnapshotCount:        2,
		SnapshotUsedCapacity: 80 * giB,
		Format:               "WFS-2",
		FileSystemTraits: FileSystemTraits{
			DedupeEnabled:   true,
			ThinProvisioned: true,
			SnapEnabled:     true,
		},
		CreatedAt: nowStr,
	}
	s.filesystems[1002] = &Filesystem{
		FilesystemID:    1002,
		Label:           "fs_home_dirs",
		Name:            "fs_home_dirs",
		SpanID:          101,
		VirtualServerID: 1,
		EvsID:           1,
		Status:          "Mounted",
		BlockSize:       4,
		Capacity:        2 * tiB,
		UsedCapacity:    600 * giB,
		FreeCapacity:    (2 * tiB) - (600 * giB),
		Format:          "WFS-2",
		FileSystemTraits: FileSystemTraits{
			ThinProvisioned: true,
			SnapEnabled:     true,
		},
		CreatedAt: nowStr,
	}
	s.filesystems[1003] = &Filesystem{
		FilesystemID:    1003,
		Label:           "fs_app_logs",
		Name:            "fs_app_logs",
		SpanID:          102,
		VirtualServerID: 2,
		EvsID:           2,
		Status:          "Mounted",
		BlockSize:       32,
		Capacity:        10 * tiB,
		UsedCapacity:    3 * tiB,
		FreeCapacity:    7 * tiB,
		Format:          "WFS-2",
		FileSystemTraits: FileSystemTraits{
			DedupeEnabled: true,
			SnapEnabled:   true,
		},
		CreatedAt: nowStr,
	}
	s.nextFSID = 1003

	// Virtual Volumes
	s.virtualVolumes[1] = &VirtualVolume{
		VirtualVolumeID: 1,
		Name:            "vvol_accounting",
		FilesystemID:    1001,
		FilesystemLabel: "fs_finance_data",
		VirtualServerID: 1,
		RootPath:        "/accounting",
		UsedCapacity:    420 * giB,
		FileCount:       184500,
		CreatedAt:       nowStr,
	}
	s.virtualVolumes[2] = &VirtualVolume{
		VirtualVolumeID: 2,
		Name:            "vvol_engineering",
		FilesystemID:    1002,
		FilesystemLabel: "fs_home_dirs",
		VirtualServerID: 1,
		RootPath:        "/engineering",
		UsedCapacity:    310 * giB,
		FileCount:       92310,
		CreatedAt:       nowStr,
	}
	s.nextViVolID = 2

	// Quotas
	s.quotas[1] = &Quota{
		QuotaID:               1,
		FilesystemID:          1001,
		VirtualVolumeID:       1,
		Type:                  "VIRTUAL_VOLUME",
		Target:                "vvol_accounting",
		UsageLimit:            1 * tiB,
		CurrentUsage:          420 * giB,
		UsageWarningThreshold: 80,
		UsageSevereThreshold:  90,
		UsageResetThreshold:   75,
		FileCountLimit:        5000000,
		CurrentFileCount:      184500,
		IsHardLimit:           true,
		Status:                "OK",
		CreatedAt:             nowStr,
	}
	s.nextQuotaID = 1

	// CIFS Shares
	s.cifsShares[1] = &CIFSShare{
		ShareID:                1,
		Name:                   "finance$",
		VirtualServerID:        1,
		FilesystemID:           1001,
		FilesystemLabel:        "fs_finance_data",
		Path:                   "/accounting",
		Comment:                "Finance department share",
		CacheOptions:           "MANUAL",
		AccessBasedEnumeration: true,
		EncryptData:            true,
		MaxUsers:               0,
		CIFSAuthentications: []CIFSAuthentication{
			{Principal: "CORP\\FinanceAdmins", Permission: "FULL_CONTROL"},
			{Principal: "CORP\\FinanceUsers", Permission: "CHANGE"},
		},
		CreatedAt: nowStr,
	}
	s.cifsShares[2] = &CIFSShare{
		ShareID:                2,
		Name:                   "homes",
		VirtualServerID:        1,
		FilesystemID:           1002,
		FilesystemLabel:        "fs_home_dirs",
		Path:                   "/",
		Comment:                "User home directories",
		CacheOptions:           "AUTO_DOC",
		AccessBasedEnumeration: true,
		CIFSAuthentications: []CIFSAuthentication{
			{Principal: "Everyone", Permission: "CHANGE"},
		},
		CreatedAt: nowStr,
	}
	s.nextShareID = 2

	// NFS Exports
	s.nfsExports[1] = &NFSExport{
		ExportID:            1,
		Name:                "export_app_logs",
		VirtualServerID:     2,
		FilesystemID:        1003,
		FilesystemLabel:     "fs_app_logs",
		ExportPath:          "/exports/app_logs",
		FileSystemPath:      "/",
		AccessConfiguration: []string{"10.10.0.0/16(rw,no_root_squash)"},
		SnapshotOption:      "SHOW_AND_ALLOW",
		ReadOnly:            false,
		RootSquash:          false,
		CreatedAt:           nowStr,
	}
	s.nfsExports[2] = &NFSExport{
		ExportID:            2,
		Name:                "export_finance_ro",
		VirtualServerID:     1,
		FilesystemID:        1001,
		FilesystemLabel:     "fs_finance_data",
		ExportPath:          "/exports/finance",
		FileSystemPath:      "/accounting",
		AccessConfiguration: []string{"10.20.0.0/24(ro,root_squash)"},
		SnapshotOption:      "HIDE_AND_DISABLE",
		ReadOnly:            true,
		RootSquash:          true,
		CreatedAt:           nowStr,
	}
	s.nextExpID = 2

	// Snapshots
	snap1Time := now.Add(-24 * time.Hour)
	snap2Time := now.Add(-2 * time.Hour)
	s.snapshots[1] = &Snapshot{
		SnapshotID:      1,
		Name:            "daily_2026_12_12",
		FilesystemID:    1001,
		FilesystemLabel: "fs_finance_data",
		RuleName:        "daily-policy",
		State:           "ACTIVE",
		ReadOnly:        true,
		UsedCapacity:    50 * giB,
		CreatedAt:       snap1Time.Format(time.RFC3339),
		CreatedUnix:     snap1Time.Unix(),
	}
	s.snapshots[2] = &Snapshot{
		SnapshotID:      2,
		Name:            "hourly_latest",
		FilesystemID:    1001,
		FilesystemLabel: "fs_finance_data",
		RuleName:        "hourly-policy",
		State:           "ACTIVE",
		ReadOnly:        true,
		UsedCapacity:    30 * giB,
		CreatedAt:       snap2Time.Format(time.RFC3339),
		CreatedUnix:     snap2Time.Unix(),
	}
	s.nextSnapID = 2

	s.addEventLocked("INFO", "CLUSTER", "HNAS mock cluster initialized")
}

func (s *Store) addEventLocked(severity, category, message string) {
	s.nextEventID++
	ev := Event{
		EventID:   s.nextEventID,
		Severity:  severity,
		Category:  category,
		Message:   message,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	s.events = append(s.events, ev)
	if len(s.events) > 2000 {
		s.events = s.events[len(s.events)-1000:]
	}
}

func (s *Store) createCompletedJobLocked(op, resType, resID, msg string) *Job {
	s.nextJobSeq++
	nowStr := time.Now().UTC().Format(time.RFC3339)
	j := &Job{
		JobID:           fmt.Sprintf("job-%d", s.nextJobSeq),
		Operation:       op,
		ResourceType:    resType,
		ResourceID:      resID,
		Status:          "COMPLETED",
		ProgressPercent: 100,
		Message:         msg,
		StartedAt:       nowStr,
		CompletedAt:     nowStr,
	}
	s.jobs[j.JobID] = j
	return j
}

// --- Cluster & Nodes ---

func (s *Store) ClusterInfo() ClusterInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ClusterInfo{
		ClusterID:       s.clusterID,
		ClusterName:     s.clusterName,
		Model:           s.model,
		FirmwareVersion: s.firmwareVer,
		APIVersions:     []string{"v7", "v8", "v9"},
		Status:          "ONLINE",
		NodeCount:       len(s.nodes),
		EVSCount:        len(s.virtualServers),
		SpanCount:       len(s.spans),
		FilesystemCount: len(s.filesystems),
		UptimeSeconds:   864000 + int64(time.Since(s.startedAt).Seconds()),
	}
}

func (s *Store) ListNodes() []ClusterNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	extra := int64(time.Since(s.startedAt).Seconds())
	out := make([]ClusterNode, 0, len(s.nodes))
	for _, n := range s.nodes {
		cp := *n
		cp.UptimeSeconds += extra
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

func (s *Store) GetNode(idOrName string) (*ClusterNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id, err := strconv.Atoi(idOrName); err == nil {
		if n, ok := s.nodes[id]; ok {
			cp := *n
			cp.UptimeSeconds += int64(time.Since(s.startedAt).Seconds())
			return &cp, nil
		}
	}
	for _, n := range s.nodes {
		if strings.EqualFold(n.Name, idOrName) {
			cp := *n
			cp.UptimeSeconds += int64(time.Since(s.startedAt).Seconds())
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// --- Virtual Servers (EVS) ---

func (s *Store) ListVirtualServers(nodeID int, status, name string) []VirtualServer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]VirtualServer, 0, len(s.virtualServers))
	for _, evs := range s.virtualServers {
		if nodeID > 0 && evs.NodeID != nodeID {
			continue
		}
		if status != "" && !strings.EqualFold(evs.Status, status) {
			continue
		}
		if name != "" && !strings.EqualFold(evs.Name, name) && !strings.EqualFold(evs.Label, name) {
			continue
		}
		out = append(out, *evs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VirtualServerID < out[j].VirtualServerID })
	return out
}

func (s *Store) GetVirtualServer(idOrName string) (*VirtualServer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	evs, ok := s.findEVSLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *evs
	return &cp, nil
}

func (s *Store) findEVSLocked(idOrName string) (*VirtualServer, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if evs, ok := s.virtualServers[id]; ok {
			return evs, true
		}
	}
	for _, evs := range s.virtualServers {
		if strings.EqualFold(evs.Name, idOrName) || strings.EqualFold(evs.Label, idOrName) {
			return evs, true
		}
	}
	return nil, false
}

func (s *Store) CreateVirtualServer(in VirtualServer) (*VirtualServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := firstNonEmpty(in.Name, in.Label)
	if name == "" {
		return nil, fmt.Errorf("%w: virtual server name is required", ErrBadInput)
	}
	for _, existing := range s.virtualServers {
		if strings.EqualFold(existing.Name, name) {
			return nil, fmt.Errorf("%w: virtual server %q already exists", ErrConflict, name)
		}
	}
	id := in.VirtualServerID
	if id == 0 {
		id = in.EvsID
	}
	if id <= 0 {
		s.nextEVSID++
		id = s.nextEVSID
	} else {
		if _, exists := s.virtualServers[id]; exists {
			return nil, fmt.Errorf("%w: virtual server id %d already exists", ErrConflict, id)
		}
		if id > s.nextEVSID {
			s.nextEVSID = id
		}
	}
	nodeID := in.NodeID
	if nodeID <= 0 {
		nodeID = 1
	}
	if _, ok := s.nodes[nodeID]; !ok {
		return nil, fmt.Errorf("%w: node %d not found", ErrNotFound, nodeID)
	}
	status := in.Status
	if status == "" {
		status = "ONLINE"
	}
	evs := &VirtualServer{
		VirtualServerID: id,
		EvsID:           id,
		Name:            name,
		Label:           name,
		Status:          strings.ToUpper(status),
		NodeID:          nodeID,
		IPAddresses:     in.IPAddresses,
		SubnetMask:      firstNonEmpty(in.SubnetMask, "255.255.255.0"),
		Port:            firstNonEmpty(in.Port, "ag1"),
		SecurityContext: firstNonEmpty(in.SecurityContext, "GLOBAL"),
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	s.virtualServers[id] = evs
	s.addEventLocked("INFO", "EVS", fmt.Sprintf("Created EVS %s (ID %d) on node %d", evs.Name, id, nodeID))
	cp := *evs
	return &cp, nil
}

func (s *Store) UpdateVirtualServer(idOrName string, patch VirtualServer) (*VirtualServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evs, ok := s.findEVSLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	if n := firstNonEmpty(patch.Name, patch.Label); n != "" {
		evs.Name = n
		evs.Label = n
	}
	if patch.Status != "" {
		evs.Status = strings.ToUpper(patch.Status)
	}
	if patch.NodeID > 0 {
		if _, nok := s.nodes[patch.NodeID]; !nok {
			return nil, fmt.Errorf("%w: target node %d not found", ErrNotFound, patch.NodeID)
		}
		evs.NodeID = patch.NodeID
	}
	if patch.IPAddresses != nil {
		evs.IPAddresses = patch.IPAddresses
	}
	if patch.SubnetMask != "" {
		evs.SubnetMask = patch.SubnetMask
	}
	if patch.Port != "" {
		evs.Port = patch.Port
	}
	s.addEventLocked("INFO", "EVS", fmt.Sprintf("Updated EVS %s (ID %d)", evs.Name, evs.VirtualServerID))
	cp := *evs
	return &cp, nil
}

func (s *Store) DeleteVirtualServer(idOrName string, force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	evs, ok := s.findEVSLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	if !force {
		for _, fs := range s.filesystems {
			if fs.VirtualServerID == evs.VirtualServerID {
				return fmt.Errorf("%w: EVS %d still hosts filesystem %s", ErrInUse, evs.VirtualServerID, fs.Label)
			}
		}
	}
	delete(s.virtualServers, evs.VirtualServerID)
	s.addEventLocked("INFO", "EVS", fmt.Sprintf("Deleted EVS %s (ID %d)", evs.Name, evs.VirtualServerID))
	return nil
}

// --- System Drives & Spans ---

func (s *Store) ListSystemDrives(spanID int) []SystemDrive {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SystemDrive, 0, len(s.systemDrives))
	for _, sd := range s.systemDrives {
		if spanID > 0 && sd.SpanID != spanID {
			continue
		}
		out = append(out, *sd)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SystemDriveID < out[j].SystemDriveID })
	return out
}

func (s *Store) GetSystemDrive(id int) (*SystemDrive, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sd, ok := s.systemDrives[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *sd
	return &cp, nil
}

func (s *Store) ListSpans(name string) []Span {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Span, 0, len(s.spans))
	for _, sp := range s.spans {
		if name != "" && !strings.EqualFold(sp.Name, name) && !strings.EqualFold(sp.Label, name) {
			continue
		}
		out = append(out, *sp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SpanID < out[j].SpanID })
	return out
}

func (s *Store) GetSpan(idOrName string) (*Span, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sp, ok := s.findSpanLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *sp
	return &cp, nil
}

func (s *Store) findSpanLocked(idOrName string) (*Span, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if sp, ok := s.spans[id]; ok {
			return sp, true
		}
	}
	for _, sp := range s.spans {
		if strings.EqualFold(sp.Name, idOrName) || strings.EqualFold(sp.Label, idOrName) {
			return sp, true
		}
	}
	return nil, false
}

func (s *Store) CreateSpan(in Span) (*Span, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := firstNonEmpty(in.Name, in.Label)
	if name == "" {
		return nil, fmt.Errorf("%w: span name is required", ErrBadInput)
	}
	for _, existing := range s.spans {
		if strings.EqualFold(existing.Name, name) {
			return nil, fmt.Errorf("%w: span %q already exists", ErrConflict, name)
		}
	}
	s.nextSpanID++
	total := in.TotalCapacity
	if total <= 0 {
		total = 10 * tiB
	}
	chunk := in.ChunkSize
	if chunk <= 0 {
		chunk = 4 << 20
	}
	sp := &Span{
		SpanID:          s.nextSpanID,
		Name:            name,
		Label:           name,
		TotalCapacity:   total,
		UsedCapacity:    0,
		FreeCapacity:    total,
		ChunkSize:       chunk,
		HealthState:     "HEALTHY",
		ThinProvisioned: in.ThinProvisioned,
		StripeSets:      maxInt(in.StripeSets, 1),
		SystemDriveIDs:  in.SystemDriveIDs,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	s.spans[sp.SpanID] = sp
	s.addEventLocked("INFO", "SPAN", fmt.Sprintf("Created storage span %s (ID %d)", sp.Name, sp.SpanID))
	cp := *sp
	return &cp, nil
}

func (s *Store) UpdateSpan(idOrName string, patch Span) (*Span, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.findSpanLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	if n := firstNonEmpty(patch.Name, patch.Label); n != "" {
		sp.Name = n
		sp.Label = n
	}
	if patch.TotalCapacity > sp.TotalCapacity {
		delta := patch.TotalCapacity - sp.TotalCapacity
		sp.TotalCapacity = patch.TotalCapacity
		sp.FreeCapacity += delta
	}
	if patch.HealthState != "" {
		sp.HealthState = strings.ToUpper(patch.HealthState)
	}
	cp := *sp
	return &cp, nil
}

func (s *Store) DeleteSpan(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.findSpanLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	for _, fs := range s.filesystems {
		if fs.SpanID == sp.SpanID {
			return fmt.Errorf("%w: span %s still has filesystem %s", ErrInUse, sp.Name, fs.Label)
		}
	}
	delete(s.spans, sp.SpanID)
	s.addEventLocked("INFO", "SPAN", fmt.Sprintf("Deleted storage span %s", sp.Name))
	return nil
}

// --- Filesystems ---

func (s *Store) ListFilesystems(evsID, spanID int, status, label string) []Filesystem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Filesystem, 0, len(s.filesystems))
	for _, fs := range s.filesystems {
		if evsID > 0 && fs.VirtualServerID != evsID {
			continue
		}
		if spanID > 0 && fs.SpanID != spanID {
			continue
		}
		if status != "" && !strings.EqualFold(fs.Status, status) {
			continue
		}
		if label != "" && !strings.EqualFold(fs.Label, label) && !strings.EqualFold(fs.Name, label) {
			continue
		}
		out = append(out, *fs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FilesystemID < out[j].FilesystemID })
	return out
}

func (s *Store) GetFilesystem(idOrLabel string) (*Filesystem, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fs, ok := s.findFilesystemLocked(idOrLabel)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *fs
	return &cp, nil
}

func (s *Store) findFilesystemLocked(idOrLabel string) (*Filesystem, bool) {
	if id, err := strconv.Atoi(idOrLabel); err == nil {
		if fs, ok := s.filesystems[id]; ok {
			return fs, true
		}
	}
	for _, fs := range s.filesystems {
		if strings.EqualFold(fs.Label, idOrLabel) || strings.EqualFold(fs.Name, idOrLabel) {
			return fs, true
		}
	}
	return nil, false
}

// CreateFilesystemRequest captures create parameters (supporting multiple HNAS field aliases).
type CreateFilesystemRequest struct {
	Label           string            `json:"label"`
	Name            string            `json:"name"`
	SpanID          int               `json:"spanId"`
	VirtualServerID int               `json:"virtualServerId"`
	EvsID           int               `json:"evsId"`
	Capacity        int64             `json:"capacity"`
	BlockSize       int               `json:"blockSize"`
	Mount           *bool             `json:"mount"`
	ThinProvisioned bool              `json:"thinProvisioned"`
	WORM            bool              `json:"worm"`
	DedupeEnabled   bool              `json:"dedupeEnabled"`
	ReadOnly        bool              `json:"readOnly"`
	Traits          *FileSystemTraits `json:"fileSystemTraits"`
}

func (s *Store) CreateFilesystem(req CreateFilesystemRequest) (*Filesystem, *Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	label := firstNonEmpty(req.Label, req.Name)
	if label == "" {
		return nil, nil, fmt.Errorf("%w: filesystem label is required", ErrBadInput)
	}
	for _, existing := range s.filesystems {
		if strings.EqualFold(existing.Label, label) {
			return nil, nil, fmt.Errorf("%w: filesystem %q already exists", ErrConflict, label)
		}
	}
	spanID := req.SpanID
	if spanID <= 0 {
		// Default to first available span.
		for id := range s.spans {
			if spanID == 0 || id < spanID {
				spanID = id
			}
		}
	}
	sp, ok := s.spans[spanID]
	if !ok {
		return nil, nil, fmt.Errorf("%w: span %d not found", ErrNotFound, spanID)
	}
	evsID := req.VirtualServerID
	if evsID <= 0 {
		evsID = req.EvsID
	}
	if evsID <= 0 {
		evsID = 1
	}
	if _, ok := s.virtualServers[evsID]; !ok {
		return nil, nil, fmt.Errorf("%w: virtual server %d not found", ErrNotFound, evsID)
	}
	capBytes := req.Capacity
	if capBytes <= 0 {
		capBytes = 100 * giB
	}
	if !sp.ThinProvisioned && capBytes > sp.FreeCapacity {
		return nil, nil, ErrNoSpace
	}
	bs := req.BlockSize
	if bs != 4 && bs != 32 {
		bs = 4
	}
	status := "Mounted"
	if req.Mount != nil && !*req.Mount {
		status = "Unmounted"
	}
	traits := FileSystemTraits{
		ReadOnly:        req.ReadOnly,
		WORM:            req.WORM,
		DedupeEnabled:   req.DedupeEnabled,
		ThinProvisioned: req.ThinProvisioned,
		SnapEnabled:     true,
	}
	if req.Traits != nil {
		traits = *req.Traits
	}

	s.nextFSID++
	fs := &Filesystem{
		FilesystemID:     s.nextFSID,
		Label:            label,
		Name:             label,
		SpanID:           spanID,
		VirtualServerID:  evsID,
		EvsID:            evsID,
		Status:           status,
		BlockSize:        bs,
		Capacity:         capBytes,
		UsedCapacity:     0,
		FreeCapacity:     capBytes,
		Format:           "WFS-2",
		FileSystemTraits: traits,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	s.filesystems[fs.FilesystemID] = fs
	sp.FilesystemCount++
	if capBytes <= sp.FreeCapacity {
		sp.UsedCapacity += capBytes
		sp.FreeCapacity -= capBytes
	}
	job := s.createCompletedJobLocked("CREATE_FILESYSTEM", "filesystem", strconv.Itoa(fs.FilesystemID), fmt.Sprintf("Created filesystem %s", fs.Label))
	s.addEventLocked("INFO", "FILESYSTEM", fmt.Sprintf("Created filesystem %s (ID %d) on span %d EVS %d", fs.Label, fs.FilesystemID, spanID, evsID))
	cp := *fs
	return &cp, job, nil
}

func (s *Store) ExpandFilesystem(idOrLabel string, newCapacity int64) (*Filesystem, *Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.findFilesystemLocked(idOrLabel)
	if !ok {
		return nil, nil, ErrNotFound
	}
	if newCapacity <= fs.Capacity {
		return nil, nil, fmt.Errorf("%w: new capacity must exceed current capacity (%d)", ErrBadInput, fs.Capacity)
	}
	delta := newCapacity - fs.Capacity
	sp := s.spans[fs.SpanID]
	if sp != nil && !sp.ThinProvisioned && delta > sp.FreeCapacity {
		return nil, nil, ErrNoSpace
	}
	fs.Capacity = newCapacity
	fs.FreeCapacity = fs.Capacity - fs.UsedCapacity
	if sp != nil {
		if delta <= sp.FreeCapacity {
			sp.UsedCapacity += delta
			sp.FreeCapacity -= delta
		}
	}
	job := s.createCompletedJobLocked("EXPAND_FILESYSTEM", "filesystem", strconv.Itoa(fs.FilesystemID), fmt.Sprintf("Expanded filesystem %s to %d bytes", fs.Label, newCapacity))
	s.addEventLocked("INFO", "FILESYSTEM", fmt.Sprintf("Expanded filesystem %s to %d bytes", fs.Label, newCapacity))
	cp := *fs
	return &cp, job, nil
}

func (s *Store) UpdateFilesystem(idOrLabel string, req CreateFilesystemRequest) (*Filesystem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.findFilesystemLocked(idOrLabel)
	if !ok {
		return nil, ErrNotFound
	}
	if l := firstNonEmpty(req.Label, req.Name); l != "" {
		fs.Label = l
		fs.Name = l
	}
	evsID := req.VirtualServerID
	if evsID <= 0 {
		evsID = req.EvsID
	}
	if evsID > 0 {
		if _, ok := s.virtualServers[evsID]; !ok {
			return nil, fmt.Errorf("%w: virtual server %d not found", ErrNotFound, evsID)
		}
		fs.VirtualServerID = evsID
		fs.EvsID = evsID
	}
	if req.Capacity > fs.Capacity {
		delta := req.Capacity - fs.Capacity
		if sp := s.spans[fs.SpanID]; sp != nil {
			if !sp.ThinProvisioned && delta > sp.FreeCapacity {
				return nil, ErrNoSpace
			}
			if delta <= sp.FreeCapacity {
				sp.UsedCapacity += delta
				sp.FreeCapacity -= delta
			}
		}
		fs.Capacity = req.Capacity
		fs.FreeCapacity = fs.Capacity - fs.UsedCapacity
	}
	if req.Traits != nil {
		fs.FileSystemTraits = *req.Traits
	}
	cp := *fs
	return &cp, nil
}

func (s *Store) SetFilesystemMount(idOrLabel string, mount bool) (*Filesystem, *Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.findFilesystemLocked(idOrLabel)
	if !ok {
		return nil, nil, ErrNotFound
	}
	op := "MOUNT_FILESYSTEM"
	if mount {
		fs.Status = "Mounted"
	} else {
		fs.Status = "Unmounted"
		op = "UNMOUNT_FILESYSTEM"
	}
	job := s.createCompletedJobLocked(op, "filesystem", strconv.Itoa(fs.FilesystemID), fmt.Sprintf("Filesystem %s is now %s", fs.Label, fs.Status))
	s.addEventLocked("INFO", "FILESYSTEM", fmt.Sprintf("Filesystem %s %s", fs.Label, fs.Status))
	cp := *fs
	return &cp, job, nil
}

func (s *Store) DeleteFilesystem(idOrLabel string, force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.findFilesystemLocked(idOrLabel)
	if !ok {
		return ErrNotFound
	}
	if !force && strings.EqualFold(fs.Status, "Mounted") {
		return ErrMounted
	}
	if sp := s.spans[fs.SpanID]; sp != nil {
		sp.FilesystemCount = maxInt(sp.FilesystemCount-1, 0)
		sp.UsedCapacity -= fs.Capacity
		if sp.UsedCapacity < 0 {
			sp.UsedCapacity = 0
		}
		sp.FreeCapacity = sp.TotalCapacity - sp.UsedCapacity
	}
	// Clean up dependent snapshots, virtual volumes, quotas, shares, exports.
	for id, snap := range s.snapshots {
		if snap.FilesystemID == fs.FilesystemID {
			delete(s.snapshots, id)
		}
	}
	for id, vv := range s.virtualVolumes {
		if vv.FilesystemID == fs.FilesystemID {
			delete(s.virtualVolumes, id)
		}
	}
	for id, q := range s.quotas {
		if q.FilesystemID == fs.FilesystemID {
			delete(s.quotas, id)
		}
	}
	for id, sh := range s.cifsShares {
		if sh.FilesystemID == fs.FilesystemID {
			delete(s.cifsShares, id)
		}
	}
	for id, ex := range s.nfsExports {
		if ex.FilesystemID == fs.FilesystemID {
			delete(s.nfsExports, id)
		}
	}
	delete(s.filesystems, fs.FilesystemID)
	s.addEventLocked("INFO", "FILESYSTEM", fmt.Sprintf("Deleted filesystem %s (ID %d)", fs.Label, fs.FilesystemID))
	return nil
}

// --- Virtual Volumes ---

func (s *Store) ListVirtualVolumes(fsID, evsID int, name string) []VirtualVolume {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]VirtualVolume, 0, len(s.virtualVolumes))
	for _, vv := range s.virtualVolumes {
		if fsID > 0 && vv.FilesystemID != fsID {
			continue
		}
		if evsID > 0 && vv.VirtualServerID != evsID {
			continue
		}
		if name != "" && !strings.EqualFold(vv.Name, name) {
			continue
		}
		out = append(out, *vv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VirtualVolumeID < out[j].VirtualVolumeID })
	return out
}

func (s *Store) GetVirtualVolume(idOrName string) (*VirtualVolume, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vv, ok := s.findViVolLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *vv
	return &cp, nil
}

func (s *Store) findViVolLocked(idOrName string) (*VirtualVolume, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if vv, ok := s.virtualVolumes[id]; ok {
			return vv, true
		}
	}
	for _, vv := range s.virtualVolumes {
		if strings.EqualFold(vv.Name, idOrName) {
			return vv, true
		}
	}
	return nil, false
}

func (s *Store) CreateVirtualVolume(in VirtualVolume) (*VirtualVolume, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.Name == "" {
		return nil, fmt.Errorf("%w: virtual volume name is required", ErrBadInput)
	}
	fs, ok := s.filesystems[in.FilesystemID]
	if !ok {
		return nil, fmt.Errorf("%w: filesystem %d not found", ErrNotFound, in.FilesystemID)
	}
	for _, existing := range s.virtualVolumes {
		if existing.FilesystemID == fs.FilesystemID && strings.EqualFold(existing.Name, in.Name) {
			return nil, fmt.Errorf("%w: virtual volume %q already exists on filesystem %d", ErrConflict, in.Name, fs.FilesystemID)
		}
	}
	s.nextViVolID++
	rootPath := in.RootPath
	if rootPath == "" {
		rootPath = "/" + in.Name
	}
	vv := &VirtualVolume{
		VirtualVolumeID: s.nextViVolID,
		Name:            in.Name,
		FilesystemID:    fs.FilesystemID,
		FilesystemLabel: fs.Label,
		VirtualServerID: fs.VirtualServerID,
		RootPath:        rootPath,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	s.virtualVolumes[vv.VirtualVolumeID] = vv
	s.addEventLocked("INFO", "VIVOL", fmt.Sprintf("Created virtual volume %s on filesystem %s", vv.Name, fs.Label))
	cp := *vv
	return &cp, nil
}

func (s *Store) UpdateVirtualVolume(idOrName string, patch VirtualVolume) (*VirtualVolume, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vv, ok := s.findViVolLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	if patch.Name != "" {
		vv.Name = patch.Name
	}
	if patch.RootPath != "" {
		vv.RootPath = patch.RootPath
	}
	cp := *vv
	return &cp, nil
}

func (s *Store) DeleteVirtualVolume(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	vv, ok := s.findViVolLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	delete(s.virtualVolumes, vv.VirtualVolumeID)
	return nil
}

// --- Quotas ---

func (s *Store) ListQuotas(fsID, vvolID int, qType string) []Quota {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Quota, 0, len(s.quotas))
	for _, q := range s.quotas {
		if fsID > 0 && q.FilesystemID != fsID {
			continue
		}
		if vvolID > 0 && q.VirtualVolumeID != vvolID {
			continue
		}
		if qType != "" && !strings.EqualFold(q.Type, qType) {
			continue
		}
		out = append(out, *q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].QuotaID < out[j].QuotaID })
	return out
}

func (s *Store) GetQuota(id int) (*Quota, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q, ok := s.quotas[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *q
	return &cp, nil
}

func (s *Store) CreateQuota(in Quota) (*Quota, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.filesystems[in.FilesystemID]; !ok {
		return nil, fmt.Errorf("%w: filesystem %d not found", ErrNotFound, in.FilesystemID)
	}
	qType := in.Type
	if qType == "" {
		if in.VirtualVolumeID > 0 {
			qType = "VIRTUAL_VOLUME"
		} else {
			qType = "USER"
		}
	}
	s.nextQuotaID++
	q := &Quota{
		QuotaID:               s.nextQuotaID,
		FilesystemID:          in.FilesystemID,
		VirtualVolumeID:       in.VirtualVolumeID,
		Type:                  strings.ToUpper(qType),
		Target:                in.Target,
		UsageLimit:            in.UsageLimit,
		CurrentUsage:          in.CurrentUsage,
		UsageWarningThreshold: maxInt(in.UsageWarningThreshold, 80),
		UsageSevereThreshold:  maxInt(in.UsageSevereThreshold, 90),
		UsageResetThreshold:   maxInt(in.UsageResetThreshold, 75),
		FileCountLimit:        in.FileCountLimit,
		CurrentFileCount:      in.CurrentFileCount,
		IsHardLimit:           in.IsHardLimit,
		Status:                "OK",
		CreatedAt:             time.Now().UTC().Format(time.RFC3339),
	}
	s.quotas[q.QuotaID] = q
	cp := *q
	return &cp, nil
}

// QuotaPatch holds optional fields for partial quota updates.
type QuotaPatch struct {
	UsageLimit            int64 `json:"usageLimit"`
	UsageWarningThreshold int   `json:"usageWarningThreshold"`
	UsageSevereThreshold  int   `json:"usageSevereThreshold"`
	FileCountLimit        int64 `json:"fileCountLimit"`
	IsHardLimit           *bool `json:"isHardLimit"`
}

func (s *Store) UpdateQuota(id int, patch QuotaPatch) (*Quota, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, ok := s.quotas[id]
	if !ok {
		return nil, ErrNotFound
	}
	if patch.UsageLimit > 0 {
		q.UsageLimit = patch.UsageLimit
	}
	if patch.UsageWarningThreshold > 0 {
		q.UsageWarningThreshold = patch.UsageWarningThreshold
	}
	if patch.UsageSevereThreshold > 0 {
		q.UsageSevereThreshold = patch.UsageSevereThreshold
	}
	if patch.FileCountLimit > 0 {
		q.FileCountLimit = patch.FileCountLimit
	}
	if patch.IsHardLimit != nil {
		q.IsHardLimit = *patch.IsHardLimit
	}
	cp := *q
	return &cp, nil
}

func (s *Store) DeleteQuota(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.quotas[id]; !ok {
		return ErrNotFound
	}
	delete(s.quotas, id)
	return nil
}

// --- CIFS Shares ---

func (s *Store) ListCIFSShares(evsID, fsID int, name string) []CIFSShare {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CIFSShare, 0, len(s.cifsShares))
	for _, sh := range s.cifsShares {
		if evsID > 0 && sh.VirtualServerID != evsID {
			continue
		}
		if fsID > 0 && sh.FilesystemID != fsID {
			continue
		}
		if name != "" && !strings.EqualFold(sh.Name, name) {
			continue
		}
		out = append(out, *sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ShareID < out[j].ShareID })
	return out
}

func (s *Store) GetCIFSShare(idOrName string) (*CIFSShare, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sh, ok := s.findShareLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *sh
	return &cp, nil
}

func (s *Store) findShareLocked(idOrName string) (*CIFSShare, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if sh, ok := s.cifsShares[id]; ok {
			return sh, true
		}
	}
	for _, sh := range s.cifsShares {
		if strings.EqualFold(sh.Name, idOrName) {
			return sh, true
		}
	}
	return nil, false
}

func (s *Store) CreateCIFSShare(in CIFSShare) (*CIFSShare, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.Name == "" {
		return nil, fmt.Errorf("%w: share name is required", ErrBadInput)
	}
	fs, ok := s.filesystems[in.FilesystemID]
	if !ok && in.FilesystemLabel != "" {
		fs, ok = s.findFilesystemLocked(in.FilesystemLabel)
	}
	if !ok {
		return nil, fmt.Errorf("%w: filesystem %d not found", ErrNotFound, in.FilesystemID)
	}
	evsID := in.VirtualServerID
	if evsID <= 0 {
		evsID = fs.VirtualServerID
	}
	for _, existing := range s.cifsShares {
		if existing.VirtualServerID == evsID && strings.EqualFold(existing.Name, in.Name) {
			return nil, fmt.Errorf("%w: CIFS share %q already exists on EVS %d", ErrConflict, in.Name, evsID)
		}
	}
	s.nextShareID++
	sh := &CIFSShare{
		ShareID:                s.nextShareID,
		Name:                   in.Name,
		VirtualServerID:        evsID,
		FilesystemID:           fs.FilesystemID,
		FilesystemLabel:        fs.Label,
		Path:                   firstNonEmpty(in.Path, "/"),
		Comment:                in.Comment,
		CacheOptions:           firstNonEmpty(in.CacheOptions, "MANUAL"),
		AccessBasedEnumeration: in.AccessBasedEnumeration,
		EncryptData:            in.EncryptData,
		MaxUsers:               in.MaxUsers,
		CIFSAuthentications:    in.CIFSAuthentications,
		CreatedAt:              time.Now().UTC().Format(time.RFC3339),
	}
	s.cifsShares[sh.ShareID] = sh
	s.addEventLocked("INFO", "CIFS", fmt.Sprintf("Created CIFS share %s on EVS %d (%s:%s)", sh.Name, evsID, fs.Label, sh.Path))
	cp := *sh
	return &cp, nil
}

// CIFSSharePatch holds optional fields for partial CIFS share updates.
type CIFSSharePatch struct {
	Comment                string               `json:"comment"`
	Path                   string               `json:"path"`
	CacheOptions           string               `json:"cacheOptions"`
	AccessBasedEnumeration *bool                `json:"accessBasedEnumeration"`
	EncryptData            *bool                `json:"encryptData"`
	MaxUsers               *int                 `json:"maxUsers"`
	CIFSAuthentications    []CIFSAuthentication `json:"cifsAuthentications"`
}

func (s *Store) UpdateCIFSShare(idOrName string, patch CIFSSharePatch) (*CIFSShare, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.findShareLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	if patch.Comment != "" {
		sh.Comment = patch.Comment
	}
	if patch.Path != "" {
		sh.Path = patch.Path
	}
	if patch.CacheOptions != "" {
		sh.CacheOptions = patch.CacheOptions
	}
	if patch.CIFSAuthentications != nil {
		sh.CIFSAuthentications = patch.CIFSAuthentications
	}
	if patch.AccessBasedEnumeration != nil {
		sh.AccessBasedEnumeration = *patch.AccessBasedEnumeration
	}
	if patch.EncryptData != nil {
		sh.EncryptData = *patch.EncryptData
	}
	if patch.MaxUsers != nil && *patch.MaxUsers >= 0 {
		sh.MaxUsers = *patch.MaxUsers
	}
	cp := *sh
	return &cp, nil
}

func (s *Store) DeleteCIFSShare(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.findShareLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	delete(s.cifsShares, sh.ShareID)
	s.addEventLocked("INFO", "CIFS", fmt.Sprintf("Deleted CIFS share %s", sh.Name))
	return nil
}

// --- NFS Exports ---

func (s *Store) ListNFSExports(evsID, fsID int, name string) []NFSExport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NFSExport, 0, len(s.nfsExports))
	for _, ex := range s.nfsExports {
		if evsID > 0 && ex.VirtualServerID != evsID {
			continue
		}
		if fsID > 0 && ex.FilesystemID != fsID {
			continue
		}
		if name != "" && !strings.EqualFold(ex.Name, name) && !strings.EqualFold(ex.ExportPath, name) {
			continue
		}
		out = append(out, *ex)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExportID < out[j].ExportID })
	return out
}

func (s *Store) GetNFSExport(idOrName string) (*NFSExport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ex, ok := s.findExportLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *ex
	return &cp, nil
}

func (s *Store) findExportLocked(idOrName string) (*NFSExport, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if ex, ok := s.nfsExports[id]; ok {
			return ex, true
		}
	}
	for _, ex := range s.nfsExports {
		if strings.EqualFold(ex.Name, idOrName) || strings.EqualFold(ex.ExportPath, idOrName) {
			return ex, true
		}
	}
	return nil, false
}

func (s *Store) CreateNFSExport(in NFSExport) (*NFSExport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.Name == "" && in.ExportPath == "" {
		return nil, fmt.Errorf("%w: export name or exportPath is required", ErrBadInput)
	}
	fs, ok := s.filesystems[in.FilesystemID]
	if !ok && in.FilesystemLabel != "" {
		fs, ok = s.findFilesystemLocked(in.FilesystemLabel)
	}
	if !ok {
		return nil, fmt.Errorf("%w: filesystem %d not found", ErrNotFound, in.FilesystemID)
	}
	evsID := in.VirtualServerID
	if evsID <= 0 {
		evsID = fs.VirtualServerID
	}
	exportPath := firstNonEmpty(in.ExportPath, "/exports/"+in.Name)
	name := firstNonEmpty(in.Name, strings.TrimPrefix(exportPath, "/"))
	for _, existing := range s.nfsExports {
		if existing.VirtualServerID == evsID && strings.EqualFold(existing.ExportPath, exportPath) {
			return nil, fmt.Errorf("%w: NFS export %q already exists on EVS %d", ErrConflict, exportPath, evsID)
		}
	}
	s.nextExpID++
	access := in.AccessConfiguration
	if len(access) == 0 {
		access = []string{"*(rw)"}
	}
	ex := &NFSExport{
		ExportID:            s.nextExpID,
		Name:                name,
		VirtualServerID:     evsID,
		FilesystemID:        fs.FilesystemID,
		FilesystemLabel:     fs.Label,
		ExportPath:          exportPath,
		FileSystemPath:      firstNonEmpty(in.FileSystemPath, "/"),
		AccessConfiguration: access,
		SnapshotOption:      firstNonEmpty(in.SnapshotOption, "HIDE_AND_DISABLE"),
		ReadOnly:            in.ReadOnly,
		RootSquash:          in.RootSquash,
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	s.nfsExports[ex.ExportID] = ex
	s.addEventLocked("INFO", "NFS", fmt.Sprintf("Created NFS export %s on EVS %d", ex.ExportPath, evsID))
	cp := *ex
	return &cp, nil
}

// NFSExportPatch holds optional fields for partial NFS export updates.
type NFSExportPatch struct {
	ExportPath          string   `json:"exportPath"`
	FileSystemPath      string   `json:"fileSystemPath"`
	AccessConfiguration []string `json:"accessConfiguration"`
	SnapshotOption      string   `json:"snapshotOption"`
	ReadOnly            *bool    `json:"readOnly"`
	RootSquash          *bool    `json:"rootSquash"`
}

func (s *Store) UpdateNFSExport(idOrName string, patch NFSExportPatch) (*NFSExport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, ok := s.findExportLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	if patch.ExportPath != "" {
		ex.ExportPath = patch.ExportPath
	}
	if patch.FileSystemPath != "" {
		ex.FileSystemPath = patch.FileSystemPath
	}
	if patch.AccessConfiguration != nil {
		ex.AccessConfiguration = patch.AccessConfiguration
	}
	if patch.SnapshotOption != "" {
		ex.SnapshotOption = patch.SnapshotOption
	}
	if patch.ReadOnly != nil {
		ex.ReadOnly = *patch.ReadOnly
	}
	if patch.RootSquash != nil {
		ex.RootSquash = *patch.RootSquash
	}
	cp := *ex
	return &cp, nil
}

func (s *Store) DeleteNFSExport(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, ok := s.findExportLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	delete(s.nfsExports, ex.ExportID)
	s.addEventLocked("INFO", "NFS", fmt.Sprintf("Deleted NFS export %s", ex.ExportPath))
	return nil
}

// --- Snapshots ---

func (s *Store) ListSnapshots(fsID int, name string) []Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().Unix()
	out := make([]Snapshot, 0, len(s.snapshots))
	for _, snap := range s.snapshots {
		if fsID > 0 && snap.FilesystemID != fsID {
			continue
		}
		if name != "" && !strings.EqualFold(snap.Name, name) {
			continue
		}
		cp := *snap
		cp.AgeSeconds = now - cp.CreatedUnix
		if cp.AgeSeconds < 0 {
			cp.AgeSeconds = 0
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SnapshotID < out[j].SnapshotID })
	return out
}

func (s *Store) GetSnapshot(idOrName string) (*Snapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.findSnapshotLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	cp := *snap
	cp.AgeSeconds = time.Now().Unix() - cp.CreatedUnix
	if cp.AgeSeconds < 0 {
		cp.AgeSeconds = 0
	}
	return &cp, nil
}

func (s *Store) findSnapshotLocked(idOrName string) (*Snapshot, bool) {
	if id, err := strconv.Atoi(idOrName); err == nil {
		if snap, ok := s.snapshots[id]; ok {
			return snap, true
		}
	}
	for _, snap := range s.snapshots {
		if strings.EqualFold(snap.Name, idOrName) {
			return snap, true
		}
	}
	return nil, false
}

func (s *Store) CreateSnapshot(fsIDOrLabel string, in Snapshot) (*Snapshot, *Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fs *Filesystem
	var ok bool
	if fsIDOrLabel != "" {
		fs, ok = s.findFilesystemLocked(fsIDOrLabel)
	} else if in.FilesystemID > 0 {
		fs, ok = s.filesystems[in.FilesystemID]
	} else if in.FilesystemLabel != "" {
		fs, ok = s.findFilesystemLocked(in.FilesystemLabel)
	}
	if !ok {
		return nil, nil, fmt.Errorf("%w: filesystem not found", ErrNotFound)
	}
	name := in.Name
	if name == "" {
		name = fmt.Sprintf("snap_%s_%d", fs.Label, time.Now().Unix())
	}
	for _, existing := range s.snapshots {
		if existing.FilesystemID == fs.FilesystemID && strings.EqualFold(existing.Name, name) {
			return nil, nil, fmt.Errorf("%w: snapshot %q already exists on filesystem %s", ErrConflict, name, fs.Label)
		}
	}
	s.nextSnapID++
	now := time.Now().UTC()
	snap := &Snapshot{
		SnapshotID:      s.nextSnapID,
		Name:            name,
		FilesystemID:    fs.FilesystemID,
		FilesystemLabel: fs.Label,
		RuleName:        in.RuleName,
		State:           "ACTIVE",
		ReadOnly:        true,
		UsedCapacity:    0,
		CreatedAt:       now.Format(time.RFC3339),
		CreatedUnix:     now.Unix(),
		AgeSeconds:      0,
	}
	s.snapshots[snap.SnapshotID] = snap
	fs.SnapshotCount++
	job := s.createCompletedJobLocked("CREATE_SNAPSHOT", "snapshot", strconv.Itoa(snap.SnapshotID), fmt.Sprintf("Created snapshot %s on %s", snap.Name, fs.Label))
	s.addEventLocked("INFO", "SNAPSHOT", fmt.Sprintf("Created snapshot %s on filesystem %s", snap.Name, fs.Label))
	cp := *snap
	return &cp, job, nil
}

func (s *Store) DeleteSnapshot(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.findSnapshotLocked(idOrName)
	if !ok {
		return ErrNotFound
	}
	if fs, fok := s.filesystems[snap.FilesystemID]; fok {
		fs.SnapshotCount = maxInt(fs.SnapshotCount-1, 0)
		fs.SnapshotUsedCapacity -= snap.UsedCapacity
		if fs.SnapshotUsedCapacity < 0 {
			fs.SnapshotUsedCapacity = 0
		}
	}
	delete(s.snapshots, snap.SnapshotID)
	s.addEventLocked("INFO", "SNAPSHOT", fmt.Sprintf("Deleted snapshot %s", snap.Name))
	return nil
}

func (s *Store) RevertSnapshot(idOrName string) (*Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.findSnapshotLocked(idOrName)
	if !ok {
		return nil, ErrNotFound
	}
	job := s.createCompletedJobLocked("REVERT_SNAPSHOT", "snapshot", strconv.Itoa(snap.SnapshotID), fmt.Sprintf("Reverted filesystem %s to snapshot %s", snap.FilesystemLabel, snap.Name))
	s.addEventLocked("INFO", "SNAPSHOT", fmt.Sprintf("Reverted filesystem %s to snapshot %s", snap.FilesystemLabel, snap.Name))
	cp := *job
	return &cp, nil
}

// --- Jobs, Events, API Keys, Metrics ---

func (s *Store) ListJobs() []Job {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, *j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JobID < out[j].JobID })
	return out
}

func (s *Store) GetJob(id string) (*Job, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	j, ok := s.jobs[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *j
	return &cp, nil
}

func (s *Store) ListEvents(limit int) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.events) {
		limit = len(s.events)
	}
	start := len(s.events) - limit
	out := make([]Event, limit)
	copy(out, s.events[start:])
	return out
}

func (s *Store) ListAPIKeys() []APIKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]APIKey, 0, len(s.apiKeys))
	for _, k := range s.apiKeys {
		cp := *k
		cp.Key = "" // mask secret in listings
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) CreateAPIKey(name, role string) (*APIKey, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: key name is required", ErrBadInput)
	}
	if role == "" {
		role = "SUPERVISOR"
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	secret := "hnas_ak_" + hex.EncodeToString(b[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextKeySeq++
	ak := &APIKey{
		ID:        fmt.Sprintf("key-%d", s.nextKeySeq),
		Name:      name,
		Key:       secret,
		Role:      strings.ToUpper(role),
		Enabled:   true,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.apiKeys[ak.ID] = ak
	s.apiKeysBySecret[ak.Key] = ak
	cp := *ak
	return &cp, nil
}

func (s *Store) DeleteAPIKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ak, ok := s.apiKeys[id]
	if !ok {
		return ErrNotFound
	}
	delete(s.apiKeys, id)
	delete(s.apiKeysBySecret, ak.Key)
	return nil
}

func (s *Store) Metrics() PerformanceMetrics {
	return PerformanceMetrics{
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		ReadIOPS:      4820,
		WriteIOPS:     1930,
		TotalIOPS:     6750,
		ReadBytesSec:  340 << 20,
		WriteBytesSec: 125 << 20,
		AvgLatencyMs:  0.85,
		ActiveClients: 42,
	}
}

// SummaryCounts returns high-level counts for the mock control plane.
func (s *Store) SummaryCounts() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]int{
		"nodes":          len(s.nodes),
		"virtualServers": len(s.virtualServers),
		"systemDrives":   len(s.systemDrives),
		"spans":          len(s.spans),
		"filesystems":    len(s.filesystems),
		"virtualVolumes": len(s.virtualVolumes),
		"quotas":         len(s.quotas),
		"cifsShares":     len(s.cifsShares),
		"nfsExports":     len(s.nfsExports),
		"snapshots":      len(s.snapshots),
		"jobs":           len(s.jobs),
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
