package hcp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (h *Handler) setCommonHCPHeaders(w http.ResponseWriter) {
	hdr := w.Header()
	hdr.Set("X-HCP-Time", strconv.FormatInt(time.Now().Unix(), 10))
	hdr.Set("X-HCP-ServicedBySystem", h.store.SystemName())
}

func (h *Handler) writeHCPError(w http.ResponseWriter, status int, msg string) {
	h.setCommonHCPHeaders(w)
	w.Header().Set("X-HCP-ErrorMessage", msg)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func (h *Handler) setObjectHeaders(w http.ResponseWriter, v *ObjectVersion) {
	h.setCommonHCPHeaders(w)
	hdr := w.Header()
	hdr.Set("X-HCP-Type", string(ObjectTypeObject))
	hdr.Set("X-HCP-Size", strconv.FormatInt(v.Size, 10))
	hdr.Set("X-HCP-ContentLength", strconv.FormatInt(v.Size, 10))
	hdr.Set("X-HCP-Hash", v.HashScheme+" "+v.HashValue)
	hdr.Set("X-HCP-VersionId", strconv.FormatUint(v.VersionID, 10))
	hdr.Set("X-HCP-IngestTime", strconv.FormatInt(v.IngestTime.Unix(), 10))
	hdr.Set("X-HCP-ChangeTimeMilliseconds", fmt.Sprintf("%d.00", v.ChangeTime.UnixMilli()))
	hdr.Set("X-HCP-Retention", strconv.FormatInt(v.Retention, 10))
	hdr.Set("X-HCP-RetentionString", v.RetentionString)
	if v.RetentionClass != "" {
		hdr.Set("X-HCP-RetentionClass", v.RetentionClass)
	}
	hdr.Set("X-HCP-RetentionHold", strconv.FormatBool(v.Hold))
	hdr.Set("X-HCP-Shred", strconv.FormatBool(v.Shred))
	hdr.Set("X-HCP-Index", strconv.FormatBool(v.Index))
	hdr.Set("X-HCP-DPL", strconv.Itoa(v.DPL))
	hdr.Set("X-HCP-Replicated", strconv.FormatBool(v.Replicated))
	hdr.Set("X-HCP-ACL", strconv.FormatBool(len(v.ACL) > 0))
	if v.Owner != "" {
		hdr.Set("X-HCP-Owner", v.Owner)
	}
	if v.Domain != "" {
		hdr.Set("X-HCP-Domain", v.Domain)
	}
	if len(v.CustomMetadata) > 0 {
		hdr.Set("X-HCP-Custom-Metadata", "true")
		anns := make([]string, 0, len(v.CustomMetadata))
		names := make([]string, 0, len(v.CustomMetadata))
		for name := range v.CustomMetadata {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			entry := v.CustomMetadata[name]
			anns = append(anns, fmt.Sprintf("%s;%d", name, len(entry.Data)))
		}
		hdr.Set("X-HCP-CustomMetadataAnnotations", strings.Join(anns, ", "))
		hdr.Set("X-HCP-CustomMetadataFirst", names[0])
	} else {
		hdr.Set("X-HCP-Custom-Metadata", "false")
	}
	if v.ETag != "" {
		hdr.Set("ETag", `"`+v.ETag+`"`)
	}
	hdr.Set("Last-Modified", v.ChangeTime.UTC().Format(http.TimeFormat))
	hdr.Set("Accept-Ranges", "bytes")
}

func (h *Handler) handleREST(w http.ResponseWriter, r *http.Request, tenantName, nsName, rawObjPath string, id AuthIdentity) {
	ns, err := h.store.ResolveNamespace(tenantName, nsName, true)
	if err != nil {
		h.writeHCPError(w, http.StatusNotFound, err.Error())
		return
	}

	q := r.URL.Query()
	reqType := strings.ToLower(q.Get("type"))

	switch r.Method {
	case http.MethodPut:
		h.handleRESTPut(w, r, ns, rawObjPath, reqType, q, id)
	case http.MethodGet:
		h.handleRESTGet(w, r, ns, rawObjPath, reqType, q)
	case http.MethodHead:
		h.handleRESTHead(w, r, ns, rawObjPath, reqType, q)
	case http.MethodPost:
		h.handleRESTPost(w, r, ns, rawObjPath, q)
	case http.MethodDelete:
		h.handleRESTDelete(w, r, ns, rawObjPath, reqType, q)
	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleRESTPut(w http.ResponseWriter, r *http.Request, ns *Namespace, rawObjPath, reqType string, q url.Values, id AuthIdentity) {
	switch reqType {
	case "directory":
		ct, err := h.store.CreateDirectory(ns, rawObjPath)
		if err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.setCommonHCPHeaders(w)
		w.Header().Set("X-HCP-Type", string(ObjectTypeDirectory))
		w.Header().Set("X-HCP-ChangeTimeMilliseconds", fmt.Sprintf("%d.00", ct.UnixMilli()))
		w.Header().Set("Location", "/rest/"+CleanObjectPath(rawObjPath))
		w.WriteHeader(http.StatusCreated)
		return

	case "custom-metadata":
		body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		if err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ann := q.Get("annotation")
		ver, err := h.store.PutCustomMetadata(ns, rawObjPath, ann, r.Header.Get("Content-Type"), body)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.WriteHeader(http.StatusCreated)
		return

	case "acl":
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		ver, err := h.store.PutACL(ns, rawObjPath, r.Header.Get("Content-Type"), body)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.WriteHeader(http.StatusCreated)
		return
	}

	// Check for server-side copy via X-HCP-CopySource header.
	if copySrc := strings.TrimSpace(r.Header.Get("X-HCP-CopySource")); copySrc != "" {
		srcNS, srcPath, err := h.resolveCopySource(ns, copySrc)
		if err != nil {
			h.writeHCPError(w, http.StatusBadRequest, err.Error())
			return
		}
		copyMeta := !strings.EqualFold(r.Header.Get("X-HCP-MetadataDirective"), "NONE")
		ver, err := h.store.CopyObject(srcNS, srcPath, ns, rawObjPath, copyMeta, id.Username)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Location", "/rest/"+ver.Path)
		w.WriteHeader(http.StatusCreated)
		return
	}

	opts := PutObjectOptions{
		ContentType: r.Header.Get("Content-Type"),
		Retention:   q.Get("retention"),
		Hold:        parseBoolParam(q.Get("hold")),
		Shred:       parseBoolParam(q.Get("shred")),
		Owner:       firstNonEmpty(q.Get("owner"), id.Username),
		Domain:      firstNonEmpty(q.Get("domain"), id.Domain),
	}
	if q.Has("index") {
		idx := parseBoolParam(q.Get("index"))
		opts.Index = &idx
	}
	if cmd5 := strings.TrimSpace(r.Header.Get("Content-MD5")); cmd5 != "" {
		raw, derr := base64.StdEncoding.DecodeString(cmd5)
		if derr != nil || len(raw) != 16 {
			h.writeHCPError(w, http.StatusBadRequest, "Invalid Content-MD5 header")
			return
		}
		opts.ExpectedMD5 = hex.EncodeToString(raw)
	}

	ver, err := h.store.PutObject(ns, rawObjPath, r.Body, r.ContentLength, opts)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.setObjectHeaders(w, ver)
	w.Header().Set("Location", "/rest/"+ver.Path)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) resolveCopySource(defaultNS *Namespace, copySrc string) (*Namespace, string, error) {
	// Formats supported:
	//   /rest/path/to/src
	//   <namespace>.<tenant>/rest/path/to/src
	//   <namespace>/<tenant>/rest/path/to/src
	decoded, err := url.PathUnescape(copySrc)
	if err == nil {
		copySrc = decoded
	}
	if strings.HasPrefix(copySrc, "/rest/") {
		return defaultNS, strings.TrimPrefix(copySrc, "/rest/"), nil
	}
	if idx := strings.Index(copySrc, "/rest/"); idx > 0 {
		prefix := strings.TrimPrefix(copySrc[:idx], "/")
		srcObjPath := copySrc[idx+len("/rest/"):]
		parts := strings.SplitN(prefix, ".", 2)
		if len(parts) == 2 {
			ns, err := h.store.ResolveNamespace(parts[1], parts[0], false)
			if err != nil {
				return nil, "", err
			}
			return ns, srcObjPath, nil
		}
		ns, err := h.store.ResolveNamespace(defaultNS.TenantName, prefix, false)
		if err != nil {
			return nil, "", err
		}
		return ns, srcObjPath, nil
	}
	return defaultNS, strings.TrimPrefix(copySrc, "/"), nil
}

func (h *Handler) handleRESTHead(w http.ResponseWriter, r *http.Request, ns *Namespace, rawObjPath, reqType string, q url.Values) {
	cleanPath := CleanObjectPath(rawObjPath)
	verID, _ := strconv.ParseUint(q.Get("version"), 10, 64)
	allowDeleted := parseBoolParam(q.Get("deleted"))

	if reqType == "custom-metadata" {
		entry, ver, err := h.store.GetCustomMetadata(ns, cleanPath, q.Get("annotation"), verID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", entry.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(entry.Data)))
		w.WriteHeader(http.StatusOK)
		return
	}

	if reqType == "acl" {
		ver, err := h.store.GetObject(ns, cleanPath, verID, allowDeleted)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		if len(ver.ACL) == 0 {
			h.writeHCPError(w, http.StatusNotFound, ErrACLNotFound.Error())
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", ver.ACLContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(ver.ACL)))
		w.WriteHeader(http.StatusOK)
		return
	}

	if reqType == "directory" || cleanPath == "" || strings.HasSuffix(rawObjPath, "/") {
		if ok, ct := h.store.IsDirectory(ns, cleanPath); ok {
			h.setCommonHCPHeaders(w)
			w.Header().Set("X-HCP-Type", string(ObjectTypeDirectory))
			w.Header().Set("X-HCP-ChangeTimeMilliseconds", fmt.Sprintf("%d.00", ct.UnixMilli()))
			w.WriteHeader(http.StatusOK)
			return
		}
		if reqType == "directory" {
			h.writeHCPError(w, http.StatusNotFound, ErrObjectNotFound.Error())
			return
		}
	}

	ver, err := h.store.GetObject(ns, cleanPath, verID, allowDeleted)
	if err != nil {
		// Fall back to directory check when path has no trailing slash.
		if ok, ct := h.store.IsDirectory(ns, cleanPath); ok {
			h.setCommonHCPHeaders(w)
			w.Header().Set("X-HCP-Type", string(ObjectTypeDirectory))
			w.Header().Set("X-HCP-ChangeTimeMilliseconds", fmt.Sprintf("%d.00", ct.UnixMilli()))
			w.WriteHeader(http.StatusOK)
			return
		}
		h.writeStoreError(w, err)
		return
	}

	h.setObjectHeaders(w, ver)
	w.Header().Set("Content-Type", ver.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(ver.Size, 10))
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRESTGet(w http.ResponseWriter, r *http.Request, ns *Namespace, rawObjPath, reqType string, q url.Values) {
	cleanPath := CleanObjectPath(rawObjPath)

	// Listing versions of a single object: GET /rest/path?version=list
	if strings.EqualFold(q.Get("version"), "list") {
		h.handleListObjectVersions(w, r, ns, cleanPath, q)
		return
	}

	verID, _ := strconv.ParseUint(q.Get("version"), 10, 64)
	allowDeleted := parseBoolParam(q.Get("deleted"))

	if reqType == "custom-metadata" {
		entry, ver, err := h.store.GetCustomMetadata(ns, cleanPath, q.Get("annotation"), verID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", entry.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(entry.Data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(entry.Data)
		return
	}

	if reqType == "acl" {
		ver, err := h.store.GetObject(ns, cleanPath, verID, allowDeleted)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		if len(ver.ACL) == 0 {
			h.writeHCPError(w, http.StatusNotFound, ErrACLNotFound.Error())
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", ver.ACLContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(ver.ACL)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ver.ACL)
		return
	}

	if reqType == "directory" || cleanPath == "" || strings.HasSuffix(rawObjPath, "/") {
		if ok, _ := h.store.IsDirectory(ns, cleanPath); ok {
			h.writeDirectoryListing(w, r, ns, cleanPath, allowDeleted, q.Has("prettyprint"))
			return
		}
		if reqType == "directory" {
			h.writeHCPError(w, http.StatusNotFound, ErrObjectNotFound.Error())
			return
		}
	}

	ver, err := h.store.GetObject(ns, cleanPath, verID, allowDeleted)
	if err != nil {
		if ok, _ := h.store.IsDirectory(ns, cleanPath); ok {
			h.writeDirectoryListing(w, r, ns, cleanPath, allowDeleted, q.Has("prettyprint"))
			return
		}
		h.writeStoreError(w, err)
		return
	}

	h.setObjectHeaders(w, ver)
	w.Header().Set("Content-Type", ver.ContentType)

	// Handle HTTP Range requests (e.g. "bytes=0-1023").
	rangeHdr := r.Header.Get("Range")
	if rangeHdr != "" {
		start, end, ok := parseByteRange(rangeHdr, ver.Size)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", ver.Size))
			h.writeHCPError(w, http.StatusRequestedRangeNotSatisfiable, "Invalid byte range")
			return
		}
		length := end - start + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, ver.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		h.writeObjectSlice(w, ns, ver, start, length)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(ver.Size, 10))
	w.WriteHeader(http.StatusOK)
	h.writeObjectSlice(w, ns, ver, 0, ver.Size)
}

func (h *Handler) writeObjectSlice(w http.ResponseWriter, ns *Namespace, ver *ObjectVersion, offset, length int64) {
	ns.Counters.Reads.Add(1)
	ns.Counters.BytesOut.Add(length)
	if length <= 0 {
		return
	}
	if ver.Discarded {
		bufPtr := copyBufPool.Get().(*[]byte)
		buf := *bufPtr
		clear(buf)
		defer copyBufPool.Put(bufPtr)
		rem := length
		for rem > 0 {
			n := int64(len(buf))
			if rem < n {
				n = rem
			}
			written, err := w.Write(buf[:n])
			if err != nil || written == 0 {
				return
			}
			rem -= int64(written)
		}
		return
	}
	if offset < int64(len(ver.Data)) {
		end := offset + length
		if end > int64(len(ver.Data)) {
			end = int64(len(ver.Data))
		}
		_, _ = w.Write(ver.Data[offset:end])
	}
}

type xmlDirectory struct {
	XMLName                xml.Name   `xml:"directory" json:"-"`
	Path                   string     `xml:"path,attr" json:"path"`
	UTF8Path               string     `xml:"utf8Path,attr" json:"utf8Path"`
	NamespaceName          string     `xml:"namespaceName,attr" json:"namespaceName"`
	ChangeTimeMilliseconds string     `xml:"changeTimeMilliseconds,attr" json:"changeTimeMilliseconds"`
	ChangeTimeString       string     `xml:"changeTimeString,attr" json:"changeTimeString"`
	Entries                []xmlEntry `xml:"entry" json:"entry"`
}

type xmlEntry struct {
	URLName                string `xml:"urlName,attr" json:"urlName"`
	UTF8Name               string `xml:"utf8Name,attr" json:"utf8Name"`
	Type                   string `xml:"type,attr" json:"type"`
	Size                   *int64 `xml:"size,attr,omitempty" json:"size,omitempty"`
	HashScheme             string `xml:"hashScheme,attr,omitempty" json:"hashScheme,omitempty"`
	Hash                   string `xml:"hash,attr,omitempty" json:"hash,omitempty"`
	Version                string `xml:"version,attr,omitempty" json:"version,omitempty"`
	Retention              string `xml:"retention,attr,omitempty" json:"retention,omitempty"`
	RetentionString        string `xml:"retentionString,attr,omitempty" json:"retentionString,omitempty"`
	RetentionClass         string `xml:"retentionClass,attr,omitempty" json:"retentionClass,omitempty"`
	Hold                   *bool  `xml:"hold,attr,omitempty" json:"hold,omitempty"`
	Shred                  *bool  `xml:"shred,attr,omitempty" json:"shred,omitempty"`
	Index                  *bool  `xml:"index,attr,omitempty" json:"index,omitempty"`
	DPL                    *int   `xml:"dpl,attr,omitempty" json:"dpl,omitempty"`
	IngestTime             string `xml:"ingestTime,attr,omitempty" json:"ingestTime,omitempty"`
	ChangeTimeMilliseconds string `xml:"changeTimeMilliseconds,attr,omitempty" json:"changeTimeMilliseconds,omitempty"`
	CustomMetadata         *bool  `xml:"customMetadata,attr,omitempty" json:"customMetadata,omitempty"`
	State                  string `xml:"state,attr,omitempty" json:"state,omitempty"`
}

func (h *Handler) writeDirectoryListing(w http.ResponseWriter, r *http.Request, ns *Namespace, cleanPath string, includeDeleted, pretty bool) {
	entries, dirChange, err := h.store.ListDirectory(ns, cleanPath, includeDeleted)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	displayPath := "/rest"
	if cleanPath != "" {
		displayPath = "/rest/" + cleanPath
	}

	doc := xmlDirectory{
		Path:                   displayPath,
		UTF8Path:               displayPath,
		NamespaceName:          ns.Name,
		ChangeTimeMilliseconds: fmt.Sprintf("%d.00", dirChange.UnixMilli()),
		ChangeTimeString:       dirChange.UTC().Format("2006-01-02T15:04:05-0000"),
		Entries:                make([]xmlEntry, 0, len(entries)),
	}
	for _, e := range entries {
		xe := xmlEntry{
			URLName:                url.PathEscape(e.Name),
			UTF8Name:               e.Name,
			Type:                   string(e.Type),
			ChangeTimeMilliseconds: fmt.Sprintf("%d.00", e.ChangeTimeMilliseconds),
			State:                  e.State,
		}
		if e.Type == ObjectTypeObject {
			sz := e.Size
			hold := e.Hold
			shred := e.Shred
			idx := e.Index
			dpl := e.DPL
			cm := e.CustomMetadata
			xe.Size = &sz
			xe.HashScheme = e.HashScheme
			xe.Hash = e.Hash
			xe.Version = strconv.FormatUint(e.VersionID, 10)
			xe.Retention = strconv.FormatInt(e.Retention, 10)
			xe.RetentionString = e.RetentionString
			xe.RetentionClass = e.RetentionClass
			xe.Hold = &hold
			xe.Shred = &shred
			xe.Index = &idx
			xe.DPL = &dpl
			xe.IngestTime = strconv.FormatInt(e.IngestTime, 10)
			xe.CustomMetadata = &cm
		}
		doc.Entries = append(doc.Entries, xe)
	}

	h.setCommonHCPHeaders(w)
	w.Header().Set("X-HCP-Type", string(ObjectTypeDirectory))
	w.Header().Set("X-HCP-ChangeTimeMilliseconds", doc.ChangeTimeMilliseconds)
	writeXMLOrJSON(w, r, http.StatusOK, doc, pretty)
}

func (h *Handler) handleListObjectVersions(w http.ResponseWriter, r *http.Request, ns *Namespace, cleanPath string, q url.Values) {
	versions, err := h.store.ListObjectVersions(ns, cleanPath)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	now := time.Now().UTC()
	displayPath := "/rest/" + cleanPath
	doc := xmlDirectory{
		Path:                   displayPath,
		UTF8Path:               displayPath,
		NamespaceName:          ns.Name,
		ChangeTimeMilliseconds: fmt.Sprintf("%d.00", now.UnixMilli()),
		ChangeTimeString:       now.Format("2006-01-02T15:04:05-0000"),
		Entries:                make([]xmlEntry, 0, len(versions)),
	}
	for _, v := range versions {
		sz := v.Size
		hold := v.Hold
		shred := v.Shred
		idx := v.Index
		dpl := v.DPL
		cm := len(v.CustomMetadata) > 0
		state := "created"
		if v.Purged {
			state = "purged"
		} else if v.Deleted {
			state = "deleted"
		}
		doc.Entries = append(doc.Entries, xmlEntry{
			URLName:                url.PathEscape(path.Base(v.Path)),
			UTF8Name:               v.Name,
			Type:                   string(ObjectTypeObject),
			Size:                   &sz,
			HashScheme:             v.HashScheme,
			Hash:                   v.HashValue,
			Version:                strconv.FormatUint(v.VersionID, 10),
			Retention:              strconv.FormatInt(v.Retention, 10),
			RetentionString:        v.RetentionString,
			RetentionClass:         v.RetentionClass,
			Hold:                   &hold,
			Shred:                  &shred,
			Index:                  &idx,
			DPL:                    &dpl,
			IngestTime:             strconv.FormatInt(v.IngestTime.Unix(), 10),
			ChangeTimeMilliseconds: fmt.Sprintf("%d.00", v.ChangeTime.UnixMilli()),
			CustomMetadata:         &cm,
			State:                  state,
		})
	}
	h.setCommonHCPHeaders(w)
	writeXMLOrJSON(w, r, http.StatusOK, doc, q.Has("prettyprint"))
}

func (h *Handler) handleRESTPost(w http.ResponseWriter, r *http.Request, ns *Namespace, rawObjPath string, q url.Values) {
	var opts UpdateSystemMetadataOptions
	if q.Has("retention") {
		v := q.Get("retention")
		opts.Retention = &v
	}
	if q.Has("hold") {
		v := parseBoolParam(q.Get("hold"))
		opts.Hold = &v
	}
	if q.Has("shred") {
		v := parseBoolParam(q.Get("shred"))
		opts.Shred = &v
	}
	if q.Has("index") {
		v := parseBoolParam(q.Get("index"))
		opts.Index = &v
	}
	if q.Has("owner") {
		v := q.Get("owner")
		opts.Owner = &v
	}
	if q.Has("domain") {
		v := q.Get("domain")
		opts.Domain = &v
	}
	ver, err := h.store.UpdateSystemMetadata(ns, rawObjPath, opts)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.setObjectHeaders(w, ver)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRESTDelete(w http.ResponseWriter, r *http.Request, ns *Namespace, rawObjPath, reqType string, q url.Values) {
	switch reqType {
	case "custom-metadata":
		if err := h.store.DeleteCustomMetadata(ns, rawObjPath, q.Get("annotation")); err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setCommonHCPHeaders(w)
		w.WriteHeader(http.StatusOK)
		return
	case "acl":
		if err := h.store.DeleteACL(ns, rawObjPath); err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setCommonHCPHeaders(w)
		w.WriteHeader(http.StatusOK)
		return
	}

	verID, _ := strconv.ParseUint(q.Get("version"), 10, 64)
	err := h.store.DeleteObject(ns, rawObjPath, DeleteOptions{
		VersionID:  verID,
		Purge:      parseBoolParam(q.Get("purge")),
		Privileged: parseBoolParam(q.Get("privileged")),
		Reason:     q.Get("reason"),
		Shred:      parseBoolParam(q.Get("shred")),
	})
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.setCommonHCPHeaders(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrObjectNotFound), errors.Is(err, ErrTenantNotFound), errors.Is(err, ErrNamespaceNotFound),
		errors.Is(err, ErrMetadataNotFound), errors.Is(err, ErrACLNotFound), errors.Is(err, ErrUserNotFound),
		errors.Is(err, ErrGroupNotFound), errors.Is(err, ErrClassNotFound):
		h.writeHCPError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrObjectExists), errors.Is(err, ErrTenantExists), errors.Is(err, ErrNamespaceExists),
		errors.Is(err, ErrDirNotEmpty), errors.Is(err, ErrTenantNotEmpty), errors.Is(err, ErrNamespaceNotEmpty),
		errors.Is(err, ErrUserExists), errors.Is(err, ErrGroupExists), errors.Is(err, ErrClassExists):
		h.writeHCPError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrUnderRetention), errors.Is(err, ErrOnHold):
		h.writeHCPError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrQuotaExceeded):
		h.writeHCPError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, ErrObjectTooLarge):
		h.writeHCPError(w, http.StatusRequestEntityTooLarge, err.Error())
	default:
		h.writeHCPError(w, http.StatusBadRequest, err.Error())
	}
}

func parseByteRange(hdr string, size int64) (int64, int64, bool) {
	if !strings.HasPrefix(hdr, "bytes=") || size <= 0 {
		return 0, 0, false
	}
	spec := strings.TrimPrefix(hdr, "bytes=")
	// Take first range if multiple specified.
	if comma := strings.IndexByte(spec, ','); comma >= 0 {
		spec = spec[:comma]
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, 0, false
	}
	startStr := strings.TrimSpace(spec[:dash])
	endStr := strings.TrimSpace(spec[dash+1:])

	if startStr == "" {
		// Suffix range: bytes=-500
		suffix, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false
		}
		if suffix > size {
			suffix = size
		}
		return size - suffix, size - 1, true
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	if endStr == "" {
		return start, size - 1, true
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || end < start {
		return 0, 0, false
	}
	if end >= size {
		end = size - 1
	}
	return start, end, true
}

func wantsJSON(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") {
		return true
	}
	if strings.Contains(accept, "application/xml") || strings.Contains(accept, "text/xml") {
		return false
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(ct, "application/json")
}

func writeXMLOrJSON(w http.ResponseWriter, r *http.Request, status int, payload any, pretty bool) {
	var buf bytes.Buffer
	if wantsJSON(r) {
		enc := json.NewEncoder(&buf)
		if pretty {
			enc.SetIndent("", "  ")
		}
		_ = enc.Encode(payload)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	} else {
		buf.WriteString(xml.Header)
		enc := xml.NewEncoder(&buf)
		if pretty {
			enc.Indent("", "  ")
		}
		_ = enc.Encode(payload)
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	}
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func parseBoolParam(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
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
