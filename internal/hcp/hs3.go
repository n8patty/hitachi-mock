package hcp

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Lightweight HCP HS3 (S3-compatible) API backed by the exact same sharded HCP Store.
// Mounted under /hs3/... so S3-style HCP Classic scripts share tenants, namespaces, and objects.

type s3ListBucketsResult struct {
	XMLName xml.Name   `xml:"ListAllMyBucketsResult"`
	Xmlns   string     `xml:"xmlns,attr"`
	Owner   s3Owner    `xml:"Owner"`
	Buckets []s3Bucket `xml:"Buckets>Bucket"`
}

type s3Owner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type s3Bucket struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

type s3ListObjectsV2Result struct {
	XMLName               xml.Name          `xml:"ListBucketResult"`
	Xmlns                 string            `xml:"xmlns,attr"`
	Name                  string            `xml:"Name"`
	Prefix                string            `xml:"Prefix"`
	KeyCount              int               `xml:"KeyCount"`
	MaxKeys               int               `xml:"MaxKeys"`
	IsTruncated           bool              `xml:"IsTruncated"`
	NextContinuationToken string            `xml:"NextContinuationToken,omitempty"`
	Contents              []s3ObjectSummary `xml:"Contents"`
	CommonPrefixes        []s3CommonPrefix  `xml:"CommonPrefixes,omitempty"`
}

type s3ObjectSummary struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type s3CommonPrefix struct {
	Prefix string `xml:"Prefix"`
}

func (h *Handler) handleHS3(w http.ResponseWriter, r *http.Request, tenantName string, id AuthIdentity) {
	if tenantName == "" {
		tenantName = h.store.DefaultTenant()
	}
	sub := strings.TrimPrefix(r.URL.Path, "/hs3")
	sub = strings.TrimPrefix(sub, "/")

	w.Header().Set("x-amz-request-id", strconv.FormatInt(time.Now().UnixNano(), 16))
	h.setCommonHCPHeaders(w)

	// GET /hs3 or /hs3/ -> ListBuckets
	if sub == "" {
		if r.Method != http.MethodGet {
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t, err := h.store.GetTenant(tenantName)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		t.mu.RLock()
		res := s3ListBucketsResult{
			Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
			Owner: s3Owner{ID: id.Username, DisplayName: id.Username},
		}
		for _, ns := range t.Namespaces {
			res.Buckets = append(res.Buckets, s3Bucket{
				Name:         ns.Name,
				CreationDate: ns.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
		t.mu.RUnlock()
		sort.Slice(res.Buckets, func(i, j int) bool { return res.Buckets[i].Name < res.Buckets[j].Name })
		writeS3XML(w, http.StatusOK, res)
		return
	}

	var bucket, key string
	if slash := strings.IndexByte(sub, '/'); slash < 0 {
		bucket = sub
	} else {
		bucket = sub[:slash]
		key = sub[slash+1:]
	}

	// Bucket-level operations
	if key == "" {
		switch r.Method {
		case http.MethodPut:
			if _, err := h.store.CreateNamespace(tenantName, bucket, nil); err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			if err := h.store.DeleteNamespace(tenantName, bucket); err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodHead:
			if _, err := h.store.ResolveNamespace(tenantName, bucket, false); err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			ns, err := h.store.ResolveNamespace(tenantName, bucket, true)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			h.handleHS3ListObjects(w, r, ns)
		default:
			h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	// Object-level operations mapped onto the same HCP namespace store.
	ns, err := h.store.ResolveNamespace(tenantName, bucket, true)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if copySrc := strings.TrimSpace(r.Header.Get("x-amz-copy-source")); copySrc != "" {
			copySrc = strings.TrimPrefix(copySrc, "/")
			srcBucket, srcKey, ok := strings.Cut(copySrc, "/")
			if !ok {
				h.writeHCPError(w, http.StatusBadRequest, "invalid x-amz-copy-source")
				return
			}
			srcNS, err := h.store.ResolveNamespace(tenantName, srcBucket, false)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			ver, err := h.store.CopyObject(srcNS, srcKey, ns, key, true, id.Username)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			writeS3XML(w, http.StatusOK, struct {
				XMLName      xml.Name `xml:"CopyObjectResult"`
				ETag         string   `xml:"ETag"`
				LastModified string   `xml:"LastModified"`
			}{ETag: `"` + ver.ETag + `"`, LastModified: ver.ChangeTime.UTC().Format(time.RFC3339)})
			return
		}
		ver, err := h.store.PutObject(ns, key, r.Body, r.ContentLength, PutObjectOptions{
			ContentType: r.Header.Get("Content-Type"),
			Owner:       id.Username,
		})
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		w.Header().Set("ETag", `"`+ver.ETag+`"`)
		w.Header().Set("x-amz-version-id", strconv.FormatUint(ver.VersionID, 10))
		w.WriteHeader(http.StatusOK)

	case http.MethodHead:
		ver, err := h.store.GetObject(ns, key, 0, false)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", ver.ContentType)
		w.Header().Set("Content-Length", strconv.FormatInt(ver.Size, 10))
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		ver, err := h.store.GetObject(ns, key, 0, false)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.setObjectHeaders(w, ver)
		w.Header().Set("Content-Type", ver.ContentType)
		if rangeHdr := r.Header.Get("Range"); rangeHdr != "" {
			start, end, ok := parseByteRange(rangeHdr, ver.Size)
			if !ok {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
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

	case http.MethodDelete:
		err := h.store.DeleteObject(ns, key, DeleteOptions{})
		if err != nil && err != ErrObjectNotFound {
			h.writeStoreError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *Handler) handleHS3ListObjects(w http.ResponseWriter, r *http.Request, ns *Namespace) {
	q := r.URL.Query()
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	maxKeys, _ := strconv.Atoi(q.Get("max-keys"))
	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}
	contToken := q.Get("continuation-token")
	if contToken == "" {
		contToken = q.Get("marker")
	}

	var objs []*ObjectVersion
	ns.IterateActiveObjects(func(v *ObjectVersion) bool {
		if prefix == "" || strings.HasPrefix(v.Path, prefix) {
			objs = append(objs, v)
		}
		return true
	})
	sort.Slice(objs, func(i, j int) bool { return objs[i].Path < objs[j].Path })

	res := s3ListObjectsV2Result{
		Xmlns:   "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:    ns.Name,
		Prefix:  prefix,
		MaxKeys: maxKeys,
	}
	seenPrefixes := make(map[string]bool)
	for _, v := range objs {
		if contToken != "" && v.Path <= contToken {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(v.Path, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := prefix + rest[:idx+len(delimiter)]
				if !seenPrefixes[cp] {
					seenPrefixes[cp] = true
					res.CommonPrefixes = append(res.CommonPrefixes, s3CommonPrefix{Prefix: cp})
				}
				continue
			}
		}
		if len(res.Contents) >= maxKeys {
			res.IsTruncated = true
			res.NextContinuationToken = res.Contents[len(res.Contents)-1].Key
			break
		}
		res.Contents = append(res.Contents, s3ObjectSummary{
			Key:          v.Path,
			LastModified: v.ChangeTime.UTC().Format(time.RFC3339),
			ETag:         `"` + v.ETag + `"`,
			Size:         v.Size,
			StorageClass: "STANDARD",
		})
	}
	res.KeyCount = len(res.Contents) + len(res.CommonPrefixes)
	writeS3XML(w, http.StatusOK, res)
}

func writeS3XML(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	_ = xml.NewEncoder(&buf).Encode(payload)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
