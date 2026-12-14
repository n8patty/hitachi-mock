package hcp

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MQE (Metadata Query Engine) request/response models supporting both XML and JSON.

type mqeQueryRequest struct {
	XMLName   xml.Name           `xml:"queryRequest" json:"-"`
	Object    *mqeObjectQuery    `xml:"object,omitempty" json:"object,omitempty"`
	Operation *mqeOperationQuery `xml:"operation,omitempty" json:"operation,omitempty"`
}

type mqeObjectQuery struct {
	Query             string   `xml:"query" json:"query"`
	Count             int      `xml:"count" json:"count"`
	Offset            int      `xml:"offset" json:"offset"`
	Sort              string   `xml:"sort" json:"sort"`
	ContentProperties bool     `xml:"contentProperties" json:"contentProperties"`
	ObjectProperties  string   `xml:"objectProperties" json:"objectProperties"`
	Facets            string   `xml:"facets" json:"facets"`
	Namespaces        []string `xml:"namespaces>namespace" json:"namespaces"`
	Verbose           bool     `xml:"verbose" json:"verbose"`
}

type mqeOperationQuery struct {
	Count        int               `xml:"count" json:"count"`
	SystemMeta   *mqeOpSystemMeta  `xml:"systemMetadata,omitempty" json:"systemMetadata,omitempty"`
	Verbose      bool              `xml:"verbose" json:"verbose"`
}

type mqeOpSystemMeta struct {
	ChangeTime   *mqeTimeRange `xml:"changeTime,omitempty" json:"changeTime,omitempty"`
	Namespaces   []string      `xml:"namespaces>namespace" json:"namespaces"`
	Transactions []string      `xml:"transactions>transaction" json:"transactions"`
}

type mqeTimeRange struct {
	Start int64 `xml:"start" json:"start"`
	End   int64 `xml:"end" json:"end"`
}

type mqeQueryResult struct {
	XMLName   xml.Name        `xml:"queryResult" json:"-"`
	Query     *mqeQueryEcho   `xml:"query,omitempty" json:"query,omitempty"`
	ResultSet []mqeResultItem `xml:"resultSet>object" json:"resultSet"`
	Status    mqeResultStatus `xml:"status" json:"status"`
	Facets    []mqeFacet      `xml:"facets>facet,omitempty" json:"facets,omitempty"`
}

type mqeQueryEcho struct {
	Expression string `xml:"expression,attr,omitempty" json:"expression,omitempty"`
}

type mqeResultItem struct {
	URLName                string `xml:"urlName,attr" json:"urlName"`
	UTF8Name               string `xml:"utf8Name,attr" json:"utf8Name"`
	ObjectPath             string `xml:"objectPath,attr" json:"objectPath"`
	Namespace              string `xml:"namespace,attr" json:"namespace"`
	Version                uint64 `xml:"version,attr" json:"version"`
	Operation              string `xml:"operation,attr,omitempty" json:"operation,omitempty"`
	ChangeTimeMilliseconds string `xml:"changeTimeMilliseconds,attr" json:"changeTimeMilliseconds"`
	Size                   int64  `xml:"size,attr" json:"size"`
	Hash                   string `xml:"hash,attr" json:"hash"`
	HashScheme             string `xml:"hashScheme,attr" json:"hashScheme"`
	Type                   string `xml:"type,attr" json:"type"`
	IngestTime             int64  `xml:"ingestTime,attr" json:"ingestTime"`
	Retention              int64  `xml:"retention,attr" json:"retention"`
	RetentionString        string `xml:"retentionString,attr" json:"retentionString"`
	RetentionClass         string `xml:"retentionClass,attr,omitempty" json:"retentionClass,omitempty"`
	Hold                   bool   `xml:"hold,attr" json:"hold"`
	Shred                  bool   `xml:"shred,attr" json:"shred"`
	Index                  bool   `xml:"index,attr" json:"index"`
	DPL                    int    `xml:"dpl,attr" json:"dpl"`
	CustomMetadata         bool   `xml:"customMetadata,attr" json:"customMetadata"`
	Owner                  string `xml:"owner,attr,omitempty" json:"owner,omitempty"`
}

type mqeResultStatus struct {
	TotalResults int    `xml:"totalResults,attr" json:"totalResults"`
	Results      int    `xml:"results,attr" json:"results"`
	Message      string `xml:"message,attr" json:"message"`
	Code         string `xml:"code,attr" json:"code"`
}

type mqeFacet struct {
	Property    string           `xml:"property,attr" json:"property"`
	Frequencies []mqeFacetBucket `xml:"frequency" json:"frequency"`
}

type mqeFacetBucket struct {
	Value string `xml:"value,attr" json:"value"`
	Count int    `xml:"count,attr" json:"count"`
}

func (h *Handler) handleQuery(w http.ResponseWriter, r *http.Request, hostTenant, hostNS string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		h.writeHCPError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	pretty := r.URL.Query().Has("prettyprint")

	var req mqeQueryRequest
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		cnt, _ := strconv.Atoi(q.Get("count"))
		off, _ := strconv.Atoi(q.Get("offset"))
		req.Object = &mqeObjectQuery{
			Query:  q.Get("query"),
			Count:  cnt,
			Offset: off,
			Sort:   q.Get("sort"),
			Facets: q.Get("facets"),
		}
	} else {
		if err := decodeXMLOrJSON(r, &req); err != nil {
			h.writeHCPError(w, http.StatusBadRequest, "Invalid MQE queryRequest: "+err.Error())
			return
		}
	}

	if req.Operation != nil {
		h.executeOperationQuery(w, r, hostTenant, req.Operation, pretty)
		return
	}
	if req.Object == nil {
		req.Object = &mqeObjectQuery{}
	}
	h.executeObjectQuery(w, r, hostTenant, hostNS, req.Object, pretty)
}

func (h *Handler) executeObjectQuery(w http.ResponseWriter, r *http.Request, hostTenant, hostNS string, oq *mqeObjectQuery, pretty bool) {
	count := oq.Count
	if count <= 0 {
		count = 100
	}
	if count > 10000 {
		count = 10000
	}
	offset := oq.Offset
	if offset < 0 {
		offset = 0
	}

	// Determine target namespaces.
	namespaces := h.selectQueryNamespaces(hostTenant, hostNS, oq.Namespaces)

	// Collect matching objects.
	var matched []mqeCandidate
	for _, ns := range namespaces {
		ns.IterateActiveObjects(func(v *ObjectVersion) bool {
			if matchMQEExpression(oq.Query, ns, v) {
				matched = append(matched, mqeCandidate{ns: ns, ver: v})
			}
			return true
		})
	}

	// Sort matched objects.
	sortMQECandidates(matched, oq.Sort)

	// Compute facets before pagination.
	var facets []mqeFacet
	if oq.Facets != "" {
		for _, prop := range strings.Split(oq.Facets, ",") {
			prop = strings.TrimSpace(prop)
			if prop == "" {
				continue
			}
			counts := make(map[string]int)
			for _, c := range matched {
				val := facetValue(prop, c.ns, c.ver)
				if val != "" {
					counts[val]++
				}
			}
			fb := mqeFacet{Property: prop}
			for val, cnt := range counts {
				fb.Frequencies = append(fb.Frequencies, mqeFacetBucket{Value: val, Count: cnt})
			}
			sort.Slice(fb.Frequencies, func(i, j int) bool {
				if fb.Frequencies[i].Count != fb.Frequencies[j].Count {
					return fb.Frequencies[i].Count > fb.Frequencies[j].Count
				}
				return fb.Frequencies[i].Value < fb.Frequencies[j].Value
			})
			facets = append(facets, fb)
		}
	}

	total := len(matched)
	start := offset
	if start > total {
		start = total
	}
	end := start + count
	if end > total {
		end = total
	}

	items := make([]mqeResultItem, 0, end-start)
	for _, c := range matched[start:end] {
		v := c.ver
		items = append(items, mqeResultItem{
			URLName:                fmt.Sprintf("https://%s.%s.%s/rest/%s", c.ns.Name, c.ns.TenantName, h.store.SystemName(), v.Path),
			UTF8Name:               v.Name,
			ObjectPath:             "/" + v.Path,
			Namespace:              c.ns.Name + "." + c.ns.TenantName,
			Version:                v.VersionID,
			ChangeTimeMilliseconds: fmt.Sprintf("%d.00", v.ChangeTime.UnixMilli()),
			Size:                   v.Size,
			Hash:                   v.HashValue,
			HashScheme:             v.HashScheme,
			Type:                   string(ObjectTypeObject),
			IngestTime:             v.IngestTime.Unix(),
			Retention:              v.Retention,
			RetentionString:        v.RetentionString,
			RetentionClass:         v.RetentionClass,
			Hold:                   v.Hold,
			Shred:                  v.Shred,
			Index:                  v.Index,
			DPL:                    v.DPL,
			CustomMetadata:         len(v.CustomMetadata) > 0,
			Owner:                  v.Owner,
		})
	}

	res := mqeQueryResult{
		Query:     &mqeQueryEcho{Expression: oq.Query},
		ResultSet: items,
		Status: mqeResultStatus{
			TotalResults: total,
			Results:      len(items),
			Message:      "",
			Code:         "COMPLETE",
		},
		Facets: facets,
	}
	h.setCommonHCPHeaders(w)
	writeXMLOrJSON(w, r, http.StatusOK, res, pretty)
}

func (h *Handler) executeOperationQuery(w http.ResponseWriter, r *http.Request, hostTenant string, oq *mqeOperationQuery, pretty bool) {
	count := oq.Count
	if count <= 0 {
		count = 100
	}
	events := h.store.RecentOperations()

	var nsFilter map[string]bool
	var txFilter map[string]bool
	var startMs, endMs int64
	if oq.SystemMeta != nil {
		if len(oq.SystemMeta.Namespaces) > 0 {
			nsFilter = make(map[string]bool, len(oq.SystemMeta.Namespaces))
			for _, n := range oq.SystemMeta.Namespaces {
				nsFilter[strings.ToLower(n)] = true
			}
		}
		if len(oq.SystemMeta.Transactions) > 0 {
			txFilter = make(map[string]bool, len(oq.SystemMeta.Transactions))
			for _, tx := range oq.SystemMeta.Transactions {
				txFilter[strings.ToUpper(tx)] = true
			}
		}
		if oq.SystemMeta.ChangeTime != nil {
			startMs = oq.SystemMeta.ChangeTime.Start
			endMs = oq.SystemMeta.ChangeTime.End
			// Allow seconds or milliseconds seamlessly.
			if startMs > 0 && startMs < 1e11 {
				startMs *= 1000
			}
			if endMs > 0 && endMs < 1e11 {
				endMs *= 1000
			}
		}
	}

	var matched []OperationEvent
	for _, ev := range events {
		if hostTenant != "" && hostTenant != h.store.DefaultTenant() && ev.Tenant != hostTenant && len(nsFilter) == 0 {
			continue
		}
		if len(nsFilter) > 0 {
			full := strings.ToLower(ev.Namespace + "." + ev.Tenant)
			if !nsFilter[full] && !nsFilter[strings.ToLower(ev.Namespace)] {
				continue
			}
		}
		if len(txFilter) > 0 {
			op := strings.ToUpper(ev.Operation)
			// Map HCP transaction aliases (create->CREATED, delete->DELETED, purge->PURGED).
			if !txFilter[op] && !txFilter[strings.TrimSuffix(op, "D")] && !txFilter[strings.TrimSuffix(op, "ED")] {
				continue
			}
		}
		if startMs > 0 && ev.ChangeTimeMilliseconds < startMs {
			continue
		}
		if endMs > 0 && ev.ChangeTimeMilliseconds > endMs {
			continue
		}
		matched = append(matched, ev)
	}

	total := len(matched)
	if len(matched) > count {
		matched = matched[:count]
	}

	items := make([]mqeResultItem, 0, len(matched))
	for _, ev := range matched {
		items = append(items, mqeResultItem{
			URLName:                fmt.Sprintf("https://%s.%s.%s/rest%s", ev.Namespace, ev.Tenant, h.store.SystemName(), ev.ObjectPath),
			UTF8Name:               ev.UTF8Name,
			ObjectPath:             ev.ObjectPath,
			Namespace:              ev.Namespace + "." + ev.Tenant,
			Version:                ev.VersionID,
			Operation:              ev.Operation,
			ChangeTimeMilliseconds: fmt.Sprintf("%d.00", ev.ChangeTimeMilliseconds),
			Size:                   ev.Size,
			Hash:                   ev.Hash,
			HashScheme:             ev.HashScheme,
			Type:                   string(ev.Type),
			IngestTime:             ev.IngestTime,
			Retention:              ev.Retention,
			RetentionString:        ev.RetentionString,
			RetentionClass:         ev.RetentionClass,
			Hold:                   ev.Hold,
			Shred:                  ev.Shred,
			CustomMetadata:         ev.CustomMetadata,
			Owner:                  ev.Owner,
		})
	}

	res := mqeQueryResult{
		ResultSet: items,
		Status: mqeResultStatus{
			TotalResults: total,
			Results:      len(items),
			Code:         "COMPLETE",
		},
	}
	h.setCommonHCPHeaders(w)
	writeXMLOrJSON(w, r, http.StatusOK, res, pretty)
}

func (h *Handler) selectQueryNamespaces(hostTenant, hostNS string, requested []string) []*Namespace {
	var out []*Namespace
	if len(requested) > 0 {
		for _, spec := range requested {
			parts := strings.SplitN(spec, ".", 2)
			if len(parts) == 2 {
				if ns, err := h.store.ResolveNamespace(parts[1], parts[0], false); err == nil {
					out = append(out, ns)
				}
			} else if hostTenant != "" {
				if ns, err := h.store.ResolveNamespace(hostTenant, parts[0], false); err == nil {
					out = append(out, ns)
				}
			}
		}
		return out
	}
	if hostTenant != "" && hostNS != "" {
		if ns, err := h.store.ResolveNamespace(hostTenant, hostNS, false); err == nil {
			return []*Namespace{ns}
		}
	}
	tenants := h.store.ListTenants()
	for _, t := range tenants {
		if hostTenant != "" && hostTenant != "admin" && t.Name != hostTenant {
			continue
		}
		t.mu.RLock()
		for _, ns := range t.Namespaces {
			out = append(out, ns)
		}
		t.mu.RUnlock()
	}
	return out
}

// matchMQEExpression evaluates HCP MQE expressions supporting AND/OR/NOT, field:value,
// wildcards (*), range filters [a TO b], and custom metadata substring matches.
func matchMQEExpression(expr string, ns *Namespace, v *ObjectVersion) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "*" || expr == "*:*" {
		return true
	}

	// Split on top-level OR first.
	orBranches := splitQueryLogical(expr, "OR")
	for _, branch := range orBranches {
		andTerms := splitQueryLogical(branch, "AND")
		allMatch := true
		for _, term := range andTerms {
			term = strings.TrimSpace(term)
			if term == "" {
				continue
			}
			negate := false
			if strings.HasPrefix(term, "NOT ") || strings.HasPrefix(term, "-") {
				negate = true
				term = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(term, "NOT "), "-"))
			}
			ok := matchSingleMQETerm(term, ns, v)
			if negate {
				ok = !ok
			}
			if !ok {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func splitQueryLogical(expr, op string) []string {
	sep := " " + op + " "
	var parts []string
	depth := 0
	inBracket := false
	inQuote := false
	start := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '"', '\'':
			inQuote = !inQuote
		case '[':
			if !inQuote {
				inBracket = true
			}
		case ']':
			if !inQuote {
				inBracket = false
			}
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote && depth > 0 {
				depth--
			}
		}
		if !inQuote && !inBracket && depth == 0 && i+len(sep) <= len(expr) && expr[i:i+len(sep)] == sep {
			parts = append(parts, expr[start:i])
			i += len(sep) - 1
			start = i + 1
		}
	}
	parts = append(parts, expr[start:])
	return parts
}

func matchSingleMQETerm(term string, ns *Namespace, v *ObjectVersion) bool {
	term = strings.Trim(term, "() ")
	colon := strings.IndexByte(term, ':')
	if colon < 0 {
		// Free-text match against path, name, or custom metadata content.
		needle := strings.ToLower(strings.Trim(term, `"'`))
		if strings.Contains(strings.ToLower(v.Path), needle) || strings.Contains(strings.ToLower(v.Name), needle) {
			return true
		}
		for _, cm := range v.CustomMetadata {
			if strings.Contains(strings.ToLower(string(cm.Data)), needle) {
				return true
			}
		}
		return false
	}

	field := strings.ToLower(strings.TrimSpace(term[:colon]))
	val := strings.TrimSpace(term[colon+1:])
	valClean := strings.Trim(val, `"'`)

	switch field {
	case "namespace":
		full := ns.Name + "." + ns.TenantName
		return matchWildcard(valClean, full) || matchWildcard(valClean, ns.Name)
	case "objectpath", "urlname":
		return matchWildcard(valClean, "/"+v.Path) || matchWildcard(valClean, v.Path)
	case "utf8name", "name":
		return matchWildcard(valClean, v.Name)
	case "hash":
		return strings.EqualFold(valClean, v.HashValue)
	case "hashscheme":
		return strings.EqualFold(valClean, v.HashScheme)
	case "hold":
		return strconv.FormatBool(v.Hold) == strings.ToLower(valClean)
	case "shred":
		return strconv.FormatBool(v.Shred) == strings.ToLower(valClean)
	case "index":
		return strconv.FormatBool(v.Index) == strings.ToLower(valClean)
	case "owner":
		return matchWildcard(valClean, v.Owner)
	case "retentionclass":
		return matchWildcard(valClean, v.RetentionClass)
	case "retention":
		return matchIntRangeOrExact(val, v.Retention)
	case "size":
		return matchIntRangeOrExact(val, v.Size)
	case "ingesttime":
		return matchIntRangeOrExact(val, v.IngestTime.Unix())
	case "changetimemilliseconds":
		return matchIntRangeOrExact(val, v.ChangeTime.UnixMilli())
	case "custommetadata":
		if strings.EqualFold(valClean, "true") {
			return len(v.CustomMetadata) > 0
		}
		if strings.EqualFold(valClean, "false") {
			return len(v.CustomMetadata) == 0
		}
		needle := strings.ToLower(valClean)
		// Also support simple HCP xpath-ish syntax like department[value = 'Cardiology']
		if lb := strings.IndexByte(needle, '['); lb > 0 {
			tag := needle[:lb]
			inner := strings.Trim(needle[lb+1:], "] ")
			if eq := strings.IndexByte(inner, '='); eq > 0 {
				expected := strings.Trim(inner[eq+1:], " '\"`")
				for _, cm := range v.CustomMetadata {
					low := strings.ToLower(string(cm.Data))
					if strings.Contains(low, tag) && strings.Contains(low, expected) {
						return true
					}
				}
				return false
			}
		}
		for ann, cm := range v.CustomMetadata {
			if strings.EqualFold(ann, needle) || strings.Contains(strings.ToLower(string(cm.Data)), needle) {
				return true
			}
		}
		return false
	case "custommetadataannotation":
		_, ok := v.CustomMetadata[valClean]
		return ok
	default:
		// Fallback: search custom metadata XML/JSON for tag/value.
		for _, cm := range v.CustomMetadata {
			low := strings.ToLower(string(cm.Data))
			if strings.Contains(low, field) && strings.Contains(low, strings.ToLower(valClean)) {
				return true
			}
		}
		return false
	}
}

func matchWildcard(pattern, value string) bool {
	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)
	if pattern == "*" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == value
	}
	ok, err := path.Match(pattern, value)
	if err == nil && ok {
		return true
	}
	// Fallback prefix/suffix glob matching across slashes.
	if strings.HasPrefix(pattern, "*") && strings.HasSuffix(pattern, "*") {
		return strings.Contains(value, strings.Trim(pattern, "*"))
	}
	if strings.HasPrefix(pattern, "*") {
		return strings.HasSuffix(value, strings.TrimPrefix(pattern, "*"))
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

func matchIntRangeOrExact(spec string, actual int64) bool {
	s := strings.TrimSpace(spec)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		parts := strings.Split(inner, " TO ")
		if len(parts) != 2 {
			parts = strings.Split(inner, " to ")
		}
		if len(parts) == 2 {
			loStr := strings.TrimSpace(parts[0])
			hiStr := strings.TrimSpace(parts[1])
			if loStr != "*" {
				if lo, err := parseIntOrTime(loStr); err == nil && actual < lo {
					return false
				}
			}
			if hiStr != "*" {
				if hi, err := parseIntOrTime(hiStr); err == nil && actual > hi {
					return false
				}
			}
			return true
		}
	}
	if n, err := parseIntOrTime(strings.Trim(s, `"'`)); err == nil {
		return actual == n
	}
	return false
}

func parseIntOrTime(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	t := parseFlexibleTime(s, time.Time{})
	if !t.IsZero() {
		return t.Unix(), nil
	}
	return 0, fmt.Errorf("not an int or time")
}

type mqeCandidate struct {
	ns  *Namespace
	ver *ObjectVersion
}

func sortMQECandidates(items []mqeCandidate, sortSpec string) {
	if len(items) < 2 {
		return
	}
	field := "changetimemilliseconds"
	desc := true
	if sortSpec != "" {
		// HCP format: "size+desc" or "utf8Name asc" or "ingestTime+asc"
		s := strings.TrimSpace(sortSpec)
		if idx := strings.IndexAny(s, "+ "); idx > 0 {
			field = strings.ToLower(strings.TrimSpace(s[:idx]))
			dir := strings.ToLower(strings.TrimSpace(s[idx+1:]))
			desc = dir == "desc" || dir == "descending"
		} else {
			field = strings.ToLower(s)
			desc = false
		}
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i].ver, items[j].ver
		var cmp int
		switch field {
		case "size":
			cmp = cmpInt64(a.Size, b.Size)
		case "ingesttime":
			cmp = cmpInt64(a.IngestTime.UnixNano(), b.IngestTime.UnixNano())
		case "utf8name", "name":
			cmp = strings.Compare(a.Name, b.Name)
		case "objectpath", "urlname":
			cmp = strings.Compare(a.Path, b.Path)
		case "version":
			if a.VersionID < b.VersionID {
				cmp = -1
			} else if a.VersionID > b.VersionID {
				cmp = 1
			}
		case "retention":
			cmp = cmpInt64(a.Retention, b.Retention)
		default: // changetimemilliseconds
			cmp = cmpInt64(a.ChangeTime.UnixMilli(), b.ChangeTime.UnixMilli())
		}
		if cmp == 0 {
			cmp = strings.Compare(a.Path, b.Path)
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func facetValue(prop string, ns *Namespace, v *ObjectVersion) string {
	switch strings.ToLower(prop) {
	case "namespace":
		return ns.Name + "." + ns.TenantName
	case "hold":
		return strconv.FormatBool(v.Hold)
	case "shred":
		return strconv.FormatBool(v.Shred)
	case "retentionclass":
		return v.RetentionClass
	case "custommetadata":
		return strconv.FormatBool(len(v.CustomMetadata) > 0)
	case "owner":
		return v.Owner
	default:
		return ""
	}
}
