package hcp

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	RetentionDeletionAllowed    int64 = 0
	RetentionDeletionProhibited int64 = -1
	RetentionInitialUnspecified int64 = -2
)

// ParseRetention evaluates an HCP Classic retention specification:
//   - "0" -> Deletion Allowed
//   - "-1" -> Deletion Prohibited
//   - "-2" -> Initial Unspecified
//   - "<epoch seconds>" -> absolute Unix timestamp
//   - "A+10d", "A+2y+6M", "A+1w+12h+30m+5s" -> offset relative to now
//   - "R+30d" -> offset relative to currentRetention (if > 0) or now
//   - "C+<className>" -> named retention class configured on the namespace
func ParseRetention(spec string, now time.Time, currentRetention int64, classes map[string]*RetentionClass) (retVal int64, className string, err error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return RetentionDeletionAllowed, "", nil
	}

	// Check special numeric / epoch forms first.
	if n, nerr := strconv.ParseInt(s, 10, 64); nerr == nil {
		if n < -2 {
			return 0, "", fmt.Errorf("invalid retention value %q", spec)
		}
		return n, "", nil
	}

	// Named retention class: "C+<name>" (or "C <name>" when '+' was URL-decoded to space)
	if strings.HasPrefix(s, "C+") || strings.HasPrefix(s, "C ") {
		cname := strings.TrimSpace(s[2:])
		if classes == nil {
			return 0, "", fmt.Errorf("retention class %q not found", cname)
		}
		rc, ok := classes[cname]
		if !ok {
			return 0, "", fmt.Errorf("retention class %q not found", cname)
		}
		v, _, err := ParseRetention(rc.Value, now, currentRetention, nil)
		if err != nil {
			return 0, "", fmt.Errorf("retention class %q has invalid value %q: %w", cname, rc.Value, err)
		}
		return v, cname, nil
	}

	// Offset from current time ("A+...") or from current retention ("R+...").
	// Note: URL query decoding converts literal '+' into ' ', so normalize spaces back to '+'.
	if len(s) >= 2 && (s[0] == 'A' || s[0] == 'R') && (s[1] == '+' || s[1] == '-' || s[1] == ' ') {
		base := now.UTC()
		if s[0] == 'R' && currentRetention > 0 {
			base = time.Unix(currentRetention, 0).UTC()
		}
		offsetExpr := strings.ReplaceAll(s[1:], " ", "+")
		t, err := applyRetentionOffset(base, offsetExpr)
		if err != nil {
			return 0, "", err
		}
		return t.Unix(), "", nil
	}

	// ISO-8601 date-time string fallback (HCP supports YYYY-MM-DDThh:mm:ssZ / offset)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02"} {
		if t, terr := time.Parse(layout, s); terr == nil {
			return t.Unix(), "", nil
		}
	}

	// Also allow direct retention class name lookup without "C+" prefix
	if classes != nil {
		if rc, ok := classes[s]; ok {
			v, _, err := ParseRetention(rc.Value, now, currentRetention, nil)
			if err != nil {
				return 0, "", err
			}
			return v, s, nil
		}
	}

	return 0, "", fmt.Errorf("invalid retention specification %q", spec)
}

func applyRetentionOffset(base time.Time, expr string) (time.Time, error) {
	t := base
	i := 0
	for i < len(expr) {
		sign := 1
		switch expr[i] {
		case '+':
			sign = 1
			i++
		case '-':
			sign = -1
			i++
		default:
			return time.Time{}, fmt.Errorf("expected '+' or '-' in retention offset %q", expr)
		}
		numStart := i
		for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
			i++
		}
		if numStart == i || i >= len(expr) {
			return time.Time{}, fmt.Errorf("invalid retention offset token in %q", expr)
		}
		val, err := strconv.Atoi(expr[numStart:i])
		if err != nil {
			return time.Time{}, err
		}
		val *= sign
		unit := expr[i]
		i++
		switch unit {
		case 'y':
			t = t.AddDate(val, 0, 0)
		case 'M':
			t = t.AddDate(0, val, 0)
		case 'w':
			t = t.AddDate(0, 0, val*7)
		case 'd':
			t = t.AddDate(0, 0, val)
		case 'h':
			t = t.Add(time.Duration(val) * time.Hour)
		case 'm':
			t = t.Add(time.Duration(val) * time.Minute)
		case 's':
			t = t.Add(time.Duration(val) * time.Second)
		default:
			return time.Time{}, fmt.Errorf("unknown retention unit %q in %q", string(unit), expr)
		}
	}
	return t, nil
}

// FormatRetentionString produces the authentic HCP X-HCP-RetentionString header value.
func FormatRetentionString(ret int64, className string) string {
	switch ret {
	case RetentionDeletionAllowed:
		return "Deletion Allowed"
	case RetentionDeletionProhibited:
		return "Deletion Prohibited"
	case RetentionInitialUnspecified:
		return "Initial Unspecified"
	default:
		ts := time.Unix(ret, 0).UTC().Format("2006-01-02T15:04:05-0000")
		if className != "" {
			return fmt.Sprintf("C+%s (%s)", className, ts)
		}
		return ts
	}
}

// IsUnderRetention reports whether an object cannot be deleted normally at time now.
func IsUnderRetention(ret int64, now time.Time) bool {
	if ret == RetentionDeletionProhibited {
		return true
	}
	if ret > 0 && now.Unix() < ret {
		return true
	}
	return false
}

// ParseQuotaBytes converts an HCP quota string like "500.00 GB", "10 TB", "None",
// or raw integer bytes into a byte limit (0 means unlimited).
func ParseQuotaBytes(s string) (int64, error) {
	q := strings.TrimSpace(s)
	if q == "" || strings.EqualFold(q, "none") || strings.EqualFold(q, "unlimited") || q == "0" {
		return 0, nil
	}
	parts := strings.Fields(q)
	if len(parts) == 1 {
		// Might be raw bytes or concatenated like "500GB"
		if n, err := strconv.ParseInt(parts[0], 10, 64); err == nil {
			return n, nil
		}
		idx := 0
		for idx < len(parts[0]) && ((parts[0][idx] >= '0' && parts[0][idx] <= '9') || parts[0][idx] == '.') {
			idx++
		}
		if idx == 0 || idx == len(parts[0]) {
			return 0, fmt.Errorf("invalid quota %q", s)
		}
		parts = []string{parts[0][:idx], parts[0][idx:]}
	}
	val, err := strconv.ParseFloat(parts[0], 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid quota numeric value %q", s)
	}
	unit := strings.ToUpper(parts[1])
	var mult float64
	switch unit {
	case "B", "BYTES":
		mult = 1
	case "KB", "KIB":
		mult = 1024
	case "MB", "MIB":
		mult = 1024 * 1024
	case "GB", "GIB":
		mult = 1024 * 1024 * 1024
	case "TB", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	case "PB", "PIB":
		mult = 1024 * 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("unknown quota unit %q", parts[1])
	}
	return int64(val * mult), nil
}
