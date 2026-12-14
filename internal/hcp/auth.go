package hcp

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"

	"hitachi-mock/internal/config"
)

// AuthIdentity describes an authenticated HCP caller.
type AuthIdentity struct {
	Username string
	Domain   string
	Scheme   string // "HCP", "AD", "Basic", "AWS", "Anonymous"
	IsAdmin  bool
}

// ComputeHCPToken returns "<base64(username)>:<md5(password)>" as required by HCP Classic.
func ComputeHCPToken(username, password string) string {
	b64User := base64.StdEncoding.EncodeToString([]byte(username))
	sum := md5.Sum([]byte(password))
	return b64User + ":" + hex.EncodeToString(sum[:])
}

// MD5Hex returns the lowercase 32-char MD5 hex digest of s.
func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Authenticate validates an HCP request according to the configured AuthMode.
// Supports:
//   - Authorization: HCP <base64(user)>:<md5(pass)>
//   - Cookie: hcp-ns-auth=<base64(user)>:<md5(pass)>
//   - Authorization: AD <user>:<pass>
//   - Authorization: Basic <base64(user:pass)>
//   - Authorization: AWS <accessKey>:<sig> / AWS4-HMAC-SHA256 ...
func (s *Store) Authenticate(r *http.Request, tenantName string) (AuthIdentity, int, string) {
	if s.authMode == config.AuthNone {
		return AuthIdentity{Username: s.defaultUser, Scheme: "Anonymous", IsAdmin: true}, http.StatusOK, ""
	}

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr == "" {
		if c, err := r.Cookie("hcp-ns-auth"); err == nil && c.Value != "" {
			authHdr = "HCP " + c.Value
		}
	}

	if authHdr == "" {
		return AuthIdentity{}, http.StatusForbidden, "Authentication required"
	}

	spaceIdx := strings.IndexByte(authHdr, ' ')
	if spaceIdx <= 0 {
		return AuthIdentity{}, http.StatusForbidden, "Malformed Authorization header"
	}
	scheme := authHdr[:spaceIdx]
	cred := strings.TrimSpace(authHdr[spaceIdx+1:])

	switch strings.ToUpper(scheme) {
	case "HCP":
		return s.verifyHCPToken(cred, tenantName)
	case "AD":
		return s.verifyADCred(cred, tenantName)
	case "BASIC":
		return s.verifyBasicCred(cred, tenantName)
	case "AWS", "AWS4-HMAC-SHA256":
		return s.verifyAWSCred(scheme, cred, tenantName)
	default:
		return AuthIdentity{}, http.StatusForbidden, "Unsupported authentication scheme"
	}
}

func (s *Store) verifyHCPToken(token, tenantName string) (AuthIdentity, int, string) {
	colon := strings.IndexByte(token, ':')
	if colon <= 0 || colon == len(token)-1 {
		return AuthIdentity{}, http.StatusForbidden, "Invalid HCP token format (expected base64(user):md5(password))"
	}
	b64User := token[:colon]
	md5Pass := strings.ToLower(token[colon+1:])

	rawUser, err := base64.StdEncoding.DecodeString(b64User)
	if err != nil || len(rawUser) == 0 {
		return AuthIdentity{}, http.StatusForbidden, "Invalid base64 username in HCP token"
	}
	if len(md5Pass) != 32 || !isHexString(md5Pass) {
		return AuthIdentity{}, http.StatusForbidden, "Invalid MD5 password digest in HCP token"
	}

	username := string(rawUser)
	return s.checkUserPasswordMD5(username, md5Pass, "HCP", tenantName)
}

func (s *Store) verifyADCred(cred, tenantName string) (AuthIdentity, int, string) {
	colon := strings.IndexByte(cred, ':')
	if colon <= 0 {
		return AuthIdentity{}, http.StatusForbidden, "Invalid AD credentials format"
	}
	user := cred[:colon]
	pass := cred[colon+1:]
	domain := ""
	if at := strings.IndexByte(user, '@'); at > 0 {
		domain = user[at+1:]
		user = user[:at]
	} else if bs := strings.IndexByte(user, '\\'); bs > 0 {
		domain = user[:bs]
		user = user[bs+1:]
	}
	id, code, msg := s.checkUserPasswordMD5(user, MD5Hex(pass), "AD", tenantName)
	id.Domain = domain
	return id, code, msg
}

func (s *Store) verifyBasicCred(b64, tenantName string) (AuthIdentity, int, string) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return AuthIdentity{}, http.StatusForbidden, "Invalid Basic auth encoding"
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 || parts[0] == "" {
		return AuthIdentity{}, http.StatusForbidden, "Invalid Basic credentials"
	}
	return s.checkUserPasswordMD5(parts[0], MD5Hex(parts[1]), "Basic", tenantName)
}

func (s *Store) verifyAWSCred(scheme, cred, tenantName string) (AuthIdentity, int, string) {
	var accessKey string
	if strings.EqualFold(scheme, "AWS") {
		if colon := strings.IndexByte(cred, ':'); colon > 0 {
			accessKey = cred[:colon]
		}
	} else {
		// AWS4-HMAC-SHA256 Credential=<accessKey>/...
		for _, part := range strings.Split(cred, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, "Credential=") {
				v := strings.TrimPrefix(p, "Credential=")
				if slash := strings.IndexByte(v, '/'); slash > 0 {
					accessKey = v[:slash]
				} else {
					accessKey = v
				}
				break
			}
		}
	}
	if accessKey == "" {
		return AuthIdentity{}, http.StatusForbidden, "Invalid AWS Authorization header"
	}
	// HCP HS3 access keys are Base64(username).
	username := accessKey
	if raw, err := base64.StdEncoding.DecodeString(accessKey); err == nil && len(raw) > 0 {
		username = string(raw)
	}
	if s.authMode == config.AuthStrict {
		if _, ok := s.lookupUser(username, tenantName); !ok && username != s.defaultUser {
			return AuthIdentity{}, http.StatusForbidden, "Unknown HS3 access key"
		}
	}
	return AuthIdentity{Username: username, Scheme: "AWS", IsAdmin: username == s.defaultUser}, http.StatusOK, ""
}

func (s *Store) checkUserPasswordMD5(username, md5Pass, scheme, tenantName string) (AuthIdentity, int, string) {
	// Check global default admin user first.
	if username == s.defaultUser {
		if md5Pass == s.defaultPassMD5 {
			return AuthIdentity{Username: username, Scheme: scheme, IsAdmin: true}, http.StatusOK, ""
		}
		return AuthIdentity{}, http.StatusForbidden, "Invalid credentials"
	}

	// Check tenant user store.
	if u, ok := s.lookupUser(username, tenantName); ok {
		if !u.Enabled {
			return AuthIdentity{}, http.StatusForbidden, "User account is disabled"
		}
		if u.PasswordMD5 != "" && u.PasswordMD5 != md5Pass {
			return AuthIdentity{}, http.StatusForbidden, "Invalid credentials"
		}
		isAdmin := false
		for _, role := range u.Roles {
			if strings.EqualFold(role, "ADMINISTRATOR") || strings.EqualFold(role, "SECURITY") {
				isAdmin = true
				break
			}
		}
		return AuthIdentity{Username: username, Scheme: scheme, IsAdmin: isAdmin}, http.StatusOK, ""
	}

	if s.authMode == config.AuthStrict {
		return AuthIdentity{}, http.StatusForbidden, "Invalid username or password"
	}
	// Permissive mode: well-formed credentials for unseeded users are accepted.
	return AuthIdentity{Username: username, Scheme: scheme, IsAdmin: true}, http.StatusOK, ""
}

func (s *Store) lookupUser(username, tenantName string) (*UserAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tenantName != "" {
		if t, ok := s.tenants[tenantName]; ok {
			t.mu.RLock()
			u, found := t.Users[username]
			t.mu.RUnlock()
			if found {
				return u, true
			}
		}
	}
	for _, t := range s.tenants {
		t.mu.RLock()
		u, found := t.Users[username]
		t.mu.RUnlock()
		if found {
			return u, true
		}
	}
	return nil, false
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
