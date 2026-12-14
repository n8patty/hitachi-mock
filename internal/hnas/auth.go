package hnas

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"hitachi-mock/internal/config"
)

// AuthContext describes the authenticated HNAS caller.
type AuthContext struct {
	Principal string
	Role      string
	Method    string // "api-key", "subsystem-headers", "basic", "session", "anonymous"
}

// Authenticate verifies HNAS REST API credentials using:
//   - X-Api-Key header (recommended on HNAS v7/v8/v9)
//   - X-Subsystem-User + X-Subsystem-Password headers
//   - Authorization: Basic <base64(user:pass)>
//   - X-Auth-Token / Authorization: Bearer <token>
func (s *Store) Authenticate(r *http.Request) (AuthContext, int, string) {
	if s.authMode == config.AuthNone {
		return AuthContext{Principal: s.defaultUser, Role: "SUPERVISOR", Method: "anonymous"}, http.StatusOK, ""
	}

	// 1. X-Api-Key
	if apiKey := strings.TrimSpace(r.Header.Get("X-Api-Key")); apiKey != "" {
		s.mu.RLock()
		rec, ok := s.apiKeysBySecret[apiKey]
		s.mu.RUnlock()
		if ok {
			if !rec.Enabled {
				return AuthContext{}, http.StatusForbidden, "API key is disabled"
			}
			return AuthContext{Principal: rec.Name, Role: rec.Role, Method: "api-key"}, http.StatusOK, ""
		}
		if s.authMode == config.AuthStrict {
			return AuthContext{}, http.StatusUnauthorized, "Invalid X-Api-Key"
		}
		return AuthContext{Principal: "external-api-key", Role: "SUPERVISOR", Method: "api-key"}, http.StatusOK, ""
	}

	// 2. X-Auth-Token or Authorization: Bearer
	token := strings.TrimSpace(r.Header.Get("X-Auth-Token"))
	if token == "" {
		if ah := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(ah), "bearer ") {
			token = strings.TrimSpace(ah[7:])
		}
	}
	if token != "" {
		s.mu.RLock()
		sess, ok := s.sessions[token]
		s.mu.RUnlock()
		if ok && time.Now().Before(sess.ExpiresAt) {
			return AuthContext{Principal: sess.Username, Role: sess.Role, Method: "session"}, http.StatusOK, ""
		}
		if s.authMode == config.AuthStrict {
			return AuthContext{}, http.StatusUnauthorized, "Invalid or expired session token"
		}
		return AuthContext{Principal: "session-user", Role: "SUPERVISOR", Method: "session"}, http.StatusOK, ""
	}

	// 3. X-Subsystem-User / X-Subsystem-Password
	if subUser := strings.TrimSpace(r.Header.Get("X-Subsystem-User")); subUser != "" {
		subPass := r.Header.Get("X-Subsystem-Password")
		return s.checkUserPass(subUser, subPass, "subsystem-headers")
	}

	// 4. Authorization: Basic
	if ah := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(ah), "basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ah[6:]))
		if err != nil {
			return AuthContext{}, http.StatusUnauthorized, "Malformed Basic auth header"
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok || user == "" {
			return AuthContext{}, http.StatusUnauthorized, "Invalid Basic credentials"
		}
		return s.checkUserPass(user, pass, "basic")
	}

	return AuthContext{}, http.StatusUnauthorized, "Authentication required (supply X-Api-Key, X-Subsystem-User/X-Subsystem-Password, Basic auth, or session token)"
}

func (s *Store) checkUserPass(user, pass, method string) (AuthContext, int, string) {
	if user == s.defaultUser {
		if pass == s.defaultPass {
			return AuthContext{Principal: user, Role: "SUPERVISOR", Method: method}, http.StatusOK, ""
		}
		return AuthContext{}, http.StatusUnauthorized, "Invalid credentials"
	}
	if s.authMode == config.AuthStrict {
		return AuthContext{}, http.StatusUnauthorized, "Unknown HNAS user"
	}
	return AuthContext{Principal: user, Role: "SUPERVISOR", Method: method}, http.StatusOK, ""
}

// CreateSession validates credentials and issues an HNAS session token.
func (s *Store) CreateSession(user, pass string) (SessionToken, int, string) {
	if s.authMode != config.AuthNone {
		_, code, msg := s.checkUserPass(user, pass, "login")
		if code != http.StatusOK {
			return SessionToken{}, code, msg
		}
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	tok := "hnas_sess_" + hex.EncodeToString(b[:])
	st := SessionToken{
		Token:     tok,
		Username:  user,
		Role:      "SUPERVISOR",
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}
	s.mu.Lock()
	s.sessions[tok] = st
	s.mu.Unlock()
	return st, http.StatusOK, ""
}
