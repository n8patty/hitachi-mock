package middleware

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FaultRule defines a runtime fault injection rule for testing script resilience.
type FaultRule struct {
	ID         string  `json:"id"`
	PathPrefix string  `json:"pathPrefix"` // e.g. "/rest/", "/mapi/", "/v8/storage/filesystems"
	Method     string  `json:"method"`     // empty matches all methods
	StatusCode int     `json:"statusCode"` // 0 means latency-only
	DelayMs    int     `json:"delayMs"`
	Rate       float64 `json:"rate"` // 0..1 (<=0 treated as 1.0)
	Message    string  `json:"message,omitempty"`
}

// FaultInjector evaluates configured fault rules with minimal contention.
type FaultInjector struct {
	mu      sync.RWMutex
	rules   []FaultRule
	hasAny  atomic.Bool
	counter atomic.Uint64
}

func NewFaultInjector() *FaultInjector {
	return &FaultInjector{}
}

func (f *FaultInjector) Add(rule FaultRule) FaultRule {
	if rule.Rate <= 0 || rule.Rate > 1 {
		rule.Rate = 1.0
	}
	rule.Method = strings.ToUpper(strings.TrimSpace(rule.Method))
	f.mu.Lock()
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("fault-%d", len(f.rules)+1)
	}
	f.rules = append(f.rules, rule)
	f.hasAny.Store(true)
	f.mu.Unlock()
	return rule
}

func (f *FaultInjector) List() []FaultRule {
	f.mu.RLock()
	out := make([]FaultRule, len(f.rules))
	copy(out, f.rules)
	f.mu.RUnlock()
	return out
}

func (f *FaultInjector) Clear() {
	f.mu.Lock()
	f.rules = nil
	f.hasAny.Store(false)
	f.mu.Unlock()
}

func (f *FaultInjector) Remove(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.rules {
		if r.ID == id {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			f.hasAny.Store(len(f.rules) > 0)
			return true
		}
	}
	return false
}

// Match checks if any fault rule applies to the request.
// Uses an atomic fast-path so when no faults are active, overhead is a single atomic load.
func (f *FaultInjector) Match(r *http.Request) (FaultRule, bool) {
	if !f.hasAny.Load() {
		return FaultRule{}, false
	}
	// Never fault-inject the mock control plane itself.
	if strings.HasPrefix(r.URL.Path, "/_mock/") {
		return FaultRule{}, false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, rule := range f.rules {
		if rule.Method != "" && rule.Method != r.Method {
			continue
		}
		if rule.PathPrefix != "" && !strings.HasPrefix(r.URL.Path, rule.PathPrefix) {
			continue
		}
		if rule.Rate < 1.0 {
			n := f.counter.Add(1)
			// Deterministic pseudo-random sampling via Fibonacci hash (lock-free).
			sample := float64((n*11400714819323198485)%10000) / 10000.0
			if sample >= rule.Rate {
				continue
			}
		}
		return rule, true
	}
	return FaultRule{}, false
}

// Metrics tracks lock-free request counters and latency statistics.
type Metrics struct {
	StartTime       time.Time
	TotalRequests   atomic.Int64
	ActiveRequests  atomic.Int64
	Status2xx       atomic.Int64
	Status4xx       atomic.Int64
	Status5xx       atomic.Int64
	TotalLatencyNs  atomic.Int64
	MaxLatencyNs    atomic.Int64
	BytesWritten    atomic.Int64
	FaultsTriggered atomic.Int64
}

func NewMetrics() *Metrics {
	return &Metrics{StartTime: time.Now()}
}

func (m *Metrics) Record(status int, dur time.Duration, written int64) {
	m.TotalRequests.Add(1)
	ns := dur.Nanoseconds()
	m.TotalLatencyNs.Add(ns)
	for {
		cur := m.MaxLatencyNs.Load()
		if ns <= cur || m.MaxLatencyNs.CompareAndSwap(cur, ns) {
			break
		}
	}
	if written > 0 {
		m.BytesWritten.Add(written)
	}
	switch {
	case status >= 200 && status < 400:
		m.Status2xx.Add(1)
	case status >= 400 && status < 500:
		m.Status4xx.Add(1)
	case status >= 500:
		m.Status5xx.Add(1)
	}
}

// MetricsSnapshot is a JSON-serializable view of Metrics.
type MetricsSnapshot struct {
	UptimeSeconds   float64 `json:"uptimeSeconds"`
	TotalRequests   int64   `json:"totalRequests"`
	ActiveRequests  int64   `json:"activeRequests"`
	RequestsPerSec  float64 `json:"requestsPerSec"`
	Status2xx       int64   `json:"status2xx"`
	Status4xx       int64   `json:"status4xx"`
	Status5xx       int64   `json:"status5xx"`
	AvgLatencyMs    float64 `json:"avgLatencyMs"`
	MaxLatencyMs    float64 `json:"maxLatencyMs"`
	BytesWritten    int64   `json:"bytesWritten"`
	FaultsTriggered int64   `json:"faultsTriggered"`
}

func (m *Metrics) Snapshot() MetricsSnapshot {
	up := time.Since(m.StartTime).Seconds()
	total := m.TotalRequests.Load()
	var rps, avgMs float64
	if up > 0 {
		rps = float64(total) / up
	}
	if total > 0 {
		avgMs = float64(m.TotalLatencyNs.Load()) / float64(total) / 1e6
	}
	return MetricsSnapshot{
		UptimeSeconds:   up,
		TotalRequests:   total,
		ActiveRequests:  m.ActiveRequests.Load(),
		RequestsPerSec:  rps,
		Status2xx:       m.Status2xx.Load(),
		Status4xx:       m.Status4xx.Load(),
		Status5xx:       m.Status5xx.Load(),
		AvgLatencyMs:    avgMs,
		MaxLatencyMs:    float64(m.MaxLatencyNs.Load()) / 1e6,
		BytesWritten:    m.BytesWritten.Load(),
		FaultsTriggered: m.FaultsTriggered.Load(),
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status  int
	written int64
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.status == 0 {
		sr.status = code
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(b)
	sr.written += int64(n)
	return n, err
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

var recorderPool = sync.Pool{
	New: func() any {
		return &statusRecorder{}
	},
}

// Wrap applies recovery, fault injection, metrics, and optional access logging.
func Wrap(next http.Handler, metrics *Metrics, faults *FaultInjector, accessLog bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		metrics.ActiveRequests.Add(1)

		sr := recorderPool.Get().(*statusRecorder)
		sr.ResponseWriter = w
		sr.status = 0
		sr.written = 0

		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[PANIC] %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				if sr.status == 0 {
					sr.WriteHeader(http.StatusInternalServerError)
					_, _ = sr.Write([]byte(`{"error":"internal server error"}`))
				}
			}
			status := sr.status
			if status == 0 {
				status = http.StatusOK
			}
			dur := time.Since(start)
			metrics.ActiveRequests.Add(-1)
			metrics.Record(status, dur, sr.written)
			if accessLog {
				log.Printf("%s %s %s -> %d (%dB, %s)", r.Host, r.Method, r.URL.RequestURI(), status, sr.written, dur.Round(time.Microsecond))
			}
			sr.ResponseWriter = nil
			recorderPool.Put(sr)
		}()

		if faults != nil {
			if rule, ok := faults.Match(r); ok {
				metrics.FaultsTriggered.Add(1)
				if rule.DelayMs > 0 {
					timer := time.NewTimer(time.Duration(rule.DelayMs) * time.Millisecond)
					select {
					case <-timer.C:
					case <-r.Context().Done():
						timer.Stop()
						return
					}
				}
				if rule.StatusCode > 0 {
					msg := rule.Message
					if msg == "" {
						msg = fmt.Sprintf("injected fault (%s): %s", rule.ID, http.StatusText(rule.StatusCode))
					}
					sr.Header().Set("X-Mock-Fault", rule.ID)
					sr.Header().Set("X-HCP-ErrorMessage", msg)
					sr.Header().Set("Content-Type", "application/json")
					sr.WriteHeader(rule.StatusCode)
					_, _ = fmt.Fprintf(sr, `{"error":%q,"faultId":%q,"statusCode":%d}`, msg, rule.ID, rule.StatusCode)
					return
				}
			}
		}

		next.ServeHTTP(sr, r)
	})
}
