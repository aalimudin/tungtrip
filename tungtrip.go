// Package tungtrip raises an alert when a request touches a decoy transfer ID, endpoint or API key.
// It never blocks a request or changes a response.
package tungtrip

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	repeatWindow = 10 * time.Minute
	maxSeen      = 10_000
	maxRoute     = 200
)

// Alert describes one touch. It never holds the decoy ID, API key, headers or body.
type Alert struct {
	Time     time.Time `json:"time"`
	Tripwire string    `json:"tripwire"`
	Kind     string    `json:"kind"`
	Source   string    `json:"source"`
	Method   string    `json:"method"`
	Route    string    `json:"route"`
	Repeats  int       `json:"repeats,omitempty"` // touches not sent since the last alert
}

// Config lists the decoys, each mapped to the name shown in alerts, and the functions to call on a touch.
// Both functions run during the request, so they must return quickly. Wrap slow ones in Background.
type Config struct {
	DecoyIDs   map[string]string
	DecoyPaths map[string]string
	DecoyKeys  map[string]string // read from Bearer, Basic (username) and X-API-Key

	Alert   func(Alert)      // required: the first touch per source and decoy, then at most one every 10 minutes
	OnTouch func(Alert)      // optional: every touch, for metrics
	Now     func() time.Time // nil means time.Now
}

type seenKey struct{ source, name string }

type seenEntry struct {
	until   time.Time
	repeats int
}

type tripwire struct {
	next             http.Handler
	ids, paths, keys map[string]string
	alert, onTouch   func(Alert)
	now              func() time.Time

	mu   sync.Mutex
	seen map[seenKey]seenEntry
}

// New wraps next. Put it outside login checks, so it also sees rejected requests.
// It panics on a missing Alert or an empty decoy, so a bad setup fails at startup.
func New(cfg Config, next http.Handler) http.Handler {
	if cfg.Alert == nil {
		panic("tungtrip: Config.Alert is required")
	}
	t := &tripwire{
		next: next, alert: cfg.Alert, onTouch: cfg.OnTouch, now: cfg.Now, seen: map[seenKey]seenEntry{},
		ids: index(cfg.DecoyIDs, normalize), paths: index(cfg.DecoyPaths, normalizePath), keys: index(cfg.DecoyKeys, strings.TrimSpace),
	}
	if t.now == nil {
		t.now = time.Now
	}
	return t
}

func index(decoys map[string]string, normalize func(string) string) map[string]string {
	out := map[string]string{}
	for value, name := range decoys {
		n := normalize(value)
		if n == "" || n == "/" {
			panic("tungtrip: decoy " + name + " is empty and would match ordinary requests")
		}
		out[n] = name
	}
	return out
}

type contextKey struct{}

func (t *tripwire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t.check(r)
	t.next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, t)))
}

// Check looks up an ID that the middleware cannot see, such as one in a request body.
// Call it from a handler after reading the ID. It reports nothing back, so a handler cannot reveal a decoy.
func Check(r *http.Request, id string) {
	defer recoverAndLog()
	t, ok := r.Context().Value(contextKey{}).(*tripwire)
	if !ok {
		log.Print("tungtrip: Check called on a request that did not pass through New")
		return
	}
	if name, ok := t.ids[normalize(id)]; ok {
		t.touch(r, name, "decoy_id")
	}
}

func (t *tripwire) check(r *http.Request) {
	defer recoverAndLog() // A fault here must never stop a payment.

	if len(t.keys) > 0 {
		for _, key := range apiKeys(r) {
			if name, ok := t.keys[key]; ok {
				t.touch(r, name, "decoy_key")
				break
			}
		}
	}
	if name, ok := t.paths[normalizePath(r.URL.Path)]; ok {
		t.touch(r, name, "decoy_path")
	}
	if name, ok := t.findID(r); ok {
		t.touch(r, name, "decoy_id")
	}
}

func (t *tripwire) findID(r *http.Request) (name string, ok bool) {
	for _, s := range strings.Split(r.URL.Path, "/") {
		if name, ok := t.ids[normalize(s)]; ok {
			return name, true
		}
	}
	if r.URL.RawQuery == "" {
		return "", false
	}
	for _, values := range r.URL.Query() {
		for _, v := range values {
			if name, ok := t.ids[normalize(v)]; ok {
				return name, true
			}
		}
	}
	return "", false
}

// route is the request path with any decoy ID hidden, so alerts do not reveal the decoy list.
func (t *tripwire) route(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if _, ok := t.ids[normalize(s)]; ok {
			segments[i] = "{id}"
		}
	}
	route := strings.Join(segments, "/")
	if len(route) > maxRoute {
		route = route[:maxRoute]
	}
	return route
}

func apiKeys(r *http.Request) []string {
	keys := []string{strings.TrimSpace(r.Header.Get("X-API-Key"))}
	if user, _, ok := r.BasicAuth(); ok {
		keys = append(keys, user)
	}
	if scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		keys = append(keys, strings.TrimSpace(token))
	}
	return keys
}

func (t *tripwire) touch(r *http.Request, name, kind string) {
	// shortcut: behind a proxy this is the proxy's address, add a trusted-proxy setting before real use.
	source, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		source = r.RemoteAddr
	}
	now, key := t.now(), seenKey{source, name}
	a := Alert{Time: now, Tripwire: name, Kind: kind, Source: source, Method: r.Method, Route: t.route(r.URL.Path)}
	if t.onTouch != nil {
		safely(t.onTouch, a)
	}

	t.mu.Lock()
	entry := t.seen[key]
	if now.Before(entry.until) {
		entry.repeats++
		t.seen[key] = entry
		t.mu.Unlock()
		return
	}
	// shortcut: a full table is emptied, which can repeat an alert but never lose a first touch.
	if len(t.seen) >= maxSeen {
		t.seen = map[seenKey]seenEntry{}
	}
	t.seen[key] = seenEntry{until: now.Add(repeatWindow)}
	t.mu.Unlock()

	a.Repeats = entry.repeats
	safely(t.alert, a)
}

func safely(fn func(Alert), a Alert) {
	defer recoverAndLog()
	fn(a)
}

func recoverAndLog() {
	if v := recover(); v != nil {
		log.Printf("tungtrip: recovered: %v", v)
	}
}

// normalize matches forms that many APIs treat as the same ID: "0100234", "+100234" and "100234", or a UUID in capitals.
func normalize(id string) string {
	return strings.ToLower(strings.TrimLeft(strings.TrimPrefix(strings.TrimSpace(id), "+"), "0"))
}

func normalizePath(p string) string {
	return strings.ToLower(path.Clean("/" + p))
}

// Background runs a slow function, such as a call to Slack, outside the request.
// When size alerts are already waiting, new ones are dropped and logged instead of delaying a payment.
// shortcut: alerts still waiting when the program exits are lost, add a flush if that matters.
func Background(size int, fn func(Alert)) func(Alert) {
	queue := make(chan Alert, size)
	go func() {
		for a := range queue {
			safely(fn, a)
		}
	}()
	return func(a Alert) {
		select {
		case queue <- a:
		default:
			log.Printf("tungtrip: alert queue full, dropped %s from %s", a.Tripwire, a.Source)
		}
	}
}

// JSONAlerts writes each alert to w as one JSON line.
func JSONAlerts(w io.Writer) func(Alert) {
	var mu sync.Mutex
	return func(a Alert) {
		mu.Lock()
		defer mu.Unlock()
		if err := json.NewEncoder(w).Encode(a); err != nil {
			log.Printf("tungtrip: alert not written: %v", err)
		}
	}
}
