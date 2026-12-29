package tungtrip

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var notFound = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "not found", 404) })

func get(h http.Handler, target, addr string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = addr
	r.Header.Set("Authorization", "Bearer SECRET-KEY")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMatching(t *testing.T) {
	for target, want := range map[string]bool{
		"/transfers/100234":          true,
		"/transfers/100234/receipt":  true,
		"/transfers/0100234":         true,
		"/transfers/%2B100234":       true,
		"/transfers/%31%30%30234":    true,
		"/transfers?id=100234":       true,
		"/transfers?a=1&id=%3100234": true,
		"/transfers/100235":          false,
		"/transfers/1002345":         false,
		"/transfers":                 false,
		"/":                          false,
		"/transfers?id=1002":         false,
	} {
		n := 0
		h := New(Config{DecoyIDs: map[string]string{"100234": "d1"}, Alert: func(Alert) { n++ }}, notFound)
		get(h, target, "203.0.113.9:1")
		if (n == 1) != want {
			t.Errorf("%s: alerts = %d, want match %v", target, n, want)
		}
	}
}

func TestResponseIsUnchanged(t *testing.T) {
	h := New(Config{DecoyIDs: map[string]string{"1": "d1"}, Alert: func(Alert) { panic("broken alert") }}, notFound)
	a, b := get(h, "/transfers/1", "203.0.113.9:1"), get(notFound, "/transfers/1", "203.0.113.9:1")
	if a.Code != b.Code || a.Body.String() != b.Body.String() || fmt.Sprint(a.Header()) != fmt.Sprint(b.Header()) {
		t.Fatalf("got %d %q %v", a.Code, a.Body, a.Header())
	}
}

func TestAlertLeaksNothing(t *testing.T) {
	var out bytes.Buffer
	h := New(Config{DecoyIDs: map[string]string{"100234": "transfer-id-07"}, Alert: JSONAlerts(&out)}, notFound)
	get(h, "/transfers/100234?note=private", "203.0.113.9:1")
	s := out.String()
	if !strings.Contains(s, `"tripwire":"transfer-id-07"`) || !strings.Contains(s, `"route":"/transfers/{id}"`) || !strings.Contains(s, `"source":"203.0.113.9"`) {
		t.Errorf("alert is missing fields: %s", s)
	}
	for _, secret := range []string{"100234", "SECRET-KEY", "private"} {
		if strings.Contains(s, secret) {
			t.Errorf("alert contains %q: %s", secret, s)
		}
	}
}

func TestRepeatsAreCounted(t *testing.T) {
	now := time.Unix(0, 0)
	var got []Alert
	h := New(Config{DecoyIDs: map[string]string{"1": "d1"}, Alert: func(a Alert) { got = append(got, a) }, Now: func() time.Time { return now }}, notFound)
	for i := 0; i < 5; i++ {
		get(h, "/transfers/1", "203.0.113.9:1")
	}
	get(h, "/transfers/1", "203.0.113.10:1")
	now = now.Add(repeatWindow)
	get(h, "/transfers/1", "203.0.113.9:1")
	if len(got) != 3 || got[2].Repeats != 4 {
		t.Fatalf("got %+v", got)
	}
}

func TestMemoryIsBoundedUnderConcurrentFlood(t *testing.T) {
	var mu sync.Mutex
	n := 0
	h := New(Config{DecoyIDs: map[string]string{"1": "d1"}, Alert: func(Alert) { mu.Lock(); n++; mu.Unlock() }}, notFound).(*tripwire)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 3000; i++ {
				get(h, "/transfers/1", fmt.Sprintf("10.%d.%d.%d:1", g, i/256, i%256))
			}
		}()
	}
	wg.Wait()
	if len(h.seen) > maxSeen || n != 24000 {
		t.Fatalf("seen = %d, alerts = %d", len(h.seen), n)
	}
}
