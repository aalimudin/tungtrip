package tungtrip

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const uuid = "7f3c1e52-9a4b-4c1d-8e2f-0a1b2c3d4e5f"

func TestDecoyKinds(t *testing.T) {
	header := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
	basic := func(r *http.Request) { r.SetBasicAuth("pk_old", "") }
	none := func(*http.Request) {}
	for _, c := range []struct {
		target string
		edit   func(*http.Request)
		want   string
	}{
		{"/internal/settlements/manual", none, "decoy_path"},
		{"/internal//settlements/x/../Manual/", none, "decoy_path"},
		{"/internal/settlements", none, ""},
		{"/transfers/1", header("Authorization", "Bearer pk_old"), "decoy_key"},
		{"/transfers/1", header("Authorization", "bearer  pk_old"), "decoy_key"},
		{"/transfers/1", header("X-API-Key", "pk_old"), "decoy_key"},
		{"/transfers/1", basic, "decoy_key"},
		{"/transfers/1", header("Authorization", "Bearer pk_live"), ""},
		{"/transfers/7F3C1E52-9A4B-4C1D-8E2F-0A1B2C3D4E5F", none, "decoy_id"},
		{"/transfers/" + uuid, header("X-API-Key", "pk_old"), "decoy_key decoy_id"},
	} {
		got := ""
		h := New(Config{
			DecoyIDs:   map[string]string{uuid: "backup"},
			DecoyPaths: map[string]string{"/internal/settlements/manual": "manual"},
			DecoyKeys:  map[string]string{"pk_old": "old-config"},
			Alert: func(a Alert) {
				if got != "" {
					got += " "
				}
				got += a.Kind
			},
		}, notFound)
		r := httptest.NewRequest("GET", c.target, nil)
		c.edit(r)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != c.want {
			t.Errorf("%s %v: got %q, want %q", c.target, r.Header, got, c.want)
		}
	}
}

func TestOnTouchSeesEveryTouchAndCannotStopTheAlert(t *testing.T) {
	touches, alerts := 0, 0
	h := New(Config{
		DecoyIDs: map[string]string{uuid: "backup"},
		OnTouch:  func(Alert) { touches++; panic("broken metric") },
		Alert:    func(Alert) { alerts++ },
	}, notFound)
	for i := 0; i < 5; i++ {
		get(h, "/transfers/"+uuid, "203.0.113.9:1")
	}
	if touches != 5 || alerts != 1 {
		t.Fatalf("touches = %d, alerts = %d", touches, alerts)
	}
}

func TestBackgroundNeverWaits(t *testing.T) {
	release, sent := make(chan struct{}), make(chan struct{})
	defer close(release)
	send := Background(1, func(Alert) { <-release })
	go func() {
		for i := 0; i < 5; i++ {
			send(Alert{})
		}
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a slow alert function blocked the request")
	}
}

func TestBackgroundSurvivesAPanic(t *testing.T) {
	got := make(chan string, 2)
	send := Background(2, func(a Alert) { got <- a.Tripwire; panic("broken sender") })
	send(Alert{Tripwire: "first"})
	send(Alert{Tripwire: "second"})
	for _, want := range []string{"first", "second"} {
		select {
		case name := <-got:
			if name != want {
				t.Fatalf("got %s, want %s", name, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the worker stopped after a panic")
		}
	}
}

func TestBadSetupFailsAtStartup(t *testing.T) {
	ok := func(Alert) {}
	for name, cfg := range map[string]Config{
		"no alert":  {},
		"zero ID":   {Alert: ok, DecoyIDs: map[string]string{"0": "x"}},
		"root path": {Alert: ok, DecoyPaths: map[string]string{"/": "x"}},
		"empty key": {Alert: ok, DecoyKeys: map[string]string{" ": "x"}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: accepted", name)
				}
			}()
			New(cfg, notFound)
		}()
	}
}

func BenchmarkOrdinaryRequest(b *testing.B) {
	h := New(Config{DecoyIDs: map[string]string{uuid: "x"}, DecoyPaths: map[string]string{"/a": "x"}, DecoyKeys: map[string]string{"k": "x"}, Alert: func(Alert) {}},
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("GET", "/transfers/100235", nil)
	r.Header.Set("Authorization", "Bearer pk_live")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(nil, r)
	}
}

func TestCheckFindsIDsInABody(t *testing.T) {
	var got []Alert
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TransferID string `json:"transfer_id"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		Check(r, body.TransferID)
		http.Error(w, "not found", 404)
	})
	h := New(Config{DecoyIDs: map[string]string{uuid: "merchant-7"}, Alert: func(a Alert) { got = append(got, a) }}, api)
	refund := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/refunds", strings.NewReader(`{"transfer_id":"`+id+`"}`)))
		return w
	}
	real, decoy := refund("0c0c0c0c-0000-4000-8000-000000000000"), refund(strings.ToUpper(uuid))
	if len(got) != 1 || got[0].Tripwire != "merchant-7" || got[0].Kind != "decoy_id" || got[0].Route != "/refunds" || got[0].Method != "POST" {
		t.Fatalf("got %+v", got)
	}
	if real.Code != decoy.Code || real.Body.String() != decoy.Body.String() {
		t.Error("a decoy got a different response from an unknown ID")
	}
}

func TestCheckWithoutMiddlewareDoesNotCrash(t *testing.T) {
	Check(httptest.NewRequest("GET", "/", nil), uuid)
}

func TestRouteHidesDecoyIDForEveryKind(t *testing.T) {
	var got []Alert
	h := New(Config{
		DecoyIDs:  map[string]string{uuid: "backup"},
		DecoyKeys: map[string]string{"pk_old": "old-config"},
		Alert:     func(a Alert) { got = append(got, a) },
	}, notFound)
	r := httptest.NewRequest("GET", "/transfers/"+uuid, nil)
	r.Header.Set("X-API-Key", "pk_old")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if len(got) != 2 || got[0].Route != "/transfers/{id}" || got[1].Route != "/transfers/{id}" {
		t.Fatalf("got %+v", got)
	}
}
