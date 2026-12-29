package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/aalimudin/tungtrip"
)

func TestBankAlertsAndCounts(t *testing.T) {
	var got []string
	h := newBank(map[string]string{"real-1": "merchant-1"}, map[string]string{"decoy-1": "merchant-1"},
		func(a tungtrip.Alert) { got = append(got, a.Tripwire) })
	do := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	if code := do("GET", "/transfers/real-1", "").Code; code != 200 || len(got) != 0 {
		t.Fatalf("real transfer: code %d, alerts %v", code, got)
	}
	if code := do("POST", "/refunds", `{"transfer_id":"decoy-1"}`).Code; code != 404 {
		t.Errorf("decoy refund: code %d", code)
	}
	do("GET", "/transfers/decoy-1", "")
	do("POST", "/internal/settlements/manual", "")
	if strings.Join(got, " ") != "merchant-1 manual-settlement" {
		t.Errorf("alerts: %v", got)
	}
	metrics := do("GET", "/metrics", "").Body.String()
	for _, want := range []string{`{kind="decoy_id"} 2`, `{kind="decoy_path"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics are missing %s:\n%s", want, metrics)
		}
	}
}

func TestWebhookFormatAndSecrecy(t *testing.T) {
	var body string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	alert := tungtrip.Alert{Tripwire: "merchant-1", Kind: "decoy_id", Source: "127.0.0.1", Route: "/@everyone"}
	webhook(receiver.URL)(alert)
	if !strings.Contains(body, `"text":`) || !strings.Contains(body, "merchant-1") || strings.Contains(body, "@everyone") {
		t.Errorf("Slack body: %s", body)
	}

	// Nothing is sent to Discord: a stand-in answers instead.
	proxied := http.DefaultTransport
	defer func() { http.DefaultTransport = proxied }()
	http.DefaultTransport = roundTrip(func(r *http.Request) { b, _ := io.ReadAll(r.Body); body = string(b) })
	webhook("https://discord.com/api/webhooks/1/x")(alert)
	if !strings.Contains(body, `"content":`) {
		t.Errorf("Discord body: %s", body)
	}
	http.DefaultTransport = proxied

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	receiver.Close()
	webhook(receiver.URL + "/SECRET")(alert)
	if logs.Len() == 0 || strings.Contains(logs.String(), "SECRET") {
		t.Errorf("log should report the failure without the address: %s", logs.String())
	}
}

type roundTrip func(*http.Request)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	f(r)
	return &http.Response{StatusCode: 204, Body: http.NoBody, Request: r}, nil
}
