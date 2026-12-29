// Command bank is a demo payment API protected by TungTrip. It uses fake data and listens on this computer only.
//
// It is flawed on purpose: it never checks who owns a transfer, so stolen IDs work.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aalimudin/tungtrip"
)

const (
	addr       = "127.0.0.1:8080"
	merchants  = 10
	leaking    = 3 // merchants 1 to 3 have their list stolen
	rowsEach   = 100
	decoysEach = 2
)

func main() {
	transfers, decoys := map[string]string{}, map[string]string{}
	var leaked, customer []string
	for m := 1; m <= merchants; m++ {
		name := fmt.Sprintf("merchant-%d", m)
		for row := 0; row < rowsEach; row++ {
			id := uuid()
			if row < decoysEach {
				decoys[id] = name // never stored in transfers, so it cannot affect real totals
			} else {
				transfers[id] = name
			}
			if m <= leaking {
				leaked = append(leaked, id)
			} else if m == merchants && row >= decoysEach {
				customer = append(customer, id)
			}
		}
	}
	save("leaked.txt", leaked)
	save("customer.txt", customer)

	alert := tungtrip.JSONAlerts(os.Stdout)
	if hook := os.Getenv("WEBHOOK_URL"); hook != "" {
		send := tungtrip.Background(100, webhook(hook))
		alert = both(alert, send)
		log.Print("alerts also go to your webhook")
	} else {
		log.Print("WEBHOOK_URL is not set, so alerts only appear here")
	}
	log.Printf("bank running on http://%s, metrics on http://%s/metrics", addr, addr)
	server := &http.Server{Addr: addr, Handler: newBank(transfers, decoys, alert), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}

func newBank(transfers, decoys map[string]string, alert func(tungtrip.Alert)) http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /transfers/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, transfers, r.PathValue("id"))
	})
	api.HandleFunc("POST /refunds", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TransferID string `json:"transfer_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		tungtrip.Check(r, body.TransferID)
		reply(w, transfers, body.TransferID)
	})
	api.HandleFunc("/internal/settlements/manual", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "access denied", http.StatusForbidden)
	})

	touches := new(expvar.Map)
	protected := tungtrip.New(tungtrip.Config{
		DecoyIDs:   decoys,
		DecoyPaths: map[string]string{"/internal/settlements/manual": "manual-settlement"},
		DecoyKeys:  map[string]string{"pk_old_partner": "old-config-key"},
		Alert:      alert,
		OnTouch:    func(a tungtrip.Alert) { touches.Add(a.Kind, 1) },
	}, api)

	all := http.NewServeMux()
	all.Handle("/", protected)
	all.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "# TYPE tungtrip_touches_total counter")
		touches.Do(func(kv expvar.KeyValue) {
			fmt.Fprintf(w, "tungtrip_touches_total{kind=%q} %s\n", kv.Key, kv.Value)
		})
	})
	return all
}

func reply(w http.ResponseWriter, transfers map[string]string, id string) {
	merchant, ok := transfers[id]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"merchant": merchant, "status": "settled"})
}

// webhook posts alerts to a Discord or Slack incoming webhook.
// The message leaves out the route, because the attacker controls it and could add mentions or links.
func webhook(address string) func(tungtrip.Alert) {
	field := "text" // Slack
	if u, err := url.Parse(address); err == nil && strings.HasPrefix(u.Hostname(), "discord") {
		field = "content"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	return func(a tungtrip.Alert) {
		body, _ := json.Marshal(map[string]string{
			field: fmt.Sprintf("🚨 TungTrip: someone touched decoy %s (%s) from %s", a.Tripwire, a.Kind, a.Source),
		})
		res, err := client.Post(address, "application/json", bytes.NewReader(body))
		if err != nil {
			// The full error contains the webhook address, which is a secret.
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err
			}
			log.Printf("webhook failed: %v", err)
			return
		}
		defer res.Body.Close()
		io.Copy(io.Discard, io.LimitReader(res.Body, 1<<10))
		if res.StatusCode >= 300 {
			log.Printf("webhook failed: %s", res.Status)
		}
	}
}

func both(a, b func(tungtrip.Alert)) func(tungtrip.Alert) {
	return func(alert tungtrip.Alert) { a(alert); b(alert) }
}

func uuid() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		log.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func save(name string, ids []string) {
	if err := os.WriteFile(name, []byte(strings.Join(ids, "\n")+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}
}
