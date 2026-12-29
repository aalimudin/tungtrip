// Command experiment compares decoy transfer IDs with two simpler detectors on synthetic traffic.
package main

import (
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/aalimudin/tungtrip"
)

const (
	firstID       = 100_000
	idCount       = 10_000
	customers     = 500
	businesses    = 3 // the first few customers, which run month-end exports
	guesses       = 300
	attackSeeds   = 3000
	normalSeeds   = 100
	ratePerMinute = 60
	missesPerHour = 20
	alertPause    = 10 * time.Minute
)

// bank is the fake API. An unused ID and a decoy give the same 404.
// Someone else's transfer does too, unless the API is flawed and never checks the owner.
type bank struct {
	owner  map[string]int
	flawed bool
}

func (b bank) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	customer, err := strconv.Atoi(r.Header.Get("X-Customer"))
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	owner, ok := b.owner[r.URL.Path[len("/transfers/"):]]
	if !ok || (owner != customer && !b.flawed) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type request struct {
	at       time.Duration
	source   string
	customer string
	id       string
}

// counter alerts when one source passes a limit inside a fixed window.
type counter struct {
	limit  int
	window time.Duration
	count  map[string]int
	start  map[string]time.Duration
	quiet  map[string]time.Duration
}

func newCounter(limit int, window time.Duration) *counter {
	return &counter{limit, window, map[string]int{}, map[string]time.Duration{}, map[string]time.Duration{}}
}

func (c *counter) hit(source string, at time.Duration) bool {
	if start, ok := c.start[source]; !ok || at-start >= c.window {
		c.start[source], c.count[source] = at, 0
	}
	c.count[source]++
	if c.count[source] <= c.limit || at < c.quiet[source] {
		return false
	}
	c.quiet[source] = at + alertPause
	return true
}

type status struct{ code int }

func (s *status) Header() http.Header         { return http.Header{} }
func (s *status) Write(b []byte) (int, error) { return len(b), nil }
func (s *status) WriteHeader(code int)        { s.code = code }

// result holds, per detector, the number of alerts and the request that caused the first (0 = none).
type result struct{ alerts, first [3]int }

var detectors = [3]string{"Decoy IDs", "Rate limit", "Not-found limit"}

func run(b bank, decoys map[string]string, traffic []request) (res result) {
	var at time.Duration
	touched := false
	h := tungtrip.New(tungtrip.Config{
		DecoyIDs: decoys,
		Alert:    func(tungtrip.Alert) { touched = true },
		Now:      func() time.Time { return time.Unix(0, 0).Add(at) },
	}, b)
	rate, misses := newCounter(ratePerMinute, time.Minute), newCounter(missesPerHour, time.Hour)

	for i, q := range traffic {
		at, touched = q.at, false
		w := &status{}
		h.ServeHTTP(w, &http.Request{
			Method: "GET", URL: &url.URL{Path: "/transfers/" + q.id}, RemoteAddr: q.source + ":1",
			Header: http.Header{"X-Customer": {q.customer}},
		})
		fired := [3]bool{touched, rate.hit(q.source, at), w.code == http.StatusNotFound && misses.hit(q.source, at)}
		for d, f := range fired {
			if f {
				res.alerts[d]++
				if res.first[d] == 0 {
					res.first[d] = i + 1
				}
			}
		}
	}
	return res
}

// world is one fake bank: its API, its decoys, each customer's own IDs, and every ID including decoys.
type world struct {
	bank   bank
	decoys map[string]string
	owned  [][]string
	all    []string
}

type idStyle func(rng *rand.Rand, offset int) string

func sequential(_ *rand.Rand, offset int) string { return strconv.Itoa(firstID + offset) }

func uuidV4(rng *rand.Rand, _ int) string {
	var b [16]byte
	rng.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// newWorld hands out every ID to a customer, except the share kept as decoys.
func newWorld(rng *rand.Rand, share float64, style idStyle) world {
	w := world{bank{owner: map[string]int{}}, map[string]string{}, make([][]string, customers), make([]string, idCount)}
	n := int(math.Round(share * idCount))
	for i, offset := range rng.Perm(idCount) {
		id := style(rng, offset)
		w.all[i] = id
		if i < n {
			w.decoys[id] = fmt.Sprintf("transfer-id-%d", i)
			continue
		}
		c := i % customers
		w.bank.owner[id] = c
		w.owned[c] = append(w.owned[c], id)
	}
	return w
}

func own(rng *rand.Rand, owned [][]string, c int) string {
	return owned[c][rng.Intn(len(owned[c]))]
}

func address(n int) string { return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255) }

// normal is one hour of honest traffic: 10,000 requests, 900 of them month-end exports.
func normal(rng *rand.Rand, owned [][]string) []request {
	var out []request
	for c := 0; c < businesses; c++ {
		start := time.Duration(rng.Intn(59)) * time.Minute
		for i := 0; i < 300; i++ {
			out = append(out, request{start + time.Duration(i)*200*time.Millisecond, address(c), strconv.Itoa(c), own(rng, owned, c)})
		}
	}
	for len(out) < 10_000 {
		c := businesses + rng.Intn(customers-businesses)
		q := request{time.Duration(rng.Int63n(int64(time.Hour))), address(c), strconv.Itoa(c), own(rng, owned, c)}
		switch p := rng.Float64(); {
		case p < 0.01: // one mistyped digit
			id := []byte(q.id)
			id[rng.Intn(len(id))] = byte('0' + rng.Intn(10))
			q.id = string(id)
		case p < 0.02: // expired key
			q.customer = "expired"
		case p < 0.03 && len(out) < 9_999: // retry
			again := q
			again.at += 2 * time.Second
			out = append(out, again)
		}
		out = append(out, q)
	}
	slices.SortStableFunc(out, func(a, b request) int { return int(a.at - b.at) })
	return out
}

// pace decides when request i is sent, and from which address and account.
type pace func(i int) (at time.Duration, source, customer string)

func fast(i int) (time.Duration, string, string) {
	return time.Duration(i) * 200 * time.Millisecond, address(70_000), "5"
}

func slow(i int) (time.Duration, string, string) {
	return time.Duration(i) * time.Minute, address(70_000), "5"
}

func rotating(i int) (time.Duration, string, string) {
	return time.Duration(i) * 6 * time.Second, address(70_000 + i/5), strconv.Itoa(10 + i/5)
}

// target returns the n IDs an attacker will request.
type target func(rng *rand.Rand, w world, n int) []string

func guessed(rng *rand.Rand, _ world, n int) []string {
	return pick(n, func() string { return strconv.Itoa(firstID + rng.Intn(idCount)) })
}

func alreadyOwned(rng *rand.Rand, w world, n int) []string {
	return pick(n, func() string { return own(rng, w.owned, 5) })
}

// stolen takes n different IDs from a leaked copy of the whole list, which has the decoys planted in it.
func stolen(rng *rand.Rand, w world, n int) []string {
	order := rng.Perm(len(w.all))
	return pick(n, func() string {
		id := w.all[order[0]]
		order = order[1:]
		return id
	})
}

func pick(n int, next func() string) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = next()
	}
	return ids
}

type attacker struct {
	name     string
	style    idStyle
	flawed   bool
	target   target
	pace     pace
	requests int
}

func (a attacker) run(share float64, seeds int) (caught, median [3]float64) {
	var firsts [3][]int
	for seed := 0; seed < seeds; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		w := newWorld(rng, share, a.style)
		w.bank.flawed = a.flawed
		traffic := make([]request, a.requests)
		for i, id := range a.target(rng, w, a.requests) {
			at, source, customer := a.pace(i)
			traffic[i] = request{at, source, customer, id}
		}
		for d, f := range run(w.bank, w.decoys, traffic).first {
			if f > 0 {
				firsts[d] = append(firsts[d], f)
			}
		}
	}
	for d, f := range firsts {
		caught[d] = float64(len(f)) / float64(seeds)
		if len(f) > 0 {
			slices.Sort(f)
			median[d] = float64(f[len(f)/2])
		}
	}
	return caught, median
}

func falseAlarms(share float64, seeds int, style idStyle) (per10k [3]float64) {
	for seed := 0; seed < seeds; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		w := newWorld(rng, share, style)
		for d, n := range run(w.bank, w.decoys, normal(rng, w.owned)).alerts {
			per10k[d] += float64(n) / float64(seeds)
		}
	}
	return per10k
}

var guessing = []attacker{
	{"Fast: 300 a minute, one address", sequential, false, guessed, fast, guesses},
	{"Slow: 1 a minute, one address", sequential, false, guessed, slow, guesses},
	{"Rotating: new address and account every 5", sequential, false, guessed, rotating, guesses},
	{"Careful: only IDs it already owns", sequential, false, alreadyOwned, slow, guesses},
}

var stealing = []attacker{
	{"Flawed API, fast", uuidV4, true, stolen, fast, guesses},
	{"Flawed API, slow", uuidV4, true, stolen, slow, guesses},
	{"Flawed API, rotating", uuidV4, true, stolen, rotating, guesses},
	{"Flawed API, slow, tries only 10 IDs", uuidV4, true, stolen, slow, 10},
	{"Secure API, fast", uuidV4, false, stolen, fast, guesses},
	{"Secure API, slow", uuidV4, false, stolen, slow, guesses},
	{"Secure API, rotating", uuidV4, false, stolen, rotating, guesses},
}

func table(attackers []attacker, style idStyle) {
	fmt.Printf("| Attacker | %s | %s | %s |\n| --- | --- | --- | --- |\n", detectors[0], detectors[1], detectors[2])
	for _, a := range attackers {
		caught, median := a.run(0.01, attackSeeds)
		fmt.Printf("| %s ", a.name)
		for d := range detectors {
			if caught[d] == 0 {
				fmt.Print("| 0% ")
			} else {
				fmt.Printf("| %.0f%% (%.0f) ", caught[d]*100, median[d])
			}
		}
		fmt.Println("|")
	}
	fa := falseAlarms(0.01, normalSeeds, style)
	fmt.Printf("| False alarms per 10,000 normal requests | %.2f | %.2f | %.2f |\n", fa[0], fa[1], fa[2])
}

const (
	merchants    = 150
	compromised  = 20
	idsEach      = 100 // rows in each merchant's leaked list, decoys included
	leakAttempts = 1000
)

// merchantLeak steals the lists of 20 merchants out of 150 and uses some of those IDs, slowly, on the flawed API.
// Each merchant has its own decoys, so an alert names the merchant whose list leaked.
// It returns how often the theft was noticed, how many of the 20 were named, and how many innocent merchants were.
func merchantLeak(decoysEach, used, seeds int) (caught, named, blamed float64) {
	for seed := 0; seed < seeds; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		b, decoys := bank{map[string]int{}, true}, map[string]string{}
		leaked, isLeaked := []string{}, map[string]bool{}
		for i, m := range rng.Perm(merchants) {
			name := fmt.Sprintf("merchant-%d", m)
			isLeaked[name] = i < compromised
			for n := 0; n < idsEach; n++ {
				id := uuidV4(rng, 0)
				if n < decoysEach {
					decoys[id] = name
				} else {
					b.owner[id] = m
				}
				if isLeaked[name] {
					leaked = append(leaked, id)
				}
			}
		}
		alerted := map[string]bool{}
		h := tungtrip.New(tungtrip.Config{DecoyIDs: decoys, Alert: func(a tungtrip.Alert) { alerted[a.Tripwire] = true }}, b)
		rng.Shuffle(len(leaked), func(i, j int) { leaked[i], leaked[j] = leaked[j], leaked[i] })
		for _, id := range leaked[:used] {
			r := &http.Request{Method: "GET", URL: &url.URL{Path: "/transfers/" + id}, RemoteAddr: "10.0.0.1:1", Header: http.Header{"X-Customer": {"999"}}}
			h.ServeHTTP(&status{}, r)
		}
		if len(alerted) > 0 {
			caught++
		}
		for name := range alerted {
			if isLeaked[name] {
				named++
			} else {
				blamed++
			}
		}
	}
	n := float64(seeds)
	return caught / n, named / n, blamed / n
}

func main() {
	fmt.Printf("Attacks caught within %d requests, 1%% decoys, %d runs (median request that raised the first alert)\n\n", guesses, attackSeeds)
	table(guessing, sequential)

	fmt.Printf("\nHow many decoys are enough? Rotating attacker, %d guesses\n\n", guesses)
	fmt.Print("| Share of IDs that are decoys | Caught | Predicted | False alarms per 10,000 |\n| --- | --- | --- | --- |\n")
	for _, share := range []float64{0.001, 0.0025, 0.005, 0.01, 0.02, 0.05} {
		caught, _ := guessing[2].run(share, attackSeeds)
		fmt.Printf("| %.2f%% | %.1f%% | %.1f%% | %.2f |\n", share*100, caught[0]*100, predicted(share)*100, falseAlarms(share, normalSeeds, sequential)[0])
	}

	fmt.Printf("\nStolen UUIDs, 1%% of the leaked list are decoys, %d runs\n\n", attackSeeds)
	table(stealing, uuidV4)

	fmt.Printf("\n%d of %d merchants leak a list of %d UUIDs each, flawed API, %d runs\n\n", compromised, merchants, idsEach, leakAttempts)
	fmt.Print("| Decoys per merchant | Stolen IDs used | Theft noticed | Leaking merchants named (of 20) | Innocent merchants named |\n| --- | --- | --- | --- | --- |\n")
	for _, decoysEach := range []int{1, 2, 5, 10} {
		for _, used := range []int{100, 300, 1000, compromised * idsEach} {
			caught, named, blamed := merchantLeak(decoysEach, used, leakAttempts)
			fmt.Printf("| %d | %d | %.0f%% | %.1f | %.0f |\n", decoysEach, used, caught*100, named, blamed)
		}
	}
}

func predicted(share float64) float64 { return 1 - math.Pow(1-share, guesses) }
