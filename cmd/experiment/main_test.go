package main

import (
	"math"
	"math/rand"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGuessing(t *testing.T) {
	rotating, careful := guessing[2], guessing[3]
	caught, _ := rotating.run(0.01, 300)
	if math.Abs(caught[0]-predicted(0.01)) > 0.05 {
		t.Errorf("rotating attacker: caught %.2f, predicted %.2f", caught[0], predicted(0.01))
	}
	if again, _ := rotating.run(0.01, 300); again != caught {
		t.Error("the same seeds gave different results")
	}
	if none, _ := rotating.run(0, 20); none[0] != 0 {
		t.Error("alerted with no decoys planted")
	}
	if missed, _ := careful.run(0.05, 50); missed != [3]float64{} {
		t.Errorf("careful attacker should be missed by all, got %v", missed)
	}
}

func TestStealing(t *testing.T) {
	for _, a := range stealing {
		if none, _ := a.run(0, 20); none[0] != 0 {
			t.Errorf("%s: alerted with no decoys planted", a.name)
		}
	}
	everything := stealing[1]
	everything.requests = idCount
	if caught, _ := everything.run(0.0001, 5); caught[0] != 1 {
		t.Errorf("using the whole leaked list must hit its one decoy, caught %.2f", caught[0])
	}
}

func TestFlawedAPIReturnsOtherCustomersRecords(t *testing.T) {
	for _, flawed := range []bool{true, false} {
		w := newWorld(rand.New(rand.NewSource(1)), 0.01, uuidV4)
		w.bank.flawed = flawed
		status := func(id string) int {
			rec := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/transfers/"+id, nil)
			r.Header.Set("X-Customer", "5")
			w.bank.ServeHTTP(rec, r)
			return rec.Code
		}
		want := map[bool]int{true: 200, false: 404}[flawed]
		if got := status(w.owned[6][0]); got != want {
			t.Errorf("flawed=%v: another customer's record gave %d, want %d", flawed, got, want)
		}
		if own, decoy := status(w.owned[5][0]), status(w.all[0]); own != 200 || decoy != 404 {
			t.Errorf("flawed=%v: own record gave %d, decoy gave %d", flawed, own, decoy)
		}
	}
}

func TestMerchantLeak(t *testing.T) {
	if caught, named, blamed := merchantLeak(1, compromised*idsEach, 5); caught != 1 || named != compromised || blamed != 0 {
		t.Errorf("using every stolen ID must name exactly the leaking merchants: %v %v %v", caught, named, blamed)
	}
	want := compromised * (1 - math.Pow(1-300.0/(compromised*idsEach), 2)) // each decoy has a 15% chance of being used
	if _, named, _ := merchantLeak(2, 300, 300); math.Abs(named-want) > 0.5 {
		t.Errorf("named %.2f merchants, expected about %.2f", named, want)
	}
}

func TestCounter(t *testing.T) {
	c := newCounter(2, time.Minute)
	got := []bool{c.hit("a", 0), c.hit("a", 1), c.hit("b", 2), c.hit("a", 3), c.hit("a", 4), c.hit("a", time.Minute)}
	want := []bool{false, false, false, true, false, false}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
