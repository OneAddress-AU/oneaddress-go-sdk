package oneaddress

// The atomic idempotency claim (24 Oct 2026).
//
// Has was checked before processing and Set recorded after it, so a relay
// retry arriving while the first attempt was still in the callback saw "not
// seen" and applied the update a second time. A store implementing
// AtomicIdempotencyStore is asked once, atomically, and the second delivery is
// answered 503 dispatch_in_progress.
//
// Mutation (24 Oct 2026), each red with its fix reverted: the handler ignoring
// the atomic interface, RED; Release not deferred, RED; the store's mutex
// removed, RED under -race.

import (
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func claimTestRequest(t *testing.T, dispatchID string) (string, map[string]string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"event":              "address.updated",
		"oneaddress_version": "2026.1",
		"partner_id":         ecdhPartnerID,
		"dispatch_id":        dispatchID,
		"address_encrypted": map[string]string{
			"ephemeralPublicKey": ecdh1EphPub,
			"hkdfSalt":           ecdh1HKDFSalt,
			"iv":                 ecdh1IV,
			"ciphertext":         ecdh1Cipher,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return string(body), map[string]string{
		"x-oneaddress-timestamp": ts,
		"x-oneaddress-signature": sign(tvSecret, ts, string(body)),
	}
}

func claimTestHandler(store IdempotencyStore, onUpdate func(UpdateEvent) error) *Handler {
	return NewHandler(tvSecret, ecdhPrivKeyB64, onUpdate).
		WithRequireLoa(false).
		WithIdempotencyStore(store)
}

func TestAtomicClaim_SecondDeliveryDuringASlowFirstIsNotProcessed(t *testing.T) {
	store := NewMemoryIdempotencyStore(0)
	entered, releaseFirst := make(chan struct{}), make(chan struct{})
	var calls int32
	h := claimTestHandler(store, func(UpdateEvent) error {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(entered)
			<-releaseFirst
		}
		return nil
	})

	firstStatus := make(chan int, 1)
	go func() {
		body, hdr := claimTestRequest(t, "slow-1")
		s, _ := h.Handle(body, hdr)
		firstStatus <- s
	}()
	<-entered
	body, hdr := claimTestRequest(t, "slow-1")
	status, resp := h.Handle(body, hdr)
	close(releaseFirst)

	if status != 503 || resp["error"] != "dispatch_in_progress" || resp["retry_after"] != InProgressRetryAfterSecs {
		t.Fatalf("second delivery: got %d %v, want 503 dispatch_in_progress", status, resp)
	}
	if s := <-firstStatus; s != 200 {
		t.Fatalf("first delivery: got %d, want 200", s)
	}
	body, hdr = claimTestRequest(t, "slow-1")
	status, resp = h.Handle(body, hdr)
	if status != 200 || resp["duplicate"] != true {
		t.Fatalf("third delivery: got %d %v, want 200 duplicate", status, resp)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("onUpdate ran %d times, want 1", n)
	}
}

func TestAtomicClaim_FailedAttemptIsReleased(t *testing.T) {
	store := NewMemoryIdempotencyStore(0)
	var calls int32
	h := claimTestHandler(store, func(UpdateEvent) error {
		if atomic.AddInt32(&calls, 1) == 1 {
			return errors.New("database down")
		}
		return nil
	})
	body, hdr := claimTestRequest(t, "fail-1")
	if s, _ := h.Handle(body, hdr); s != 500 {
		t.Fatalf("first: got %d, want 500", s)
	}
	body, hdr = claimTestRequest(t, "fail-1")
	if s, _ := h.Handle(body, hdr); s != 200 {
		t.Fatalf("retry: got %d, want 200 (the failed claim should have been released)", s)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("onUpdate ran %d times, want 2", n)
	}
}

func TestMemoryIdempotencyStore_ClaimIsAtomic(t *testing.T) {
	store := NewMemoryIdempotencyStore(0)
	var wg sync.WaitGroup
	var fresh, inProgress int32
	start := make(chan struct{})
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch store.Claim("race-1") {
			case ClaimFresh:
				atomic.AddInt32(&fresh, 1)
			case ClaimInProgress:
				atomic.AddInt32(&inProgress, 1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if fresh != 1 || inProgress != 63 {
		t.Fatalf("fresh=%d inProgress=%d, want 1 and 63", fresh, inProgress)
	}
}

func TestMemoryIdempotencyStore_LapsedClaimIsTakenOver(t *testing.T) {
	store := NewMemoryIdempotencyStore(time.Nanosecond)
	if c := store.Claim("d"); c != ClaimFresh {
		t.Fatalf("got %s", c)
	}
	time.Sleep(time.Millisecond)
	if c := store.Claim("d"); c != ClaimRetryAfterIncomplete {
		t.Fatalf("got %s", c)
	}
	store.Complete("d")
	if c := store.Claim("d"); c != ClaimDuplicate || !store.Has("d") {
		t.Fatalf("got %s", c)
	}
}

type legacyStore struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (l *legacyStore) Has(id string) bool { l.mu.Lock(); defer l.mu.Unlock(); return l.seen[id] }
func (l *legacyStore) Set(id string)      { l.mu.Lock(); defer l.mu.Unlock(); l.seen[id] = true }

func TestLegacyHasSetStoreStillWorks(t *testing.T) {
	store := &legacyStore{seen: map[string]bool{}}
	var calls int32
	h := claimTestHandler(store, func(UpdateEvent) error { atomic.AddInt32(&calls, 1); return nil })
	for i := 0; i < 2; i++ {
		body, hdr := claimTestRequest(t, "legacy-1")
		if s, _ := h.Handle(body, hdr); s != 200 {
			t.Fatalf("delivery %d: got %d", i, s)
		}
	}
	if calls != 1 || !store.Has("legacy-1") {
		t.Fatalf("calls=%d, want 1", calls)
	}
}
