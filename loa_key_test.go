package oneaddress

// The consent proof is REQUIRED by default (24 Oct 2026), in parity with the
// TypeScript SDK, and with no key pinned the handler fetches OneAddress's
// published key, caches it for a day and refuses the dispatch when it cannot.
//
// Mutation (24 Oct 2026), each red with its fix reverted: loaKey returning the
// pinned key only (no fetch), RED on the forged case; a fetch failure treated
// as "no key", RED; the cache removed, RED on the one-fetch case; the host
// check removed, RED.

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestMain refuses every LOA key fetch unless a test stubs it, so no test can
// reach the network by accident.
func TestMain(m *testing.M) {
	loaKeyHTTPGet = func(string) (string, error) { return "", errors.New("network disabled in tests") }
	os.Exit(m.Run())
}

type fetchStub struct {
	urls []string
	fail error
	body string
}

func stubLoaKeyFetch(t *testing.T, body string) *fetchStub {
	t.Helper()
	s := &fetchStub{body: body}
	prev := loaKeyHTTPGet
	resetLoaKeyCacheForTests()
	loaKeyHTTPGet = func(u string) (string, error) {
		s.urls = append(s.urls, u)
		if s.fail != nil {
			return "", s.fail
		}
		return s.body, nil
	}
	t.Cleanup(func() { loaKeyHTTPGet = prev; resetLoaKeyCacheForTests(); loaKeyNow = time.Now })
	return s
}

const loaKeyURL = "https://oneaddress.io/.well-known/oneaddress-loa-key.pem"

func TestLoaRequiredByDefault_FetchesTheKeyOnce(t *testing.T) {
	loa, pub := signedLoa(t, "u-1")
	stub := stubLoaKeyFetch(t, asPem(pub))
	for i := 0; i < 2; i++ {
		r := runParity(t, defaultHandler, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa)))
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("delivery %d: status=%d resp=%v, want 200", i, r.status, r.resp)
		}
	}
	if len(stub.urls) != 1 || stub.urls[0] != loaKeyURL {
		t.Fatalf("fetched %v, want exactly %s once", stub.urls, loaKeyURL)
	}
}

func TestLoaRequiredByDefault_ForgedLoaIsRefusedAgainstTheFetchedKey(t *testing.T) {
	loa, _ := signedLoa(t, "u-1")
	_, otherPub := signedLoa(t, "u-1")
	stubLoaKeyFetch(t, asPem(otherPub))
	refused(t, runParity(t, defaultHandler, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa))), "loa_signature_invalid")
}

func TestLoaRequiredByDefault_UnavailableKeyRefuses(t *testing.T) {
	loa, _ := signedLoa(t, "u-1")
	stub := stubLoaKeyFetch(t, "")
	stub.fail = errors.New("connection refused")
	refused(t, runParity(t, defaultHandler, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa))), "loa_key_unavailable")

	stub.fail = nil
	stub.body = "<html>maintenance</html>"
	refused(t, runParity(t, defaultHandler, d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa))), "loa_key_unavailable")
}

func TestLoaRequiredByDefault_PinnedKeyIsNeverFetched(t *testing.T) {
	loa, pub := signedLoa(t, "u-1")
	stub := stubLoaKeyFetch(t, asPem(pub))
	r := runParity(t, func(f func(UpdateEvent) error) *Handler { return defaultHandler(f).WithLoaPublicKey(pub) },
		d5Body(t, sessionPlaintext("u-1"), sealedLoa(t, loa)))
	if r.status != 200 || len(stub.urls) != 0 {
		t.Fatalf("status=%d fetches=%d, want 200 and none", r.status, len(stub.urls))
	}
}

func TestCachedLoaPublicKey_FailedRefreshKeepsTheHeldKey(t *testing.T) {
	_, pub := signedLoa(t, "u-1")
	stub := stubLoaKeyFetch(t, asPem(pub))
	now := time.Unix(1000, 0)
	loaKeyNow = func() time.Time { return now }
	if got, err := CachedLoaPublicKey(""); err != nil || got != strings.TrimSpace(asPem(pub)) {
		t.Fatalf("first: %v", err)
	}
	now = now.Add(LoaPublicKeyCacheTTL + time.Second)
	stub.fail = errors.New("timeout")
	if got, err := CachedLoaPublicKey(""); err != nil || got != strings.TrimSpace(asPem(pub)) {
		t.Fatalf("refresh: %v", err)
	}
	if len(stub.urls) != 2 {
		t.Fatalf("fetches=%d, want 2", len(stub.urls))
	}
}

func TestCachedLoaPublicKey_FailureIsNotCached(t *testing.T) {
	_, pub := signedLoa(t, "u-1")
	stub := stubLoaKeyFetch(t, asPem(pub))
	stub.fail = errors.New("timeout")
	if _, err := CachedLoaPublicKey(""); !errors.Is(err, ErrLoaPublicKeyUnavailable) {
		t.Fatalf("got %v, want ErrLoaPublicKeyUnavailable", err)
	}
	stub.fail = nil
	if _, err := CachedLoaPublicKey(""); err != nil {
		t.Fatalf("second: %v", err)
	}
}

func TestWithLoaPublicKeyBaseURL_RefusesOffOneAddressOrOffHttps(t *testing.T) {
	for _, u := range []string{"http://oneaddress.io", "https://oneaddress.io.evil.example", "https://evil.example", "::bad"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q: want a panic", u)
				}
			}()
			defaultHandler(nil).WithLoaPublicKeyBaseURL(u)
		}()
	}
	if h := defaultHandler(nil).WithLoaPublicKeyBaseURL("https://app.oneaddress.io"); h.loaKeyBaseURL == "" {
		t.Fatal("a OneAddress host should be accepted")
	}
}

// asPem wraps a bare base64 SPKI key the way the well-known endpoint serves it.
func asPem(b64 string) string {
	return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n"
}
