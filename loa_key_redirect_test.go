package oneaddress

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The LOA key fetch must not follow a redirect: the host allowlist is checked
// on the URL asked for, so a followed 30x would let the key that verifies
// consent come from anywhere. A 302 comes back as the non-200 it is.
func TestLoaKeyFetchRefusesRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			_, _ = w.Write([]byte("-----BEGIN PUBLIC KEY-----attacker"))
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	// The client loaKeyHTTPGet uses; the getter itself is replaced in tests.
	res, err := loaKeyHTTPClient.Get(srv.URL + "/.well-known/oneaddress-loa-key.pem")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound || strings.HasSuffix(res.Request.URL.Path, "/elsewhere") {
		t.Fatalf("expected the 302 itself, got %d from %s", res.StatusCode, res.Request.URL)
	}
}
