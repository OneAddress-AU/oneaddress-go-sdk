package oneaddress

// OneAddress's published LOA public key, fetched and cached.
//
// requireLoa is on by default (24 Oct 2026), matching the TypeScript SDK. A
// required consent proof that nobody checks is not a control, so when no key
// is pinned with WithLoaPublicKey the handler fetches the published one from
// {base}/.well-known/oneaddress-loa-key.pem and reuses it for a day. A key it
// cannot get refuses the dispatch (500, so OneAddress retries); it is never
// treated as "nothing to check".
//
// The host is pinned to OneAddress and the scheme to https: the key decides
// what a consent signature is checked against, so a key fetched from anywhere
// else, or over plain http, is a key an attacker can substitute.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OAAppBaseURL is the customer app, which serves the LOA key.
const OAAppBaseURL = "https://oneaddress.io"

// LoaPublicKeyCacheTTL is how long a fetched LOA key is reused.
const LoaPublicKeyCacheTTL = 24 * time.Hour

// allowedLoaKeyHosts are the only hosts the LOA key is fetched from.
var allowedLoaKeyHosts = map[string]bool{"oneaddress.io": true, "app.oneaddress.io": true}

// ErrLoaPublicKeyUnavailable wraps every failure to obtain the LOA key.
var ErrLoaPublicKeyUnavailable = errors.New("could not fetch OneAddress's LOA public key")

// resolveLoaKeyOrigin validates a base URL and returns its origin.
func resolveLoaKeyOrigin(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("oneaddress: LOA key base URL is not a valid URL")
	}
	host := strings.ToLower(u.Hostname())
	if !allowedLoaKeyHosts[host] {
		return "", fmt.Errorf("oneaddress: LOA key base URL host must be oneaddress.io or app.oneaddress.io")
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("oneaddress: LOA key base URL must use https")
	}
	origin := "https://" + host
	if p := u.Port(); p != "" {
		origin += ":" + p
	}
	return origin, nil
}

// loaKeyHTTPClient refuses every redirect. The host allowlist is checked on
// the URL asked for, not on where a 30x would send us, so following one would
// let the key that verifies consent come from anywhere. Matches the Java and
// C# SDKs and the drop-in receiver.
var loaKeyHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// loaKeyHTTPGet fetches a URL's body. A variable so the SDK's own tests can
// replace it.
var loaKeyHTTPGet = func(u string) (string, error) {
	res, err := loaKeyHTTPClient.Get(u)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return string(b), err
}

// FetchLoaPublicKey fetches OneAddress's ECDSA P-256 LOA signing public key
// (SPKI PEM) from baseURL ("" means OAAppBaseURL).
func FetchLoaPublicKey(baseURL string) (string, error) {
	if baseURL == "" {
		baseURL = OAAppBaseURL
	}
	origin, err := resolveLoaKeyOrigin(baseURL)
	if err != nil {
		return "", err
	}
	return loaKeyHTTPGet(origin + "/.well-known/oneaddress-loa-key.pem")
}

type heldLoaKey struct {
	pem string
	at  time.Time
}

var (
	loaKeyMu    sync.Mutex
	loaKeyCache = map[string]heldLoaKey{}
	loaKeyNow   = time.Now
)

// CachedLoaPublicKey is the LOA key for baseURL, fetched once and reused for
// LoaPublicKeyCacheTTL. Concurrent first calls share one fetch (they wait on
// one lock). A failed refresh falls back to the key already held, because the
// key changes only on an announced rotation and an outage of the well-known
// endpoint should not stop a receiver that already holds it. A failure is
// never cached; it is returned wrapping ErrLoaPublicKeyUnavailable.
func CachedLoaPublicKey(baseURL string) (string, error) {
	if baseURL == "" {
		baseURL = OAAppBaseURL
	}
	origin, err := resolveLoaKeyOrigin(baseURL)
	if err != nil {
		return "", err
	}
	loaKeyMu.Lock()
	defer loaKeyMu.Unlock()
	held, ok := loaKeyCache[origin]
	if ok && loaKeyNow().Sub(held.at) < LoaPublicKeyCacheTTL {
		return held.pem, nil
	}
	pem, err := FetchLoaPublicKey(origin)
	pem = strings.TrimSpace(pem)
	if err == nil && !strings.Contains(pem, "-----BEGIN PUBLIC KEY-----") {
		err = errors.New("the response is not a PEM public key")
	}
	if err != nil {
		if ok {
			return held.pem, nil
		}
		return "", fmt.Errorf("%w from %s/.well-known/oneaddress-loa-key.pem (%v). requireLoa is on (the default), "+
			"so this dispatch is refused and OneAddress will retry it. Pin the key with WithLoaPublicKey "+
			"(from FetchLoaPublicKey), or set WithRequireLoa(false) to process dispatches without verifying consent",
			ErrLoaPublicKeyUnavailable, origin, err)
	}
	loaKeyCache[origin] = heldLoaKey{pem: pem, at: loaKeyNow()}
	return pem, nil
}

// resetLoaKeyCacheForTests forgets every cached key.
func resetLoaKeyCacheForTests() {
	loaKeyMu.Lock()
	defer loaKeyMu.Unlock()
	loaKeyCache = map[string]heldLoaKey{}
}
