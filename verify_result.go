package oneaddress

// The address.verify result callback, ported from the TypeScript SDK's
// sendVerifyResult.
//
// OneAddress reads the verify outcome from a POST to the callback_url it put in
// the address.verify body (/api/verify-result), never from the webhook's own
// response body. Until this port the Go handler merged onVerify's result into
// its 200 answer, where nothing reads it, so every verify batch from a Go
// receiver timed out on the OneAddress side and "already in sync" never fired.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrRedirectRefused is returned when OneAddress answers a callback or confirm
// with a redirect. Following one would carry the request past the host pin.
var ErrRedirectRefused = errors.New("oneaddress: refusing to follow a redirect")

// newPinnedHTTPClient is the default client for every request this SDK sends
// to a pinned host: a timeout, and no redirects.
func newPinnedHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectRefused
		},
	}
}

// VerifyResultParams are the inputs to SendVerifyResult.
type VerifyResultParams struct {
	// CallbackURL is callback_url from the inbound address.verify body.
	CallbackURL string
	// CallbackToken is callback_token from the inbound address.verify body.
	CallbackToken string
	// BatchID is batch_id from the inbound address.verify body, passed through
	// as received (a JSON number or string). nil is sent as 0, as TS does.
	BatchID any
	// PartnerID is your OneAddress partner id.
	PartnerID string
	// Match is true when the submitted address matches what you hold.
	Match bool
	// Note is an optional short code, kept on the same rule as ConfirmOptions.Note
	// and shown to the consumer with the result. Any other text is replaced by
	// OneAddress's own sentence. Never put a decrypted detail in it.
	Note string
	// AllowedCallbackHosts are extra hosts the callback may go to, beside
	// oneaddress.io and its subdomains. OA_CALLBACK_HOST_ALLOWLIST
	// (comma-separated) does the same from the environment. For a staging or
	// self-hosted relay ONLY: callback_url arrives on the wire, so every host
	// added is one a forged address.verify could send your token to.
	AllowedCallbackHosts []string
	// HTTPClient sends the request. nil means a client with a 10 second
	// timeout that refuses redirects.
	HTTPClient *http.Client
}

// verifyResultBody fixes the key order to the TS SDK's, so the bytes match.
type verifyResultBody struct {
	BatchID      any    `json:"batch_id"`
	PartnerID    string `json:"partner_id"`
	Result       string `json:"result"`
	AddressMatch bool   `json:"address_match"`
	Note         string `json:"note,omitempty"`
	Token        string `json:"token"`
}

// SendVerifyResult POSTs an address.verify result to OneAddress, closing the
// verify loop. On a match OneAddress marks the service "already in sync" and
// skips the address.updated dispatch.
//
// The Handler calls this for you after a WithVerify callback that returns
// {"match": bool}. Call it directly only if you handle address.verify without
// the Handler.
//
// It refuses an unsafe URL (loopback, private, link-local, metadata) and any
// host that is not OneAddress's, before anything is sent, and returns an error
// for a non-2xx answer.
func SendVerifyResult(p VerifyResultParams) error {
	// callback_url arrives on the wire, so this is the one request the SDK makes
	// to a URL it did not choose. SSRF targets are refused first.
	if ok, reason := isSafeWebhookURL(p.CallbackURL); !ok {
		return fmt.Errorf("[OneAddress SDK] refusing verify-result callback to unsafe URL: %s", reason)
	}
	// The SSRF check still admits any public host. A leaked webhook secret would
	// let an attacker forge address.verify and have this server post the token
	// to them, so the host is pinned to OneAddress.
	if !isAllowedCallbackHost(p.CallbackURL, p.AllowedCallbackHosts) {
		return fmt.Errorf("[OneAddress SDK] refusing verify-result callback to non-OneAddress host: %s", p.CallbackURL)
	}

	result := "mismatch"
	if p.Match {
		result = "match"
	}
	batchID := p.BatchID
	if batchID == nil {
		batchID = 0
	}
	body, err := marshalNoHTMLEscape(verifyResultBody{
		BatchID:      batchID,
		PartnerID:    p.PartnerID,
		Result:       result,
		AddressMatch: p.Match,
		Note:         p.Note,
		Token:        p.CallbackToken,
	})
	if err != nil {
		return fmt.Errorf("[OneAddress SDK] verify-result callback body: %w", err)
	}

	client := p.HTTPClient
	if client == nil {
		client = newPinnedHTTPClient()
	}
	req, err := http.NewRequest(http.MethodPost, p.CallbackURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("[OneAddress SDK] verify-result callback to %s failed: %w", p.CallbackURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("[OneAddress SDK] verify-result callback to %s failed: %w", p.CallbackURL, err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("[OneAddress SDK] verify-result callback to %s failed: HTTP %d", p.CallbackURL, res.StatusCode)
	}
	return nil
}

// reportVerifyResult runs after onVerify. Every failure is logged and none
// changes the 200: retrying the webhook would re-run onVerify, and the
// OneAddress-side verify timeout is the backstop.
func (h *Handler) reportVerifyResult(parsed map[string]any, partnerID string, result map[string]any) {
	matched, ok := result["match"].(bool)
	if !ok {
		log.Printf("[OneAddress SDK] onVerify must return {\"match\": bool} to close the verify loop; result dropped.")
		return
	}
	callbackURL, _ := parsed["callback_url"].(string)
	callbackToken, _ := parsed["callback_token"].(string)
	if callbackURL == "" || callbackToken == "" {
		log.Printf("[OneAddress SDK] address.verify webhook is missing callback_url/callback_token; cannot report the result.")
		return
	}
	note, _ := result["note"].(string)
	err := SendVerifyResult(VerifyResultParams{
		CallbackURL:          callbackURL,
		CallbackToken:        callbackToken,
		BatchID:              parsed["batch_id"],
		PartnerID:            partnerID,
		Match:                matched,
		Note:                 note,
		AllowedCallbackHosts: h.allowedCallbackHosts,
		HTTPClient:           h.callbackHTTPClient,
	})
	if err != nil {
		log.Printf("[OneAddress SDK] verify-result callback failed: %v", err)
	}
}

// marshalNoHTMLEscape is json.Marshal without the <, > and & escaping, which
// JSON.stringify does not do, and without the encoder's trailing newline.
func marshalNoHTMLEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// isAllowedCallbackHost: oneaddress.io and its subdomains over https, plus any
// host named in OA_CALLBACK_HOST_ALLOWLIST or extraHosts. Matched exactly, so
// notoneaddress.io and oneaddress.io.evil.com are refused.
func isAllowedCallbackHost(raw string, extraHosts []string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if host == "oneaddress.io" || strings.HasSuffix(host, ".oneaddress.io") {
		return true
	}
	allowed := append(strings.Split(os.Getenv("OA_CALLBACK_HOST_ALLOWLIST"), ","), extraHosts...)
	for _, h := range allowed {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && h == host {
			return true
		}
	}
	return false
}

// ── SSRF filter, ported from @oneaddress/crypto isSafeWebhookUrl ──────────────

var blockedHostnames = map[string]bool{
	"localhost":                true,
	"ip6-localhost":            true,
	"ip6-loopback":             true,
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"metadata":                 true,
}

// isSafeWebhookURL is a lexical check: scheme, known internal names, and IP
// literals in private or reserved ranges. It does not resolve DNS.
func isSafeWebhookURL(raw string) (bool, string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false, "Invalid URL"
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false, fmt.Sprintf("Protocol %s: not allowed, use http(s)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if blockedHostnames[host] {
		return false, fmt.Sprintf("Hostname %s is not allowed as a webhook target", host)
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false, fmt.Sprintf("Hostname %s resolves to local network", host)
	}
	if strings.Contains(host, ":") {
		if isBlockedIPv6(host) {
			return false, fmt.Sprintf("IPv6 address %s is in a private/reserved range", host)
		}
		return true, ""
	}
	// Report the canonical form, as the WHATWG parser does for 2852039166.
	if octets, ok := canonicalIPv4Octets(host); ok {
		host = fmt.Sprintf("%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3])
	}
	if isBlockedIPv4(host) {
		return false, fmt.Sprintf("IPv4 address %s is in a private/reserved range", host)
	}
	return true, ""
}

var (
	reHexComponent   = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	reOctalComponent = regexp.MustCompile(`^0[0-7]+$`)
	reDecComponent   = regexp.MustCompile(`^\d+$`)
	reNumericDotted  = regexp.MustCompile(`^[\d.]+$`)
	reNumericHex     = regexp.MustCompile(`^0[xX][0-9a-fA-F.]+$`)
)

// parseIPv4Component reads one inet_aton part: decimal, octal or hex.
func parseIPv4Component(raw string) (uint64, bool) {
	var v uint64
	var err error
	switch {
	case reHexComponent.MatchString(raw):
		v, err = strconv.ParseUint(raw[2:], 16, 64)
	case reOctalComponent.MatchString(raw):
		v, err = strconv.ParseUint(raw[1:], 8, 64)
	case reDecComponent.MatchString(raw):
		v, err = strconv.ParseUint(raw, 10, 64)
	default:
		return 0, false
	}
	return v, err == nil
}

// canonicalIPv4Octets reads an IPv4 literal in any form the resolver accepts
// (2852039166, 169.254.43518, 0xA9FEA9FE, 0251.0376.0251.0376), so no spelling
// of a blocked address slips past.
func canonicalIPv4Octets(host string) ([4]byte, bool) {
	var out [4]byte
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return out, false
	}
	vals := make([]uint64, 0, len(parts))
	for _, p := range parts {
		v, ok := parseIPv4Component(p)
		if !ok {
			return out, false
		}
		vals = append(vals, v)
	}
	n := len(vals)
	for i := 0; i < n-1; i++ {
		if vals[i] > 255 {
			return out, false
		}
	}
	remaining := 4 - (n - 1)
	limit := uint64(1)<<(8*uint(remaining)) - 1
	if vals[n-1] > limit {
		return out, false
	}
	var value uint64
	for i := 0; i < n-1; i++ {
		value += vals[i] << (8 * uint(3-i))
	}
	value += vals[n-1]
	if value > 0xffffffff {
		return out, false
	}
	out = [4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
	return out, true
}

func looksLikeNumericLiteral(host string) bool {
	return reNumericDotted.MatchString(host) || reNumericHex.MatchString(host)
}

func isBlockedIPv4(host string) bool {
	o, ok := canonicalIPv4Octets(host)
	if !ok {
		// Numeric-looking but unreadable: refuse rather than resolve it.
		return looksLikeNumericLiteral(host)
	}
	return isBlockedIPv4Octets(o)
}

func isBlockedIPv4Octets(o [4]byte) bool {
	a, b, c := o[0], o[1], o[2]
	switch {
	case a == 0, a == 127, a == 10:
		return true
	case a == 172 && b >= 16 && b <= 31:
		return true
	case a == 192 && b == 168:
		return true
	case a == 169 && b == 254:
		return true
	case a == 100 && b >= 64 && b <= 127:
		return true
	case a == 192 && b == 0 && c == 0:
		return true
	case a == 198 && (b == 18 || b == 19):
		return true
	case a >= 224:
		return true // multicast 224/4 and reserved 240/4
	}
	return false
}

// isBlockedIPv6 works on the expanded groups, so every spelling of an address
// is judged the same. A literal that does not parse is refused.
func isBlockedIPv6(host string) bool {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return true
	}
	b := addr.As16()
	var g [8]uint16
	for i := range g {
		g[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	v4 := func(hi, lo uint16) bool {
		return isBlockedIPv4Octets([4]byte{byte(hi >> 8), byte(hi), byte(lo >> 8), byte(lo)})
	}
	first := g[0]
	switch {
	case first&0xff00 == 0xff00: // multicast ff00::/8
		return true
	case first&0xffc0 == 0xfe80: // link-local fe80::/10
		return true
	case first&0xffc0 == 0xfec0: // site-local fec0::/10
		return true
	case first&0xfe00 == 0xfc00: // unique-local fc00::/7
		return true
	case first == 0x2002: // 6to4 carries an IPv4 in groups 1 and 2
		return v4(g[1], g[2])
	case first == 0x0064 && g[1] == 0xff9b: // NAT64
		if g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 {
			return v4(g[6], g[7])
		}
		if g[2] == 1 {
			return v4(g[6], g[7])
		}
		return true
	}
	if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 {
		if g[5] == 0xffff || g[5] == 0 {
			if g[5] == 0 && g[6] == 0 && g[7] <= 1 {
				return true // :: and ::1
			}
			return v4(g[6], g[7])
		}
		return true
	}
	if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0xffff && g[5] == 0 {
		return v4(g[6], g[7]) // SIIT ::ffff:0:a.b.c.d
	}
	return false
}
