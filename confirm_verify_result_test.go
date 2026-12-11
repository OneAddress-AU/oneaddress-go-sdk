package oneaddress

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"
)

// captured is one request a fake transport received.
type captured struct {
	method  string
	url     string
	headers http.Header
	body    string
}

// fakeTransport records every request and answers with status/body, so a test
// can post to https://oneaddress.io without a network.
type fakeTransport struct {
	reqs   []captured
	status int
	body   string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	f.reqs = append(f.reqs, captured{r.Method, r.URL.String(), r.Header.Clone(), string(b)})
	status := f.status
	if status == 0 {
		status = 200
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    r,
	}, nil
}

func fakeClient() (*http.Client, *fakeTransport) {
	ft := &fakeTransport{}
	return &http.Client{Transport: ft}, ft
}

// ── address.verify result callback ───────────────────────────────────────────

// Bodies captured from the TS SDK's sendVerifyResult (tsx, Oct 2026), so the
// Go port sends the same bytes.
const (
	tsVerifyMatchBody    = `{"batch_id":314,"partner_id":"11111111-1111-4111-8111-111111111111","result":"match","address_match":true,"note":"on file","token":"tok_abc"}`
	tsVerifyMismatchBody = `{"batch_id":314,"partner_id":"11111111-1111-4111-8111-111111111111","result":"mismatch","address_match":false,"token":"tok_abc"}`
)

func TestSendVerifyResultMatchesTSBytes(t *testing.T) {
	client, ft := fakeClient()
	for _, p := range []VerifyResultParams{
		{CallbackURL: "https://oneaddress.io/api/verify-result", CallbackToken: "tok_abc", BatchID: 314,
			PartnerID: "11111111-1111-4111-8111-111111111111", Match: true, Note: "on file", HTTPClient: client},
		{CallbackURL: "https://oneaddress.io/api/verify-result", CallbackToken: "tok_abc", BatchID: float64(314),
			PartnerID: "11111111-1111-4111-8111-111111111111", Match: false, HTTPClient: client},
	} {
		if err := SendVerifyResult(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(ft.reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(ft.reqs))
	}
	for i, want := range []string{tsVerifyMatchBody, tsVerifyMismatchBody} {
		r := ft.reqs[i]
		if r.method != "POST" || r.url != "https://oneaddress.io/api/verify-result" {
			t.Fatalf("request %d = %s %s", i, r.method, r.url)
		}
		if r.headers.Get("Content-Type") != "application/json" {
			t.Fatalf("content-type = %q", r.headers.Get("Content-Type"))
		}
		if r.body != want {
			t.Fatalf("body %d\n got %s\nwant %s", i, r.body, want)
		}
	}
}

func TestSendVerifyResultRefusesNonOneAddressHosts(t *testing.T) {
	t.Setenv("OA_CALLBACK_HOST_ALLOWLIST", "")
	client, ft := fakeClient()
	cases := map[string]string{
		"https://evil.example/api/verify-result":  "non-OneAddress host",
		"https://notoneaddress.io/x":              "non-OneAddress host",
		"https://evil-oneaddress.io/x":            "non-OneAddress host",
		"https://oneaddress.io.evil.com/x":        "non-OneAddress host",
		"http://oneaddress.io/x":                  "non-OneAddress host",
		"https://169.254.169.254/x":               "unsafe URL: IPv4 address 169.254.169.254",
		"https://2852039166/x":                    "unsafe URL: IPv4 address 169.254.169.254",
		"https://0xA9FEA9FE/x":                    "unsafe URL: IPv4 address 169.254.169.254",
		"https://[::ffff:a9fe:a9fe]/x":            "unsafe URL: IPv6",
		"https://[64:ff9b::a9fe:a9fe]/x":          "unsafe URL: IPv6",
		"https://[fe80::1]/x":                     "unsafe URL: IPv6",
		"https://localhost/x":                     "unsafe URL: Hostname localhost",
		"https://metadata.google.internal/x":      "unsafe URL: Hostname",
		"https://printer.local/x":                 "unsafe URL: Hostname printer.local",
		"ftp://oneaddress.io/x":                   "unsafe URL: Protocol",
		"https://api.oneaddress.io.local/verify":  "unsafe URL",
		"https://10.0.0.5/api/verify-result":      "unsafe URL: IPv4 address 10.0.0.5",
		"https://192.168.1.1:8443/verify-result":  "unsafe URL: IPv4 address 192.168.1.1",
		"https://[::1]/x":                         "unsafe URL: IPv6",
		"https://[2002:a9fe:a9fe::1]/x":           "unsafe URL: IPv6",
		"https://example.com@evil.example/verify": "non-OneAddress host",
	}
	for u, want := range cases {
		err := SendVerifyResult(VerifyResultParams{CallbackURL: u, CallbackToken: "t", BatchID: 1, PartnerID: "p", Match: true, HTTPClient: client})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want it to contain %q", u, err, want)
		}
	}
	if len(ft.reqs) != 0 {
		t.Fatalf("%d requests sent to refused hosts", len(ft.reqs))
	}
}

func TestSendVerifyResultAllowlistAndStatus(t *testing.T) {
	t.Setenv("OA_CALLBACK_HOST_ALLOWLIST", " Staging.Example.com ")
	client, ft := fakeClient()
	ok := func(u string, extra []string) error {
		return SendVerifyResult(VerifyResultParams{CallbackURL: u, CallbackToken: "t", BatchID: 1, PartnerID: "p",
			Match: true, AllowedCallbackHosts: extra, HTTPClient: client})
	}
	if err := ok("https://staging.example.com/api/verify-result", nil); err != nil {
		t.Fatalf("env allowlist: %v", err)
	}
	if err := ok("https://relay.internal.example/api/verify-result", []string{"relay.internal.example"}); err != nil {
		t.Fatalf("param allowlist: %v", err)
	}
	if err := ok("https://partners.oneaddress.io/api/verify-result", nil); err != nil {
		t.Fatalf("subdomain: %v", err)
	}
	if len(ft.reqs) != 3 {
		t.Fatalf("requests = %d, want 3", len(ft.reqs))
	}
	ft.status = 401
	err := ok("https://oneaddress.io/api/verify-result", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("non-2xx: err = %v", err)
	}
}

func TestDefaultPinnedClientRefusesRedirect(t *testing.T) {
	c := newPinnedHTTPClient()
	if c.CheckRedirect == nil || !errors.Is(c.CheckRedirect(nil, nil), ErrRedirectRefused) {
		t.Fatal("default client follows redirects, which would carry a request past the host pin")
	}
}

// verifyBody is a signed-ready address.verify body with the callback fields.
func verifyBody(t *testing.T, extra map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(legacyBody(t, legacyAddress(""), nil)), &m); err != nil {
		t.Fatal(err)
	}
	m["event"] = "address.verify"
	m["batch_id"] = 314
	m["callback_url"] = "https://oneaddress.io/api/verify-result"
	m["callback_token"] = "tok_abc"
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func TestHandlerPostsVerifyResultToCallbackURL(t *testing.T) {
	client, ft := fakeClient()
	body := verifyBody(t, nil)
	h := plainHandler(nil).
		WithCallbackHTTPClient(client).
		WithVerify(func(UpdateEvent) (map[string]any, error) {
			return map[string]any{"match": true, "note": "on file"}, nil
		})
	body, headers := signAndHeaders(tvSecret, body, "")
	status, resp := h.Handle(body, headers)
	if status != 200 || resp["ok"] != true || resp["match"] != true {
		t.Fatalf("status=%d resp=%v, want the existing 200 answer", status, resp)
	}
	if len(ft.reqs) != 1 {
		t.Fatalf("callback requests = %d, want 1", len(ft.reqs))
	}
	r := ft.reqs[0]
	if r.method != "POST" || r.url != "https://oneaddress.io/api/verify-result" {
		t.Fatalf("callback = %s %s", r.method, r.url)
	}
	want := `{"batch_id":314,"partner_id":"` + ecdhPartnerID + `","result":"match","address_match":true,"note":"on file","token":"tok_abc"}`
	if r.body != want {
		t.Fatalf("callback body\n got %s\nwant %s", r.body, want)
	}
}

func TestHandlerVerifyCallbackFailuresAreLoggedNot500(t *testing.T) {
	match := func(UpdateEvent) (map[string]any, error) { return map[string]any{"match": false}, nil }
	cases := []struct {
		name    string
		extra   map[string]any
		fn      func(UpdateEvent) (map[string]any, error)
		status  int
		wantLog string
	}{
		{"missing callback_url", map[string]any{"callback_url": nil}, match, 200, "missing callback_url/callback_token"},
		{"missing callback_token", map[string]any{"callback_token": nil}, match, 200, "missing callback_url/callback_token"},
		{"no match in result", nil, func(UpdateEvent) (map[string]any, error) { return map[string]any{}, nil }, 200, "must return"},
		{"foreign host", map[string]any{"callback_url": "https://evil.example/cb"}, match, 200, "non-OneAddress host"},
		{"callback answers 500", nil, match, 500, "HTTP 500"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := captureLog(t)
			client, ft := fakeClient()
			if c.status == 500 {
				ft.status = 500
			}
			body := verifyBody(t, c.extra)
			h := plainHandler(nil).WithCallbackHTTPClient(client).WithVerify(c.fn)
			body, headers := signAndHeaders(tvSecret, body, "")
			status, resp := h.Handle(body, headers)
			if status != 200 || resp["ok"] != true {
				t.Fatalf("status=%d resp=%v, want 200", status, resp)
			}
			if !strings.Contains(buf.String(), c.wantLog) {
				t.Fatalf("log = %q, want it to contain %q", buf.String(), c.wantLog)
			}
		})
	}
}

// ── ConfirmUpdate ────────────────────────────────────────────────────────────

const vecPartner = "11111111-1111-4111-8111-111111111111"

// Captured from the TS SDK's confirmUpdate (tsx, Date.now pinned to
// 1792771200123, fetchImpl recording the request), Oct 2026.
var tsConfirmVectors = []struct {
	opts      ConfirmOptions
	body      string
	signature string
}{
	{
		ConfirmOptions{PartnerID: vecPartner, Secret: "whsec_confirm_vector", DispatchID: "4242",
			Status: ConfirmAlreadyCurrent, Note: "applied <ok> & done", LoaRef: "loa_abc", MemberName: "Jane"},
		`{"dispatch_id":4242,"partner_id":"11111111-1111-4111-8111-111111111111","status":"already_current","note":"applied <ok> & done","loa_ref":"loa_abc","member_name":"Jane"}`,
		"9070ff40d02557d009bb24c5e673a872c27a05a083978e11aeb706cbbea88bbd",
	},
	{
		ConfirmOptions{PartnerID: vecPartner, Secret: "whsec_confirm_vector", DispatchID: "7"},
		`{"dispatch_id":7,"partner_id":"11111111-1111-4111-8111-111111111111","status":"confirmed"}`,
		"5bcd23e608c0875bc4af7bba0419f25e61ed056c49846a4e45e9e8c19c1ee8be",
	},
}

func pinConfirmClock(t *testing.T) {
	t.Helper()
	prev := confirmNow
	confirmNow = func() time.Time { return time.UnixMilli(1792771200123) }
	t.Cleanup(func() { confirmNow = prev })
}

func TestConfirmUpdateSignsV2LikeTS(t *testing.T) {
	pinConfirmClock(t)
	for i, v := range tsConfirmVectors {
		client, ft := fakeClient()
		opts := v.opts
		opts.HTTPClient = client
		res := ConfirmUpdate(opts)
		if !res.OK || res.Status != 200 || res.Error != "" {
			t.Fatalf("vector %d: result %+v", i, res)
		}
		if len(ft.reqs) != 1 {
			t.Fatalf("vector %d: requests = %d", i, len(ft.reqs))
		}
		r := ft.reqs[0]
		if r.method != "POST" || r.url != "https://oneaddress.io/api/confirm" {
			t.Fatalf("vector %d: %s %s", i, r.method, r.url)
		}
		if r.body != v.body {
			t.Fatalf("vector %d body\n got %s\nwant %s", i, r.body, v.body)
		}
		for k, want := range map[string]string{
			"Content-Type":                   "application/json",
			"X-OneAddress-Timestamp":         "1792771200",
			"X-OneAddress-Signature":         v.signature,
			"X-OneAddress-Signature-Version": "2",
			"X-OneAddress-Client":            "partner-sdk-go/" + SDKVersion,
		} {
			if got := r.headers.Get(k); got != want {
				t.Fatalf("vector %d %s = %q, want %q", i, k, got, want)
			}
		}
		if r.headers.Get("Authorization") != "" {
			t.Fatalf("vector %d sent an Authorization header", i)
		}
	}
}

// The protocol package's known-answer vector for the v2 signing string.
func TestPullSigningStringV2Vector(t *testing.T) {
	got := pullSigningStringV2("1792771200", "get",
		"/api/partners/11111111-1111-4111-8111-111111111111/updates?limit=50&status=pending", "")
	want := "v2.1792771200.GET./api/partners/11111111-1111-4111-8111-111111111111/updates?limit=50&status=pending."
	if got != want {
		t.Fatalf("got %q", got)
	}
}

func TestConfirmUpdateValidation(t *testing.T) {
	client, ft := fakeClient()
	base := ConfirmOptions{PartnerID: vecPartner, Secret: "s", DispatchID: "12", HTTPClient: client}
	cases := []struct {
		name string
		mod  func(*ConfirmOptions)
		want string
	}{
		{"no partner", func(o *ConfirmOptions) { o.PartnerID = "" }, "partnerId is required"},
		{"no secret", func(o *ConfirmOptions) { o.Secret = "" }, "secret is required"},
		{"partner not a uuid", func(o *ConfirmOptions) { o.PartnerID = vecPartner + "\n" }, `received "11111111-1111-4111-8111-111111111111\n"`},
		{"empty dispatch", func(o *ConfirmOptions) { o.DispatchID = "" }, `dispatchId must be a positive integer, received ""`},
		{"zero dispatch", func(o *ConfirmOptions) { o.DispatchID = "0" }, "positive integer"},
		{"negative dispatch", func(o *ConfirmOptions) { o.DispatchID = "-3" }, "positive integer"},
		{"fractional dispatch", func(o *ConfirmOptions) { o.DispatchID = "1.5" }, "positive integer"},
		{"foreign base", func(o *ConfirmOptions) { o.AppBaseURL = "https://evil.example" }, "host must be one of"},
		{"http base", func(o *ConfirmOptions) { o.AppBaseURL = "http://oneaddress.io" }, "must use https"},
		{"loopback not opted in", func(o *ConfirmOptions) { o.AppBaseURL = "http://localhost:3000" }, "host must be one of"},
	}
	for _, c := range cases {
		o := base
		c.mod(&o)
		res := ConfirmUpdate(o)
		if res.OK || res.Status != 0 || !strings.Contains(res.Error, c.want) {
			t.Errorf("%s: %+v, want error containing %q", c.name, res, c.want)
		}
	}
	if len(ft.reqs) != 0 {
		t.Fatalf("%d requests sent despite a refusal", len(ft.reqs))
	}
}

func TestConfirmUpdateOriginAndErrors(t *testing.T) {
	client, ft := fakeClient()
	opts := ConfirmOptions{PartnerID: vecPartner, Secret: "s", DispatchID: " 12 ", HTTPClient: client,
		AppBaseURL: "https://App.OneAddress.io:8443/ignored/path"}
	if res := ConfirmUpdate(opts); !res.OK {
		t.Fatalf("%+v", res)
	}
	if ft.reqs[0].url != "https://app.oneaddress.io:8443/api/confirm" {
		t.Fatalf("url = %s, want the origin plus /api/confirm", ft.reqs[0].url)
	}

	opts.AppBaseURL = "http://localhost:3000"
	opts.AllowedHosts = []string{"localhost"}
	if res := ConfirmUpdate(opts); !res.OK || ft.reqs[1].url != "http://localhost:3000/api/confirm" {
		t.Fatalf("opted-in loopback: %+v %s", res, ft.reqs[1].url)
	}

	opts.AppBaseURL = ""
	ft.status, ft.body = 401, `{"error":"Invalid signature"}`
	if res := ConfirmUpdate(opts); res.OK || res.Status != 401 || res.Error != "Invalid signature" {
		t.Fatalf("401: %+v", res)
	}
	ft.status, ft.body = 502, `<html>bad gateway</html>`
	if res := ConfirmUpdate(opts); res.OK || res.Status != 502 || res.Error != "" {
		t.Fatalf("502: %+v", res)
	}
}
