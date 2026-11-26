package oneaddress

// ConfirmUpdate, ported from the TypeScript SDK's confirmUpdate: answering a
// dispatch is half the protocol, and getting the signature wrong is invisible
// from the partner's side (the update looks applied, the consumer's dashboard
// never turns green).

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ConfirmPath is the confirm route. Version 2 signs the path, so it is fixed.
const ConfirmPath = "/api/confirm"

// SignatureVersionHeader declares which signing string a request to
// OneAddress was signed over.
const SignatureVersionHeader = "X-OneAddress-Signature-Version"

// ConfirmStatus is what happened to a dispatch on your side.
type ConfirmStatus string

const (
	// ConfirmConfirmed: applied.
	ConfirmConfirmed ConfirmStatus = "confirmed"
	// ConfirmAlreadyCurrent: you already held these details; nothing changed.
	ConfirmAlreadyCurrent ConfirmStatus = "already_current"
	// ConfirmFailed: your system could not process it. OneAddress retries. When
	// you cannot tell a failure from a stranger, send this one.
	ConfirmFailed ConfirmStatus = "failed"
	// ConfirmNoMatch: you looked, and this person is not a customer of yours.
	// No retry, no refund; the consumer is asked to check the account number.
	ConfirmNoMatch ConfirmStatus = "no_match"
)

// ConfirmOptions are the inputs to ConfirmUpdate.
type ConfirmOptions struct {
	// PartnerID is your partner UUID from the Partner Portal.
	PartnerID string
	// Secret is your confirm secret if you have minted one, otherwise your
	// webhook secret. Once a confirm secret exists it is the ONLY thing
	// /api/confirm accepts, so a 401 after minting one means this is the old
	// secret.
	Secret string
	// DispatchID is from the X-OneAddress-Dispatch header (UpdateEvent.DispatchID).
	// It must be a positive integer.
	DispatchID string
	// Status defaults to ConfirmConfirmed. One call per dispatch, with one
	// status true of the whole delivery: the first confirmation is the one
	// that counts.
	Status ConfirmStatus
	// Note is an optional short code such as "crm_updated": a letter first,
	// then letters, digits or _ . : -, up to 64 characters, no run of five or
	// more digits. Any other text is replaced by OneAddress's own sentence for
	// the status. A kept code is shown to the consumer with the result. NEVER
	// put the address or any other decrypted detail in it: it travels in
	// cleartext.
	Note string
	// LoaRef echoes UpdateEvent.LoaRef, proving you decrypted the consent.
	LoaRef string
	// MemberName is the name you matched in your own records, if wanted.
	MemberName string
	// AppBaseURL overrides https://oneaddress.io. It must be https on
	// oneaddress.io, app.oneaddress.io or a host in AllowedHosts. Plain http is
	// accepted only for localhost or 127.0.0.1, and only when named in
	// AllowedHosts.
	AppBaseURL string
	// AllowedHosts are extra hosts AppBaseURL may name, for a staging or
	// self-hosted relay ONLY.
	AllowedHosts []string
	// HTTPClient sends the request. nil means a client with a 10 second
	// timeout that refuses redirects.
	HTTPClient *http.Client
}

// ConfirmResult is what ConfirmUpdate reports. It never returns an HTTP
// failure as a Go error, so a failed confirm is something you can see and log.
type ConfirmResult struct {
	// OK is true only on a 2xx.
	OK bool
	// Status is the HTTP status, or 0 if the request never completed.
	Status int
	// Error is OneAddress's error message or the local failure, when !OK.
	Error string
}

var partnerUUIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// confirmNow is the clock. A variable so tests can pin the timestamp.
var confirmNow = time.Now

// confirmBody fixes the key order to the TS SDK's, so the signed bytes match.
type confirmBody struct {
	DispatchID int64  `json:"dispatch_id"`
	PartnerID  string `json:"partner_id"`
	Status     string `json:"status"`
	Note       string `json:"note,omitempty"`
	LoaRef     string `json:"loa_ref,omitempty"`
	MemberName string `json:"member_name,omitempty"`
}

// ConfirmUpdate tells OneAddress you have applied (or could not apply) a
// dispatched update, signed with version 2 and no Authorization header.
//
// The body is serialised once and those exact bytes are signed and sent, and
// the timestamp is in seconds. A non-2xx is returned in the result, not as an
// error.
//
//	res := oneaddress.ConfirmUpdate(oneaddress.ConfirmOptions{
//	    PartnerID:  os.Getenv("OA_PARTNER_ID"),
//	    Secret:     os.Getenv("OA_CONFIRM_SECRET"),
//	    DispatchID: event.DispatchID,
//	    Status:     oneaddress.ConfirmConfirmed,
//	    Note:       "crm_updated",
//	})
//	if !res.OK {
//	    log.Printf("oneaddress confirm failed: %d %s", res.Status, res.Error)
//	}
func ConfirmUpdate(opts ConfirmOptions) ConfirmResult {
	if opts.PartnerID == "" {
		return ConfirmResult{Error: "partnerId is required"}
	}
	if opts.Secret == "" {
		return ConfirmResult{Error: "secret is required"}
	}
	// /api/confirm casts partner_id to a UUID, and a stray newline or quote
	// came back as a bare 500 that read as OneAddress being down.
	if !partnerUUIDPattern.MatchString(opts.PartnerID) {
		return ConfirmResult{Error: fmt.Sprintf("partnerId must be your partner UUID from the portal, received %s", jsonQuote(opts.PartnerID))}
	}
	// An empty id (the header was absent) would otherwise confirm nothing and
	// still return 200.
	id, err := strconv.ParseInt(strings.TrimSpace(opts.DispatchID), 10, 64)
	if err != nil || id <= 0 {
		return ConfirmResult{Error: fmt.Sprintf("dispatchId must be a positive integer, received %s; it comes from the X-OneAddress-Dispatch header on the webhook you are confirming", jsonQuote(opts.DispatchID))}
	}

	status := opts.Status
	if status == "" {
		status = ConfirmConfirmed
	}
	body, err := marshalNoHTMLEscape(confirmBody{
		DispatchID: id,
		PartnerID:  opts.PartnerID,
		Status:     string(status),
		Note:       opts.Note,
		LoaRef:     opts.LoaRef,
		MemberName: opts.MemberName,
	})
	if err != nil {
		return ConfirmResult{Error: err.Error()}
	}

	timestamp := strconv.FormatInt(confirmNow().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(opts.Secret))
	mac.Write([]byte(pullSigningStringV2(timestamp, http.MethodPost, ConfirmPath, string(body))))
	signature := hex.EncodeToString(mac.Sum(nil))

	// A signed confirm is a working confirmation for five minutes, so it goes to
	// OneAddress or nowhere.
	base := opts.AppBaseURL
	if base == "" {
		base = OAAppBaseURL
	}
	origin, err := resolveConfirmOrigin(base, opts.AllowedHosts)
	if err != nil {
		return ConfirmResult{Error: err.Error()}
	}

	req, err := http.NewRequest(http.MethodPost, origin+ConfirmPath, bytes.NewReader(body))
	if err != nil {
		return ConfirmResult{Error: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OneAddress-Timestamp", timestamp)
	req.Header.Set("X-OneAddress-Signature", signature)
	req.Header.Set(SignatureVersionHeader, "2")
	// Which SDK sent this, for the partner portal's update notice.
	req.Header.Set("X-OneAddress-Client", "partner-sdk-go/"+SDKVersion)

	client := opts.HTTPClient
	if client == nil {
		client = newPinnedHTTPClient()
	}
	res, err := client.Do(req)
	if err != nil {
		return ConfirmResult{Error: err.Error()}
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode <= 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		return ConfirmResult{OK: true, Status: res.StatusCode}
	}
	// Surface our error text: a confirm that failed and cannot say why is what
	// this helper exists to prevent.
	var parsed struct {
		Error any `json:"error"`
	}
	out := ConfirmResult{Status: res.StatusCode}
	if raw, rerr := io.ReadAll(io.LimitReader(res.Body, 64<<10)); rerr == nil && json.Unmarshal(raw, &parsed) == nil {
		if s, ok := parsed.Error.(string); ok {
			out.Error = s
		}
	}
	return out
}

// pullSigningStringV2 is v2.${timestamp}.${METHOD}.${pathAndQuery}.${body},
// the string every signer of a request to OneAddress builds independently.
func pullSigningStringV2(timestamp, method, pathAndQuery, body string) string {
	return "v2." + timestamp + "." + strings.ToUpper(method) + "." + pathAndQuery + "." + body
}

// resolveConfirmOrigin applies the TS resolveAppOrigin rule: a OneAddress host
// or a named extra host, https unless loopback. Loopback is never on the
// default list here, because Go has no NODE_ENV to scope it to development.
func resolveConfirmOrigin(baseURL string, extraHosts []string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("[OneAddress SDK] confirmUpdate: appBaseUrl is not a valid URL")
	}
	allowed := []string{"oneaddress.io", "app.oneaddress.io"}
	for _, h := range extraHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allowed = append(allowed, h)
		}
	}
	host := strings.ToLower(u.Hostname())
	ok := false
	for _, h := range allowed {
		if h == host {
			ok = true
			break
		}
	}
	if !ok {
		return "", fmt.Errorf("[OneAddress SDK] confirmUpdate: appBaseUrl host must be one of: %s", strings.Join(allowed, ", "))
	}
	loopback := host == "localhost" || host == "127.0.0.1"
	if u.Scheme != "https" && !(loopback && u.Scheme == "http") {
		return "", fmt.Errorf("[OneAddress SDK] confirmUpdate: appBaseUrl must use https (plain http is accepted for localhost only)")
	}
	origin := u.Scheme + "://" + host
	if p := u.Port(); p != "" {
		origin += ":" + p
	}
	return origin, nil
}

// jsonQuote renders a value as JSON.stringify would, for error messages.
func jsonQuote(s string) string {
	b, err := marshalNoHTMLEscape(s)
	if err != nil {
		return strconv.Quote(s)
	}
	return string(b)
}
