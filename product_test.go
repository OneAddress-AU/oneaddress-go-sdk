package oneaddress

import (
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// product: the partner product line an account sits under, sealed beside
// account_number. Read tolerantly: anything malformed is nil and the update is
// still handled. Driven by the shared session_product vectors, which all five
// SDKs run.

type productGroup struct {
	ID                  string          `json:"id"`
	PartnerID           string          `json:"partner_id"`
	PartnerPrivKeyPKCS8 string          `json:"partner_private_key_pkcs8_b64"`
	SessionKeyShare     SessionKeyShare `json:"session_key_share"`
	SessionEnvelope     string          `json:"session_envelope"`
	ExpectedProduct     *Product        `json:"expected_product"`
}

func loadProductGroups(t *testing.T) []productGroup {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Groups []productGroup `json:"session_product"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Groups) == 0 {
		t.Fatal("no session_product vectors")
	}
	return v.Groups
}

func productGroupByID(t *testing.T, gs []productGroup, id string) productGroup {
	t.Helper()
	for _, g := range gs {
		if g.ID == id {
			return g
		}
	}
	t.Fatalf("no vector %s", id)
	return productGroup{}
}

// handleProduct sends one vector envelope through the handler at a fixed time.
func handleProduct(t *testing.T, g productGroup, now time.Time) (int, *UpdateEvent) {
	t.Helper()
	ts := strconv.FormatInt(now.Unix(), 10)
	body := map[string]any{
		"event": "address.updated", "oneaddress_version": "2026.1", "update_id": 48213,
		"partner_id": g.PartnerID, "user_id": "test:consumer",
		"timestamp":        now.UTC().Format(time.RFC3339Nano),
		"session_envelope": g.SessionEnvelope, "session_key_share": g.SessionKeyShare,
		"key_share_expiry": now.UTC().AddDate(0, 0, 90).Format(time.RFC3339Nano),
		"id_verification": map[string]any{
			"method": "identity_document", "verified_at": now.UTC().Format(time.RFC3339Nano),
			"verified": true, "platform": "oneaddress/v1",
		},
	}
	rawBody, _ := json.Marshal(body)
	headers := map[string]string{
		"X-OneAddress-Timestamp": ts,
		"X-OneAddress-Signature": sign(autSecret, ts, string(rawBody)),
	}
	var got *UpdateEvent
	h := NewHandler(autSecret, g.PartnerPrivKeyPKCS8, func(e UpdateEvent) error { got = &e; return nil }).WithRequireLoa(false)
	status, _ := h.Handle(string(rawBody), headers)
	return status, got
}

func TestProduct_VectorsCoverTheRequiredCases(t *testing.T) {
	gs := loadProductGroups(t)
	for _, id := range []string{"product-1", "product-2", "product-3"} {
		productGroupByID(t, gs, id)
	}
}

func TestProduct_SharedVectors_DecryptSession(t *testing.T) {
	for _, g := range loadProductGroups(t) {
		data, err := DecryptSession(g.SessionKeyShare, g.SessionEnvelope, g.PartnerPrivKeyPKCS8, g.PartnerID)
		if err != nil {
			t.Errorf("%s: decrypt failed: %v", g.ID, err)
			continue
		}
		if !reflect.DeepEqual(data.Product, g.ExpectedProduct) {
			t.Errorf("%s: Product = %+v, want %+v", g.ID, data.Product, g.ExpectedProduct)
		}
	}
}

func TestProduct_SharedVectors_Handler(t *testing.T) {
	for _, g := range loadProductGroups(t) {
		status, got := handleProduct(t, g, time.Now())
		if status != 200 || got == nil {
			t.Errorf("%s: status %d, event %v", g.ID, status, got)
			continue
		}
		if !reflect.DeepEqual(got.Product, g.ExpectedProduct) {
			t.Errorf("%s: event Product = %+v, want %+v", g.ID, got.Product, g.ExpectedProduct)
		}
	}
}

func TestReadProduct_MalformedIsNil(t *testing.T) {
	id := "0b6c2f7e-4d1a-4c3b-9e8f-5a6b7c8d9e0f"
	cases := []string{
		`"home"`, `[{"id":"` + id + `","code":"home"}]`, `null`, `7`, `{}`,
		`{"id":"` + id + `","name":"Home"}`,
		`{"id":"` + id + `","code":7}`,
		`{"code":"home","name":"Home"}`,
		`{"id":"` + id + `","code":"Home"}`,
		`{"id":"` + id + `","code":"-home"}`,
		`{"id":"` + id + `","code":"` + strings.Repeat("a", 41) + `"}`,
		`{"id":"` + id + `","code":"home\n"}`,
	}
	for _, c := range cases {
		if p := ReadProduct(json.RawMessage(c)); p != nil {
			t.Errorf("ReadProduct(%s) = %+v, want nil", c, p)
		}
	}
	got := ReadProduct(json.RawMessage(`{"id":"` + id + `","code":"` + strings.Repeat("a", 40) + `","name":""}`))
	if got == nil || got.Name != strings.Repeat("a", 40) {
		t.Errorf("40-character code with empty name: %+v", got)
	}
}

// A product-tagged envelope on the pre-change model. Before Product existed
// the SDK never read the field; these show an envelope carrying one, valid or
// malformed, decrypts and handles exactly as a plain one does on every earlier
// field.
func TestProduct_TaggedEnvelopeReadsAsPlainOnEarlierFields(t *testing.T) {
	gs := loadProductGroups(t)
	plain := productGroupByID(t, gs, "product-2")
	b, err := DecryptSession(plain.SessionKeyShare, plain.SessionEnvelope, plain.PartnerPrivKeyPKCS8, plain.PartnerID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, plainEvent := handleProduct(t, plain, now)
	for _, g := range gs {
		if g.ID == "product-2" {
			continue
		}
		a, err := DecryptSession(g.SessionKeyShare, g.SessionEnvelope, g.PartnerPrivKeyPKCS8, g.PartnerID)
		if err != nil {
			t.Errorf("%s: decrypt failed: %v", g.ID, err)
			continue
		}
		ac := *a
		ac.Product = nil
		if !reflect.DeepEqual(ac, *b) {
			t.Errorf("%s: earlier fields differ from the plain envelope: %+v vs %+v", g.ID, ac, *b)
		}
		status, ev := handleProduct(t, g, now)
		if status != 200 || ev == nil {
			t.Errorf("%s: status %d", g.ID, status)
			continue
		}
		evc := *ev
		evc.Product, evc.Raw = nil, nil
		pc := *plainEvent
		pc.Raw = nil
		if !reflect.DeepEqual(evc, pc) {
			t.Errorf("%s: event differs from the plain one apart from Product", g.ID)
		}
	}
}
