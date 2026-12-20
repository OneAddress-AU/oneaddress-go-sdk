package oneaddress

// LOA version 2 (24 Oct 2026), against the shared vectors and through the
// handler. The vectors are the loa_v2 section of
// packages/protocol/src/test-vectors.json, the same file the TypeScript,
// Python, Java and C# SDKs run.
//
// Mutation (24 Oct 2026): final sigma not folded, RED (vector); diacritics not
// folded, RED; partner check removed, RED; known-name filter skipped, RED;
// float update_id formatted with a decimal, RED (case-ok); v2 applied to a
// v1-only LOA, RED.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"reflect"
	"testing"
)

type loaV2Vectors struct {
	SigningKey struct {
		Private string `json:"private_key_pkcs8_pem"`
		Public  string `json:"public_key_spki_pem"`
	} `json:"signing_key"`
	Canonical []struct {
		ID          string         `json:"id"`
		Fields      map[string]any `json:"fields"`
		Canonical   string         `json:"canonical"`
		SignatureV2 string         `json:"signature_v2"`
	} `json:"canonical"`
	CanonicalRefused []struct {
		ID     string         `json:"id"`
		Field  string         `json:"field"`
		Fields map[string]any `json:"fields"`
	} `json:"canonical_refused"`
	EnvelopeDigest []struct {
		ID       string `json:"id"`
		Envelope any    `json:"envelope"`
		Input    string `json:"digest_input"`
		SHA256   string `json:"sha256"`
	} `json:"envelope_digest"`
	Normalise []struct {
		Input      string `json:"input"`
		Normalised string `json:"normalised"`
		FirstName  string `json:"first_name"`
		Surname    string `json:"surname"`
	} `json:"normalise"`
	NamesMatch []struct {
		A, B  string
		Match bool
	} `json:"names_match"`
	AliasRule []struct {
		ID           string `json:"id"`
		VerifiedName string `json:"verified_name"`
		Alias        string `json:"alias"`
		Acceptable   bool   `json:"acceptable"`
	} `json:"alias_rule"`
	AliasLists []struct {
		ID           string   `json:"id"`
		VerifiedName string   `json:"verified_name"`
		Aliases      []any    `json:"aliases"`
		Accepted     []string `json:"accepted"`
	} `json:"alias_lists"`
	Cases []struct {
		ID                   string          `json:"id"`
		LOA                  json.RawMessage `json:"loa"`
		PartnerID            string          `json:"partner_id"`
		UpdateID             any             `json:"update_id"`
		Envelope             any             `json:"envelope"`
		EnvelopeVerifiedName string          `json:"envelope_verified_name"`
		Expect               string          `json:"expect"`
		AcceptedAliases      []string        `json:"accepted_aliases"`
	} `json:"cases"`
}

func loadLoaV2Vectors(t *testing.T) loaV2Vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		LoaV2 loaV2Vectors `json:"loa_v2"`
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	return all.LoaV2
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// aliasesOf is nil when the vector has no list, so CanonicalLoaV2 refuses it.
func aliasesOf(m map[string]any) []string {
	raw, ok := m["consumer_typed_aliases"].([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, a := range raw {
		s, _ := a.(string)
		out = append(out, s)
	}
	return out
}

func fieldsOf(m map[string]any) LoaV2Fields {
	return LoaV2Fields{
		ConsumerName: str(m, "consumer_name"), AuthorisationDate: str(m, "authorisation_date"), Scope: str(m, "scope"),
		UpdateUID: str(m, "update_uid"), PartnerID: str(m, "partner_id"), EnvelopeSHA256: str(m, "envelope_sha256"),
		ConsumerTypedAliases: aliasesOf(m),
	}
}

func TestLoaV2Vectors(t *testing.T) {
	v := loadLoaV2Vectors(t)
	for _, c := range v.Canonical {
		got, err := CanonicalLoaV2(fieldsOf(c.Fields))
		if err != nil || got != c.Canonical {
			t.Errorf("%s: canonical %q err %v", c.ID, got, err)
		}
		pid, sha, sig := str(c.Fields, "partner_id"), str(c.Fields, "envelope_sha256"), c.SignatureV2
		aliases := aliasesOf(c.Fields)
		loa := OneAddressD5LOA{
			ConsumerName: str(c.Fields, "consumer_name"), AuthorisationDate: str(c.Fields, "authorisation_date"),
			Scope: str(c.Fields, "scope"), UpdateUID: str(c.Fields, "update_uid"), SignatureAlgorithm: "ECDSA-P256",
			PartnerID: &pid, EnvelopeSHA256: &sha, OneAddressSignatureV2: &sig, ConsumerTypedAliases: &aliases,
		}
		if !VerifyD5LOAv2(loa, v.SigningKey.Public) {
			t.Errorf("%s: v2 signature did not verify", c.ID)
		}
	}
	for _, r := range v.CanonicalRefused {
		_, err := CanonicalLoaV2(fieldsOf(r.Fields))
		fe, ok := err.(*LoaV2FieldError)
		if !ok || fe.Field != r.Field {
			t.Errorf("%s: want refusal of %s, got %v", r.ID, r.Field, err)
		}
	}
	if _, err := CanonicalLoaV2(LoaV2Fields{ConsumerName: "A\xff", ConsumerTypedAliases: []string{}}); err == nil {
		t.Error("invalid UTF-8 must be refused")
	}
	for _, d := range v.EnvelopeDigest {
		in, err := LoaV2EnvelopeDigestInput(d.Envelope)
		if err != nil || in != d.Input {
			t.Errorf("%s: input %q err %v", d.ID, in, err)
		}
		if got, _ := LoaEnvelopeSHA256(d.Envelope); got != d.SHA256 {
			t.Errorf("%s: sha %s", d.ID, got)
		}
	}
	for _, n := range v.Normalise {
		if got := NormaliseLoaName(n.Input); got != n.Normalised {
			t.Errorf("normalise %q = %q, want %q", n.Input, got, n.Normalised)
		}
		if got := LoaSurname(n.Input); got != n.Surname {
			t.Errorf("surname %q = %q, want %q", n.Input, got, n.Surname)
		}
		if got := LoaFirstName(n.Input); got != n.FirstName {
			t.Errorf("first name %q = %q, want %q", n.Input, got, n.FirstName)
		}
	}
	for _, m := range v.NamesMatch {
		if got := LoaNamesMatch(m.A, m.B); got != m.Match {
			t.Errorf("match %q %q = %v", m.A, m.B, got)
		}
	}
	for _, a := range v.AliasRule {
		if got := IsAcceptableAlias(a.VerifiedName, a.Alias); got != a.Acceptable {
			t.Errorf("%s: acceptable %v want %v", a.ID, got, a.Acceptable)
		}
	}
	for _, a := range v.AliasLists {
		if got := AcceptTypedAliases(a.VerifiedName, a.Aliases); !reflect.DeepEqual(got, a.Accepted) {
			t.Errorf("%s: accepted %v want %v", a.ID, got, a.Accepted)
		}
	}
	for _, c := range v.Cases {
		var loa OneAddressD5LOA
		if err := json.Unmarshal(c.LOA, &loa); err != nil {
			t.Fatal(err)
		}
		if !VerifyD5LOA(loa, v.SigningKey.Public) {
			t.Errorf("%s: v1 must verify on every case", c.ID)
		}
		if c.Expect == "v1_only" {
			if HasLoaV2(loa) {
				t.Errorf("%s: v1-only LOA read as v2", c.ID)
			}
			if got := TypedAliasesOf(loa); len(got) != 0 {
				t.Errorf("%s: v1-only LOA yielded signed aliases %v", c.ID, got)
			}
			continue
		}
		got := CheckLoaV2(loa, LoaV2Context{
			PartnerID: c.PartnerID, UpdateID: c.UpdateID, Envelope: c.Envelope,
			EnvelopeVerifiedName: c.EnvelopeVerifiedName, PublicKeyPem: v.SigningKey.Public,
		})
		want := c.Expect
		if want == "ok" {
			want = ""
		}
		if got != want {
			t.Errorf("%s: got %q want %q", c.ID, got, want)
		}
		if c.Expect == "ok" {
			if got := TypedAliasesOf(loa); !reflect.DeepEqual(got, c.AcceptedAliases) {
				t.Errorf("%s: aliases %v want %v", c.ID, got, c.AcceptedAliases)
			}
		}
	}
}

// ── Through the handler ──────────────────────────────────────────────────────

func vectorLoaKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	v := loadLoaV2Vectors(t)
	block, _ := pem.Decode([]byte(v.SigningKey.Private))
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*ecdsa.PrivateKey), v.SigningKey.Public
}

// v2Dispatch seals an envelope naming envelopeName and an LOA naming loaName,
// signed v1 and v2 for partnerForLoa beside that envelope. The LOA signs the
// envelope's known names through AcceptTypedAliases, as the relay does; sign
// may replace that list before signing, and mutate may alter the LOA after.
func v2Dispatch(t *testing.T, envelopeName, loaName, partnerForLoa string, knownNames []string, bodyUpdateID any, mutate func(*OneAddressD5LOA)) string {
	return v2DispatchSigning(t, envelopeName, loaName, partnerForLoa, knownNames, nil, bodyUpdateID, mutate)
}

func v2DispatchSigning(t *testing.T, envelopeName, loaName, partnerForLoa string, knownNames []string, signed []string, bodyUpdateID any, mutate func(*OneAddressD5LOA)) string {
	t.Helper()
	priv, _ := vectorLoaKey(t)
	pt := sessionPlaintext("4242")
	pt["verified_name"] = envelopeName
	pt["known_names"] = knownNames
	ptb, _ := json.Marshal(pt)
	share, env := sealSession(t, ptb)

	loa := fixtureLoa()
	loa.ConsumerName = loaName
	loa.UpdateUID = "4242"
	d1 := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	loa.OneAddressSignature = signP1363(t, priv, d1[:])
	digest, _ := LoaEnvelopeSHA256(env)
	pid := partnerForLoa
	loa.PartnerID, loa.EnvelopeSHA256 = &pid, &digest
	if signed == nil {
		raw := []any{}
		for _, n := range knownNames {
			raw = append(raw, n)
		}
		signed = AcceptTypedAliases(loaName, raw)
	}
	loa.ConsumerTypedAliases = &signed
	text, err := CanonicalD5LoaFormV2(loa)
	if err != nil {
		t.Fatal(err)
	}
	d2 := sha256.Sum256([]byte(text))
	sig := signP1363(t, priv, d2[:])
	loa.OneAddressSignatureV2 = &sig
	if mutate != nil {
		mutate(&loa)
	}
	body := map[string]any{
		"event": "address.updated", "oneaddress_version": "2026.1", "partner_id": ecdhPartnerID,
		"update_id": bodyUpdateID, "session_envelope": env, "session_key_share": share,
		"loa_encrypted": sealedLoa(t, loa),
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func TestLoaV2Handler(t *testing.T) {
	_, pub := vectorLoaKey(t)
	withKey := func(onUpdate func(UpdateEvent) error) *Handler {
		return defaultHandler(onUpdate).WithLoaPublicKey(pub)
	}

	t.Run("genuine v2 is delivered and known names are the signed aliases the rule admits", func(t *testing.T) {
		r := runParity(t, withKey, v2Dispatch(t, "timothy  JOHN hooper", "Timothy John Hooper", ecdhPartnerID,
			[]string{"Tim Hooper", "Tim", "Jane Citizen"}, 4242, nil))
		if r.status != 200 || r.calls != 1 {
			t.Fatalf("status=%d resp=%v", r.status, r.resp)
		}
		if !reflect.DeepEqual(r.event.Customer.KnownNames, []string{"Tim Hooper", "Tim"}) {
			t.Fatalf("known names %v", r.event.Customer.KnownNames)
		}
	})
	t.Run("the envelope's known names are ignored for v2; a signed alias the rule refuses is dropped", func(t *testing.T) {
		r := runParity(t, withKey, v2DispatchSigning(t, "Timothy John Hooper", "Timothy John Hooper", ecdhPartnerID,
			[]string{"Bob Brown"}, []string{"Robert Smith", "Tim Smith"}, 4242, nil))
		if r.status != 200 || !reflect.DeepEqual(r.event.Customer.KnownNames, []string{"Tim Smith"}) {
			t.Fatalf("status=%d resp=%v known=%v", r.status, r.resp, r.event.Customer.KnownNames)
		}
	})
	t.Run("a v2 LOA with no alias list is malformed", func(t *testing.T) {
		refused(t, runParity(t, withKey, v2Dispatch(t, "A B", "A B", ecdhPartnerID, nil, 4242,
			func(l *OneAddressD5LOA) { l.ConsumerTypedAliases = nil })), LoaV2Malformed)
	})
	t.Run("envelope naming somebody else is refused", func(t *testing.T) {
		refused(t, runParity(t, withKey, v2Dispatch(t, "Jane Citizen", "Timothy John Hooper", ecdhPartnerID, nil, 4242, nil)), LoaV2NameMismatch)
	})
	t.Run("LOA for another recipient is refused", func(t *testing.T) {
		refused(t, runParity(t, withKey, v2Dispatch(t, "A B", "A B", "22222222-2222-4222-8222-222222222222", nil, 4242, nil)), LoaV2PartnerMismatch)
	})
	t.Run("the configured partner id wins over the body", func(t *testing.T) {
		configured := func(onUpdate func(UpdateEvent) error) *Handler {
			return withKey(onUpdate).WithPartnerID("33333333-3333-4333-8333-333333333333")
		}
		refused(t, runParity(t, configured, v2Dispatch(t, "A B", "A B", ecdhPartnerID, nil, 4242, nil)), LoaV2PartnerMismatch)
	})
	t.Run("LOA for another update is refused", func(t *testing.T) {
		refused(t, runParity(t, withKey, v2Dispatch(t, "A B", "A B", ecdhPartnerID, nil, 1, nil)), LoaV2UpdateMismatch)
	})
	t.Run("LOA beside another envelope is refused", func(t *testing.T) {
		other := "ab"
		refused(t, runParity(t, withKey, v2Dispatch(t, "A B", "A B", ecdhPartnerID, nil, 4242,
			func(l *OneAddressD5LOA) { l.EnvelopeSHA256 = &other })), LoaV2SignatureInvalid)
		// Without the key the binding still catches it.
		refused(t, runParity(t, plainHandler, v2Dispatch(t, "A B", "A B", ecdhPartnerID, nil, 4242,
			func(l *OneAddressD5LOA) { l.EnvelopeSHA256 = &other })), LoaV2EnvelopeMismatch)
	})
	// Every LOA has carried v2 since 24 Oct 2026, so a v1-only one is a
	// captured record paired with another envelope (10 Dec 2026).
	t.Run("a v1-only LOA is refused", func(t *testing.T) {
		for _, h := range []func(func(UpdateEvent) error) *Handler{withKey, plainHandler} {
			r := runParity(t, h, v2Dispatch(t, "Jane Citizen", "Timothy John Hooper", ecdhPartnerID, []string{"Tim"}, 4242,
				func(l *OneAddressD5LOA) {
					l.PartnerID, l.EnvelopeSHA256, l.OneAddressSignatureV2, l.ConsumerTypedAliases = nil, nil, nil, nil
				}))
			if r.status != 422 || r.resp["error"] != "loa_v1_only" || r.calls != 0 {
				t.Fatalf("status=%d resp=%v calls=%d, want 422 loa_v1_only and no callback", r.status, r.resp, r.calls)
			}
		}
	})
}

// The legacy address_encrypted path hands on the SIGNED aliases too, never the
// blob's own knownNames (24 Oct 2026).
func TestLoaV2LegacyHandsOnSignedAliases(t *testing.T) {
	priv, pub := vectorLoaKey(t)
	addr := legacyAddress("")
	addr["fullName"] = "Timothy John Hooper"
	// Typed in the envelope, unsigned, and sharing neither name.
	addr["knownNames"] = []string{"Bob Brown"}
	pt, err := json.Marshal(addr)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := reEncryptForRecipient(pt, parityPartnerSPKI, []byte("oneaddress:"+ecdhPartnerID))
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through JSON, as the handler reads it.
	encJSON, _ := json.Marshal(enc)
	var encMap map[string]any
	_ = json.Unmarshal(encJSON, &encMap)

	loa := fixtureLoa()
	loa.ConsumerName = "Timothy John Hooper"
	d1 := sha256.Sum256([]byte(CanonicalD5LoaForm(loa)))
	loa.OneAddressSignature = signP1363(t, priv, d1[:])
	digest, err := LoaEnvelopeSHA256(encMap)
	if err != nil {
		t.Fatal(err)
	}
	pid := ecdhPartnerID
	signed := []string{"Tim Smith"}
	loa.PartnerID, loa.EnvelopeSHA256, loa.ConsumerTypedAliases = &pid, &digest, &signed
	text, err := CanonicalD5LoaFormV2(loa)
	if err != nil {
		t.Fatal(err)
	}
	d2 := sha256.Sum256([]byte(text))
	sig := signP1363(t, priv, d2[:])
	loa.OneAddressSignatureV2 = &sig

	body, _ := json.Marshal(map[string]any{
		"event": "address.updated", "oneaddress_version": "1", "partner_id": ecdhPartnerID,
		"update_id": loa.UpdateUID, "address_encrypted": encMap, "loa_encrypted": sealedLoa(t, loa),
	})
	withKey := func(onUpdate func(UpdateEvent) error) *Handler { return defaultHandler(onUpdate).WithLoaPublicKey(pub) }
	r := runParity(t, withKey, string(body))
	if r.status != 200 || !reflect.DeepEqual(r.event.Customer.KnownNames, []string{"Tim Smith"}) {
		t.Fatalf("status=%d resp=%v known=%v", r.status, r.resp, r.event.Customer.KnownNames)
	}
}
