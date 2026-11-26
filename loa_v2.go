package oneaddress

// LOA version 2 (24 Oct 2026): the consent record signed per recipient, bound
// to the envelope it travels beside, naming the identity-verified person.
//
// Mirrors packages/protocol/src/loa-v2.ts and the TypeScript SDK's checkLoaV2.
// Every definition here is pinned by the loa_v2 section of
// packages/protocol/src/test-vectors.json, which all five SDKs run.
//
// A v2 LOA carries three fields beside the v1 ones: partner_id (the recipient
// it was signed for), envelope_sha256 (the envelope it travels beside) and
// oneaddress_signature_v2. An LOA without them is handled exactly as before.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// LoaV2VersionTag is the first field of every v2 canonical form.
	LoaV2VersionTag = "oneaddress-loa/2"
	// LoaV2LegacyEnvelopeTag is the first field of the legacy-envelope digest input.
	LoaV2LegacyEnvelopeTag = "oneaddress-legacy-envelope/1"
	// LoaMaxTypedAliases is the most typed aliases a v2 record carries. A
	// longer list is malformed.
	LoaMaxTypedAliases = 3
	// LoaMinShortFormLetters is the shortest first name IsAcceptableAlias
	// treats as a short form.
	LoaMinShortFormLetters = 3
)

// The refusal codes, shared with every SDK so a recipient's logs read the same
// whichever language received the dispatch.
const (
	LoaV2Malformed        = "loa_v2_malformed"
	LoaV2SignatureInvalid = "loa_v2_signature_invalid"
	LoaV2PartnerMismatch  = "loa_v2_partner_mismatch"
	LoaV2UpdateMismatch   = "loa_v2_update_mismatch"
	LoaV2EnvelopeMismatch = "loa_v2_envelope_mismatch"
	LoaV2NameMismatch     = "loa_v2_name_mismatch"
)

// LoaV2FieldError is a field the v2 canonical form refuses to encode.
type LoaV2FieldError struct {
	Field  string
	Reason string
}

func (e *LoaV2FieldError) Error() string { return "LOA v2 field " + e.Field + " " + e.Reason }

// encodeLoaV2Field writes `<utf8 byte length>:<value>\n` after refusing what
// cannot be encoded portably: a C0 control character or DEL (the separator is
// one), or invalid UTF-8, whose byte length the other languages would count
// differently.
func encodeLoaV2Field(name, value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", &LoaV2FieldError{name, "is not well-formed Unicode"}
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", &LoaV2FieldError{name, "contains a control character"}
		}
	}
	return strconv.Itoa(len(value)) + ":" + value + "\n", nil
}

// LoaV2Fields are the values v2 binds, in signing order after the version tag.
type LoaV2Fields struct {
	ConsumerName      string
	AuthorisationDate string
	Scope             string
	UpdateUID         string
	PartnerID         string
	EnvelopeSHA256    string
	// ConsumerTypedAliases follow the scalar fields as a count and then one
	// field per alias. Nil is refused: a v2 record always states its list.
	ConsumerTypedAliases []string
}

// CanonicalLoaV2 is the exact string signed for a v2 LOA: the version tag, the
// scalar fields, then the number of typed aliases in decimal, then each alias,
// every one written `<utf8 byte length>:<value>\n`.
func CanonicalLoaV2(f LoaV2Fields) (string, error) {
	var b strings.Builder
	for _, kv := range [][2]string{
		{"version", LoaV2VersionTag},
		{"consumer_name", f.ConsumerName},
		{"authorisation_date", f.AuthorisationDate},
		{"scope", f.Scope},
		{"update_uid", f.UpdateUID},
		{"partner_id", f.PartnerID},
		{"envelope_sha256", f.EnvelopeSHA256},
	} {
		s, err := encodeLoaV2Field(kv[0], kv[1])
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	if f.ConsumerTypedAliases == nil {
		return "", &LoaV2FieldError{"consumer_typed_aliases", "is not a list"}
	}
	if len(f.ConsumerTypedAliases) > LoaMaxTypedAliases {
		return "", &LoaV2FieldError{"consumer_typed_aliases", "has more than " + strconv.Itoa(LoaMaxTypedAliases) + " entries"}
	}
	for _, v := range append([]string{strconv.Itoa(len(f.ConsumerTypedAliases))}, f.ConsumerTypedAliases...) {
		s, err := encodeLoaV2Field("consumer_typed_aliases", v)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	return b.String(), nil
}

// LoaV2EnvelopeDigestInput is the string whose UTF-8 bytes give
// envelope_sha256: a D5 session_envelope exactly as received, or a legacy
// address_encrypted object's four fields in a fixed length-prefixed encoding
// (an absent hkdfSalt encodes as ""). Any other shape is refused.
func LoaV2EnvelopeDigestInput(envelope any) (string, error) {
	switch e := envelope.(type) {
	case string:
		return e, nil
	case EncryptedPayload:
		return legacyDigestInput(e.EphemeralPublicKey, e.IV, e.Ciphertext, e.HKDFSalt, true, true, true, true)
	case map[string]any:
		epk, ok1 := e["ephemeralPublicKey"].(string)
		iv, ok2 := e["iv"].(string)
		ct, ok3 := e["ciphertext"].(string)
		salt, ok4 := e["hkdfSalt"].(string)
		if _, present := e["hkdfSalt"]; !present {
			ok4 = true
		}
		return legacyDigestInput(epk, iv, ct, salt, ok1, ok2, ok3, ok4)
	default:
		return "", &LoaV2FieldError{"envelope", "is neither a session_envelope string nor an address_encrypted object"}
	}
}

func legacyDigestInput(epk, iv, ct, salt string, ok ...bool) (string, error) {
	names := []string{"ephemeralPublicKey", "iv", "ciphertext", "hkdfSalt"}
	for i, good := range ok {
		if !good {
			return "", &LoaV2FieldError{names[i], "is not a string"}
		}
	}
	var b strings.Builder
	for _, kv := range [][2]string{{"tag", LoaV2LegacyEnvelopeTag}, {"ephemeralPublicKey", epk}, {"iv", iv}, {"ciphertext", ct}, {"hkdfSalt", salt}} {
		s, err := encodeLoaV2Field(kv[0], kv[1])
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	return b.String(), nil
}

// LoaEnvelopeSHA256 is lowercase hex SHA-256 of LoaV2EnvelopeDigestInput.
func LoaEnvelopeSHA256(envelope any) (string, error) {
	in, err := LoaV2EnvelopeDigestInput(envelope)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(in))
	return hex.EncodeToString(sum[:]), nil
}

// ── The name rule ────────────────────────────────────────────────────────────
//
// NFKD; drop general category M (folds diacritics); lowercase; map the final
// sigma to sigma (Go's ToLower does not apply the contextual rule that
// JavaScript, Python and Java do, so folding afterwards makes all five agree);
// split on ASCII whitespace; join with one space. Punctuation is left alone.

func isASCIISpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
}

// NormaliseLoaName is the name normalisation every SDK applies before comparing.
func NormaliseLoaName(name string) string {
	decomposed := norm.NFKD.String(name)
	var b strings.Builder
	for _, r := range decomposed {
		if unicode.Is(unicode.M, r) {
			continue
		}
		b.WriteRune(r)
	}
	lowered := strings.ReplaceAll(strings.ToLower(b.String()), "\u03c2", "\u03c3")
	return strings.Join(strings.FieldsFunc(lowered, isASCIISpace), " ")
}

// LoaSurname is the last token of the normalised name, or "".
func LoaSurname(name string) string {
	t := strings.Fields(NormaliseLoaName(name))
	if len(t) == 0 {
		return ""
	}
	return t[len(t)-1]
}

// LoaFirstName is the first token of the normalised name, or "".
func LoaFirstName(name string) string {
	t := strings.Fields(NormaliseLoaName(name))
	if len(t) == 0 {
		return ""
	}
	return t[0]
}

// LoaNamesMatch reports equality after NormaliseLoaName; two empty names never match.
func LoaNamesMatch(a, b string) bool {
	na := NormaliseLoaName(a)
	return na != "" && na == NormaliseLoaName(b)
}

// IsAcceptableAlias reports whether alias may stand beside verifiedName,
// compared after NormaliseLoaName: the alias first name equals the verified
// first name, OR one first name is a prefix of the other and the shorter has
// at least LoaMinShortFormLetters code points (Tim/Timothy yes, Al/Alexander
// no). A shared surname alone does not admit an alias. A single word is its
// own first name; an empty name on either side is never acceptable.
func IsAcceptableAlias(verifiedName, alias string) bool {
	vFirst, aFirst := LoaFirstName(verifiedName), LoaFirstName(alias)
	if vFirst == "" || aFirst == "" {
		return false
	}
	if aFirst == vFirst {
		return true
	}
	shorter, longer := aFirst, vFirst
	if utf8.RuneCountInString(aFirst) > utf8.RuneCountInString(vFirst) {
		shorter, longer = vFirst, aFirst
	}
	return utf8.RuneCountInString(shorter) >= LoaMinShortFormLetters && strings.HasPrefix(longer, shorter)
}

// AcceptTypedAliases is the typed aliases a record may carry, in order and
// original spelling: encodable by CanonicalLoaV2, not the verified name
// itself, no normalised duplicates, admitted by IsAcceptableAlias, then the
// first LoaMaxTypedAliases. Filter first, then cap, so a refused alias never
// takes a slot. Dropped, never refused.
func AcceptTypedAliases(verifiedName string, aliases []any) []string {
	out := []string{}
	seen := map[string]bool{NormaliseLoaName(verifiedName): true}
	for _, raw := range aliases {
		if len(out) >= LoaMaxTypedAliases {
			break
		}
		a, ok := raw.(string)
		if !ok {
			continue
		}
		if _, err := encodeLoaV2Field("alias", a); err != nil {
			continue
		}
		n := NormaliseLoaName(a)
		if n == "" || seen[n] || !IsAcceptableAlias(verifiedName, a) {
			continue
		}
		seen[n] = true
		out = append(out, a)
	}
	return out
}

// TypedAliasesOf is the signed typed aliases a recipient may match on,
// re-checked by AcceptTypedAliases. Empty for a v1-only LOA. For a v2 LOA these,
// never the envelope's known_names, are what the handler hands on.
func TypedAliasesOf(loa OneAddressD5LOA) []string {
	if !HasLoaV2(loa) || loa.ConsumerTypedAliases == nil {
		return []string{}
	}
	raw := make([]any, 0, len(*loa.ConsumerTypedAliases))
	for _, a := range *loa.ConsumerTypedAliases {
		raw = append(raw, a)
	}
	return AcceptTypedAliases(loa.ConsumerName, raw)
}

// ── The LOA ──────────────────────────────────────────────────────────────────

// HasLoaV2 reports whether the LOA carries a v2 signature.
func HasLoaV2(loa OneAddressD5LOA) bool { return loa.OneAddressSignatureV2 != nil }

// CanonicalD5LoaFormV2 is CanonicalLoaV2 over a decrypted LOA. A missing v2
// field is an error, which CheckLoaV2 reports as LoaV2Malformed.
func CanonicalD5LoaFormV2(loa OneAddressD5LOA) (string, error) {
	if loa.PartnerID == nil || loa.EnvelopeSHA256 == nil {
		return "", &LoaV2FieldError{"partner_id", "is missing"}
	}
	var aliases []string
	if loa.ConsumerTypedAliases != nil {
		aliases = *loa.ConsumerTypedAliases
		if aliases == nil {
			aliases = []string{}
		}
	}
	return CanonicalLoaV2(LoaV2Fields{
		ConsumerName:         loa.ConsumerName,
		AuthorisationDate:    loa.AuthorisationDate,
		Scope:                loa.Scope,
		UpdateUID:            loa.UpdateUID,
		PartnerID:            *loa.PartnerID,
		EnvelopeSHA256:       *loa.EnvelopeSHA256,
		ConsumerTypedAliases: aliases,
	})
}

// VerifyD5LOAv2 verifies the v2 signature: ECDSA P-256 over SHA-256, IEEE
// P1363, the same key as v1. False for invalid, malformed, or HMAC.
func VerifyD5LOAv2(loa OneAddressD5LOA, publicKeyPem string) bool {
	if loa.SignatureAlgorithm != "ECDSA-P256" || !HasLoaV2(loa) {
		return false
	}
	text, err := CanonicalD5LoaFormV2(loa)
	if err != nil {
		return false
	}
	pub, err := loadECDSAPublicKey(publicKeyPem)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(*loa.OneAddressSignatureV2)
	if err != nil || len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(text))
	return ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// LoaV2Context is what CheckLoaV2 compares a v2 LOA against.
type LoaV2Context struct {
	// PartnerID this receiver is configured as.
	PartnerID string
	// UpdateID is update_id from the signed webhook body, as parsed.
	UpdateID any
	// Envelope as received: the session_envelope string, or the legacy
	// address_encrypted object (map[string]any or EncryptedPayload).
	Envelope any
	// EnvelopeVerifiedName is the decrypted envelope's name.
	EnvelopeVerifiedName string
	// PublicKeyPem is OneAddress's LOA key. Empty skips the signature; the
	// bindings still run.
	PublicKeyPem string
}

// bodyUpdateIDString compares a number as its integer decimal form and a
// string as itself. Anything else never matches.
func bodyUpdateIDString(v any) (string, bool) {
	switch n := v.(type) {
	case string:
		return n, true
	case float64:
		if n == math.Trunc(n) && !math.IsInf(n, 0) && math.Abs(n) <= 1<<53 {
			return strconv.FormatInt(int64(n), 10), true
		}
	case int:
		return strconv.Itoa(n), true
	case int64:
		return strconv.FormatInt(n, 10), true
	}
	return "", false
}

// CheckLoaV2 runs every check a v2 LOA must pass, in the shared order, and
// returns the first refusal code or "": malformed, signature (when a key is
// given), partner, update, envelope, name.
func CheckLoaV2(loa OneAddressD5LOA, ctx LoaV2Context) string {
	if !HasLoaV2(loa) || loa.PartnerID == nil || loa.EnvelopeSHA256 == nil {
		return LoaV2Malformed
	}
	if _, err := CanonicalD5LoaFormV2(loa); err != nil {
		return LoaV2Malformed
	}
	if ctx.PublicKeyPem != "" && !VerifyD5LOAv2(loa, ctx.PublicKeyPem) {
		return LoaV2SignatureInvalid
	}
	if *loa.PartnerID != ctx.PartnerID {
		return LoaV2PartnerMismatch
	}
	if uid, ok := bodyUpdateIDString(ctx.UpdateID); !ok || uid != loa.UpdateUID {
		return LoaV2UpdateMismatch
	}
	digest, err := LoaEnvelopeSHA256(ctx.Envelope)
	if err != nil || digest != *loa.EnvelopeSHA256 {
		return LoaV2EnvelopeMismatch
	}
	if !LoaNamesMatch(ctx.EnvelopeVerifiedName, loa.ConsumerName) {
		return LoaV2NameMismatch
	}
	return ""
}

// errLoaV2 renders a refusal code as the handler's error text.
func errLoaV2(code string) string {
	return fmt.Sprintf("D5 LOA v2 refused (%s); refusing rather than applying an update the consent record does not cover", code)
}
