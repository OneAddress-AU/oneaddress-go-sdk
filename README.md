# oneaddress-go-sdk — Go SDK

Official Go SDK for OneAddress partner webhook integrations.

## Installation

```bash
go get github.com/OneAddress-AU/oneaddress-go-sdk@latest
```

Requires Go 1.25+.

## Quick start

```go
package main

import (
    "encoding/json"
    "io"
    "log"
    "net/http"
    "os"
    "strings"

    oneaddress "github.com/OneAddress-AU/oneaddress-go-sdk"
)

func main() {
    handler := oneaddress.NewHandler(
        os.Getenv("WEBHOOK_SECRET"),
        os.Getenv("PARTNER_PRIVATE_KEY_PEM"),
        func(event oneaddress.UpdateEvent) error {
            // On address.updated, consumer identity (Name / AccountNumber /
            // KnownNames) is recovered from the encrypted envelope — Email is
            // NOT carried, so match on name / account_number instead.
            log.Printf("Address update for %s (acct %s): %s, %s %s %s",
                event.Customer.Name,
                event.Customer.AccountNumber,
                event.Address.Street,
                event.Address.Suburb,
                event.Address.State,
                event.Address.Postcode,
            )
            // event.LoaRef (when non-empty) is the proof-of-receipt hash to
            // echo back as `loa_ref` in your /api/confirm callback.
            // TODO: persist to your database
            return nil
        },
    )

    http.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
        body, _ := io.ReadAll(r.Body)

        headers := make(map[string]string)
        for k := range r.Header {
            headers[strings.ToLower(k)] = r.Header.Get(k)
        }

        status, resp := handler.Handle(string(body), headers)
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(status)
        json.NewEncoder(w).Encode(resp)
    })

    http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        w.Write([]byte(`{"status":"ok"}`))
    })

    port := os.Getenv("PORT")
    if port == "" {
        port = "8080"
    }
    log.Printf("OneAddress webhook server on http://localhost:%s/webhook", port)
    log.Fatal(http.ListenAndServe(":"+port, nil))
}
```

## Environment variables

| Variable | Description |
|---|---|
| `WEBHOOK_SECRET` | HMAC-SHA256 webhook secret from the Partner Portal |
| `PARTNER_PRIVATE_KEY_PEM` | PKCS#8 PEM private key for address decryption |
| `PARTNER_ID` | Your partner UUID |
| `PORT` | HTTP port (default 8080) |

## API reference

### `VerifySignature(rawBody, signature, timestamp, secret string) bool`

Verify the HMAC-SHA256 webhook signature. Signs `timestamp + "." + rawBody`.

### `IsFreshTimestamp(timestamp string, toleranceSecs int) bool`

Return `true` if the timestamp is within `toleranceSecs` of now.

### `VerifyWithGrace(rawBody, timestamp, signature, current string, previous *string, graceUntil *time.Time) bool`

Verify with grace-window fallback for secret rotations.

### `DecryptAddress(payload EncryptedPayload, privateKeyPKCS8B64, partnerID string) (map[string]any, error)`

Decrypt an ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted address payload (legacy `address_encrypted`).

### `DecryptSession(share SessionKeyShare, envelopeB64, privateKeyPKCS8B64, partnerID string) (*SessionData, error)`

Decrypt a D5 session envelope (current dispatch model). Unwraps `share.WrappedKey`
(ECDH-ES + HKDF-SHA256 + AES-256-GCM, info `oneaddress:session-key-wrap:{partnerID}`) to
recover the session key, then AES-256-GCM-decrypts `envelopeB64`. Look up the private key by
`share.KeyID` from your key store first. Returns `SessionData` with `NewAddress`,
`AccountNumber`, `VerifiedName`, `IDVerificationRef`, and `KnownNames`.

```go
var body map[string]json.RawMessage
json.Unmarshal(raw, &body)

var share oneaddress.SessionKeyShare
json.Unmarshal(body["session_key_share"], &share)
var envelope string
json.Unmarshal(body["session_envelope"], &envelope)

privKey := keyStore[share.KeyID]            // look up by key_id
data, err := oneaddress.DecryptSession(share, envelope, privKey, partnerID)
```

A webhook carries **either** `address_encrypted` (legacy) **or** `session_envelope` (D5),
never both — branch on which field is present. `Handle` does this routing for you.

## Keeping the key in a KMS or HSM

If your private key lives in a KMS or HSM that will not export it, pass a
`PrivateKeyOperations` delegate instead of the key:

```go
data, err := oneaddress.DecryptSessionWith(share, envelope, ops, partnerID)
loa, err := oneaddress.DecryptLoaEncryptedWith(loaEncrypted, ops, partnerID)
handler := oneaddress.NewHandler(secret, "", onUpdate).WithPrivateKeyOperations(ops)
```

The delegate performs only the one private-key step. HKDF, the AES-GCM unwrap of the
session key and the envelope decrypt stay in the SDK, unchanged. `Name()` is used in error
messages only. The three operations are separate optional interfaces; implement the ones
your KMS offers and the SDK detects them:

| Interface | Method | Share `alg` | What comes back from the KMS |
|---|---|---|---|
| `RSAOAEPDecrypter` | `DecryptRSAOAEP(wrappedKey)` | `RSA-OAEP-256+A256GCM` | The session key only (strongest) |
| `ECDHDeriver` | `DeriveSharedSecret(epkSPKI)` | `ECDH-ES+HKDF-SHA256+A256GCM` | That dispatch's raw 32-byte P-256 shared secret, no KDF |
| `XWingDecapsulator` | `DecapsulateXWing(kemCiphertext)` | `MLKEM768X25519+HKDF-SHA256+A256GCM` | That dispatch's raw 32-byte X-Wing shared secret, no KDF |

RSA is the strongest: the unwrap happens inside the KMS and only the session key comes
back. With ECDH and X-Wing the key never leaves the KMS, but a per-dispatch shared secret
does; it opens that one dispatch and nothing else. AWS KMS offers ECDH (`DeriveSharedSecret`)
and RSA; Google Cloud KMS offers RSA and X-Wing (`KEM_XWING`, `Decapsulate`); Azure Key
Vault and Vault Transit offer RSA.

A share needing an operation the delegate lacks is refused by name before anything is
called (`key source "..." cannot do DecryptRSAOAEP, which RSA-OAEP-256+A256GCM requires.`),
and a shared secret that is not exactly 32 bytes is refused. The delegate covers session
envelopes and `loa_encrypted`; the legacy `address_encrypted` and `customer_encrypted`
blobs need the raw key, and `Handle` refuses them with a 500 naming the delegate. Never
log, cache or persist what a delegate returns.

```go
type kmsRSA struct {
    client *kms.Client // e.g. AWS KMS
    keyID  string
}

func (k kmsRSA) Name() string { return "aws-kms:" + k.keyID }

func (k kmsRSA) DecryptRSAOAEP(wrapped []byte) ([]byte, error) {
    out, err := k.client.Decrypt(context.Background(), &kms.DecryptInput{
        KeyId:               &k.keyID,
        CiphertextBlob:      wrapped,
        EncryptionAlgorithm: types.EncryptionAlgorithmSpecRsaesOaepSha256,
    })
    if err != nil {
        return nil, err
    }
    return out.Plaintext, nil
}
```

## D5 `address.updated` payload shape (current)

Since the D5 mandate, an `address.updated` dispatch **no longer** sends a cleartext
`customer` block, a `customer_match`, or a cleartext `letter_of_authority`:

- **Consumer identity** (name / account_number / known_names) travels ONLY inside the
  encrypted `session_envelope`. `Handle` recovers it via `DecryptSession` and populates
  `event.Customer` (with `Email` left empty — email is not carried on D5).
- **Consent** travels as `loa_encrypted` — a `{ session_envelope, session_key_share }`
  object wrapped to the SAME `key_id` as the address envelope. `Handle` decrypts it,
  exposes the signed LOA on `event.D5LOA`, and computes `event.LoaRef`.
- **Proof-of-receipt**: echo `event.LoaRef` back as the `loa_ref` field in your
  `/api/confirm` callback so OneAddress can verify you decrypted a valid signed consent.

> `address.verify` and `account.verify` are **out of scope** of the mandate — those events
> still carry the cleartext `customer` block, and the SDK leaves that handling unchanged.

### `DecryptLoaEncrypted(loaEncrypted LoaEncrypted, privateKeyPKCS8B64, partnerID string) (*OneAddressD5LOA, error)`

Decrypt a `loa_encrypted` block to recover the signed `OneAddressD5LOA`. Uses the same
session-key-wrap machinery as the address envelope (`DecryptSession`). `Handle` calls this
for you; call it directly only if you route webhooks yourself.

### `CanonicalD5LoaForm(loa OneAddressD5LOA) string`

The exact string OneAddress signs, pipe-joined in order:
`consumer_name|authorisation_date|scope|update_uid|oneaddress_acn`.

### `D5LoaRef(loa OneAddressD5LOA) string`

`base64url(SHA-256(CanonicalD5LoaForm(loa)))`, unpadded. The value to echo in
`/api/confirm`. Carries no name in the clear — only computable after you decrypt the LOA.

### `VerifyD5LOA(loa OneAddressD5LOA, publicKeyPem string) bool`

Verify the ECDSA P-256 signature (IEEE-P1363 `r||s`) on a decrypted D5 LOA against
OneAddress's SPKI public key (from `/.well-known/oneaddress-loa-key.pem`). Returns `false`
for an invalid signature or the deprecated `HMAC-SHA256` algorithm.

### `ValidateAddress(raw map[string]any) error`

Returns an error unless `raw` has non-empty `street`/`suburb`/`state`/`postcode`/`country`.

### `CompareAddresses(a, b ComparableAddress) bool`

Conservative address match — expands AU street-suffix abbreviations (St→Street …), case-folds
suburb/state, left-pads postcode to 4 digits, treats country as optional.

### `NewHandler(webhookSecret, privateKeyPKCS8B64 string, onUpdate func(UpdateEvent) error) *Handler`

Create a handler. Optional behaviour is wired via chainable setters:

| Setter | Purpose |
|--------|---------|
| `.WithVerify(fn)` | Handle `address.verify` events; return `{"match": true}` |
| `.WithAccountVerify(fn)` | Handle pre-payment `account.verify`; return `{"status": "match"\|"no_match"\|"no_account"}` |
| `.WithGraceSecret(prev, until)` | Accept the previous webhook secret during the rotation grace window |
| `.WithIdempotencyStore(store)` | Dedup retried deliveries by dispatch id |
| `.WithToleranceSecs(n)` | Override the replay-window tolerance (default 300) |
| `.WithPrivateKeyOperations(ops)` | Use a KMS/HSM delegate instead of the raw key (pass `""` as the key). See "Keeping the key in a KMS or HSM" |
| `.WithAcceptedUpdateTypes(kinds...)` | Declare which kinds of changed detail this code can handle: `"address"` (always), `"phone"`, `"email"`. See below |
| `.WithTest(fn)` | Handle `address.test` / `address.test-dispatch` records. **Required to pass the portal's connection check.** See "Connection verification" below |

```go
handler := oneaddress.NewHandler(secret, privKey, onUpdate).
    WithAccountVerify(func(e oneaddress.AccountVerifyEvent) (map[string]any, error) {
        // e.Customer = {Email, Name, KnownNames, AccountNumber}
        row := db.Find(e.Customer.AccountNumber)
        if row == nil {
            return map[string]any{"status": "no_account"}, nil
        }
        return map[string]any{"status": "match"}, nil
    })
```

### `(*Handler).Handle(rawBody string, headers map[string]string) (int, map[string]any)`

Process a webhook. Returns HTTP status code and response body. Routes `address.updated`,
`contact.updated`, `address.verify`, `account.verify`, and (with `WithTest`) `address.test` /
`address.test-dispatch`; acknowledges unknown events with
`{"ok": true, "skipped": true}`. Every response issued after the signature verified also carries
`accepted_update_types`.

## Connection verification (`address.test`, `address.test-dispatch`)

Before you go live, OneAddress sends five `address.test` records, and the admin stress test sends
`address.test-dispatch`. Each is a real signed D5 dispatch (session envelope + key share) carrying
**fabricated** data plus `index`, `total` and `verification_id`. With `WithTest` wired, the handler
checks the signature and replay window, decrypts the envelope exactly like a real dispatch (a
`WithPrivateKeyOperations` delegate works too), passes a `TestEvent` to your callback and **never**
to `onUpdate`, then replies:

```json
{"ok": true, "test": true, "verification": true, "index": 3}
```

The portal counts a probe as decrypted only when the reply carries `verification: true`, and that is
sent only after a successful decrypt; a decrypt failure is a 500, as for a real dispatch. **Without
`WithTest`, test records are acknowledged `{"ok": true, "skipped": true}` and your receiver reads as
"decrypted 0 of 5".** Never write the test record to a customer record.

```go
handler.WithTest(func(e oneaddress.TestEvent) error {
    log.Printf("test %d/%d decrypted", e.Index, e.Total)
    return nil
})
```

## Phone and email updates

A OneAddress dispatch can carry a new **postal address**, a new **telephone
number** or a new **email address**, alone or together. Two things decide what
you receive:

1. **Consent**, ticked by a person in the partner portal (`accepted_update_types`).
2. **Capability**, declared by this code with `WithAcceptedUpdateTypes`.

A kind is dispatched to you only where BOTH hold, and the conformance run is
what ties them together: it reads your declaration off your first
acknowledgement, sends a real contact-only envelope for every kind you declared,
sends one kind you did NOT declare and requires you to refuse it, and fails the
run if the portal promises a kind this code has not declared.

```go
handler := oneaddress.NewHandler(secret, privKey, func(e oneaddress.UpdateEvent) error {
    account := e.Customer.AccountNumber
    // UpdateTypes says what is inside; read it rather than probing fields.
    // A phone-only change arrives as ["phone"] with a ZERO Address.
    for _, kind := range e.UpdateTypes {
        switch kind {
        case "address":
            db.UpdateAddress(account, e.Address)
        case "phone":
            db.UpdatePhone(account, e.NewPhone) // E.164
        case "email":
            db.UpdateEmail(account, e.NewEmail) // lowercased
        }
    }
    return nil
}).WithAcceptedUpdateTypes("phone", "email") // address is always in
```

What the handler guarantees:

| Situation | Response | `onUpdate` |
|---|---|---|
| Every kind in the envelope is declared | `200 {"ok": true, "accepted_update_types": [...]}` | runs |
| A kind you did not declare | `422 update_type_not_accepted` | never runs |
| A kind name this SDK build does not know | `422 invalid_update_types` | never runs |
| `contact.updated` without a session envelope | `400 missing_session_envelope` | never runs |

- **`address.updated` vs `contact.updated`.** A dispatch carrying an address is
  `address.updated` exactly as before, whether or not a contact detail rides
  beside it. One carrying no address is `contact.updated`. Both reach the same
  `onUpdate`; route on `UpdateTypes`, not on `Event`.
- **`UpdateEvent.Address` is the zero value on a contact-only update.** Every
  dispatch that existed before September 2026 carries one, and if you declare
  nothing you will never see the zero case.
- **`UpdateTypes` is literal.** `["phone"]` means the phone number changed and
  nothing else. It is never widened to include `"address"`.
- **Refusal is deliberate.** Acknowledging a kind you cannot store would look
  identical to success on both sides while the consumer has already paid. The
  422 leaves the dispatch unmarked in your idempotency store, so once you widen
  the declaration OneAddress's retry is processed rather than dismissed as a
  duplicate.
- **`accepted_update_types` rides every authenticated 2xx** and is withheld
  from a 401, so an unsigned caller learns nothing about this receiver.

## Conformance testing

```bash
npx @oneaddress/conformance test https://my-api.example.com/webhook
```

## Security

- Private keys never leave your server
- Timing-safe HMAC comparison via `crypto/subtle`
- Timestamp replay window enforced before signature check
- Auth tag validation included in AES-256-GCM

## Licence

Apache License 2.0. See [LICENSE](./LICENSE).

Apache-2.0 rather than MIT deliberately: it carries an **express patent grant**,
bounded to this package. OneAddress holds a pending patent application over the
address-change notification architecture, and this SDK is the recipient half of
it. Partners using it is the entire point, so an explicit, bounded grant is
clearer for you than MIT's silence on patents.
