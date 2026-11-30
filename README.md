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

// maxBodyBytes caps what the webhook reads. A real dispatch is a few
// kilobytes; 1 MiB leaves ample room while stopping an unbounded body from
// being read into memory before the signature has been checked.
const maxBodyBytes = 1 << 20

func main() {
    handler := oneaddress.NewHandler(
        os.Getenv("WEBHOOK_SECRET"),
        os.Getenv("PARTNER_PRIVATE_KEY_PEM"),
        func(event oneaddress.UpdateEvent) error {
            // On address.updated, consumer identity (Name / AccountNumber /
            // KnownNames) is recovered from the encrypted envelope — Email is
            // NOT carried, so match on name / account_number instead.
            // Never log the decrypted name, account number or address: a log
            // line is a copy of the address outside your system of record.
            log.Printf("Address update received (dispatch %s)", event.DispatchID)
            // event.LoaRef (when non-empty) is the proof-of-receipt hash to
            // echo back as `loa_ref` in your /api/confirm callback.
            // TODO: persist to your database
            return nil
        },
    ).
        // OneAddress's LOA signing key, from /.well-known/oneaddress-loa-key.pem.
        // Optional: without it the handler fetches the published key and
        // caches it for a day. Either way an update whose consent proof is
        // missing, does not decrypt, does not verify or belongs to another
        // update is refused.
        WithLoaPublicKey(os.Getenv("ONEADDRESS_LOA_PUBLIC_KEY"))

    http.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
        body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
        if err != nil {
            http.Error(w, `{"error":"body too large"}`, http.StatusRequestEntityTooLarge)
            return
        }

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

### The v2 consent record and the name rule (24 Oct 2026)

Every LOA OneAddress signs from 24 October 2026 carries two signatures. The
original one (`oneaddress_signature`) is unchanged, so an older SDK keeps
verifying. The second, `oneaddress_signature_v2`, is signed for **you alone**:
it binds your `partner_id`, the update id and the SHA-256 of the envelope it
arrived beside (`envelope_sha256`), over a length-prefixed form defined in
`@oneaddress/protocol` and shared by all five SDKs as test vectors.

The LOA's `consumer_name` is now the legal name from the identity check, and
the envelope's `verified_name` is that same name. When v2 is present the
handler runs `CheckLoaV2` and refuses with a 500 whose `error` is the code if:

| Code | Meaning |
|---|---|
| `loa_v2_malformed` | a v2 field is missing or unencodable |
| `loa_v2_signature_invalid` | the v2 signature does not verify (checked only when the LOA key is configured) |
| `loa_v2_partner_mismatch` | it was signed for another recipient. Compared with `WithPartnerID`; without it, the HMAC-signed body's `partner_id` |
| `loa_v2_update_mismatch` | its `update_uid` is not the body's `update_id` |
| `loa_v2_envelope_mismatch` | it was signed beside a different envelope |
| `loa_v2_name_mismatch` | the envelope names someone other than the LOA |

Names are compared after `NormaliseLoaName`: Unicode NFKD, accents removed, lowercase,
whitespace collapsed. Punctuation is not folded. The binding checks run whether
or not you configured the LOA key; only the signature needs it.

**Typed aliases are signed, and checked after the verified name.** A v2 LOA carries
`consumer_typed_aliases`: up to three names the consumer typed, in a field of their
own so they cannot be mistaken for the verified `consumer_name`. For a v2 LOA the
handler hands on these signed aliases as the customer's known names (`TypedAliasesOf`),
never the envelope's own `known_names`. Each must share the verified first name, or be a short form of it of at
least three letters; a shared surname alone is not enough
(`IsAcceptableAlias`). So *Jane Doe* passes beside *Jane Citizen* (a married name),
*Tim Smith* passes beside *Timothy John Hooper*, and *Al Smith* beside
*Alexander Brown* does not, nor does *Robert Hooper* beside *Timothy Hooper*. An alias that fails is dropped, not refused. A v2 LOA
with no alias list, or more than three, is `loa_v2_malformed`. Match on the
verified name first and use an alias only when that fails.

An LOA without the v2 fields (`HasLoaV2` is false) is handled exactly as before.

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
envelopes, `loa_encrypted`, and `customer_encrypted` on `account.verify` in the session
shape, which is what an RSA-OAEP or X-Wing key receives. The legacy `address_encrypted` blob
and the ECDH-shape `customer_encrypted` need the raw key, and `Handle` refuses them with a
500 naming the delegate. Never log, cache or persist what a delegate returns.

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

### Consent proof (LOA)

By default the handler refuses, with a 500 before `onUpdate` runs, any `address.updated` or
`contact.updated` dispatch on either the D5 or the legacy path whose consent proof:

| `error` | Why |
|---------|-----|
| `loa_missing` | No `loa_encrypted` block, and `requireLoa` is on |
| `loa_decrypt_failed` | The block is present and does not decrypt |
| `loa_signature_invalid` | It decrypts and does not verify under the key |
| `loa_key_unavailable` | No key is pinned and the published one could not be fetched |
| `loa_update_mismatch` | It names a different `update_uid` from the envelope it arrived with |

A 500 rather than a 200 on purpose: OneAddress retries and records the failure, where a 200
would report a delivery whose consent nobody checked. **`requireLoa` is on by default (24 Oct
2026).** It used to follow the key, so a receiver holding a webhook secret and nothing else
accepted whatever that secret signed. With no `WithLoaPublicKey`, the handler fetches the key
from `https://oneaddress.io/.well-known/oneaddress-loa-key.pem` (change the origin with
`WithLoaPublicKeyBaseURL`, OneAddress hosts over https only) and caches it for a day; a failed
refresh keeps the key it holds. `WithRequireLoa(false)` opts out, and the handler then logs once
per process that consent is unverified.

The last three apply with or without a key: a proof that arrives and cannot be read, or is
for another update, is never dropped while the update applies.

### Refusals and error bodies

A declared kind must carry its value. An envelope whose `update_types` names `address` with
a required field missing, or `phone` / `email` with no `new_phone` / `new_email`, is refused
with `500 {"error": "invalid_decrypted_payload"}`, as is a legacy payload missing a field.

When your `onUpdate`, `WithVerify`, `WithAccountVerify` or `WithTest` callback returns an
error, the response is `500 {"error": "Internal handler error"}` and the error itself is
written to the standard `log` package, not to the response.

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
| `.WithVerify(fn)` | Handle `address.verify` events; return `{"match": bool}` (optionally `"note"`). The handler POSTs the result to the `callback_url` in the webhook body, which is the only place OneAddress reads it. See "Address verification results" below |
| `.WithAllowedCallbackHosts(hosts...)` | Extra hosts the verify result may be POSTed to, beside `oneaddress.io` and its subdomains. Staging or self-hosted relay only |
| `.WithCallbackHTTPClient(c)` | The `*http.Client` the verify result is sent with (default: 10 second timeout, no redirects) |
| `.WithAccountVerify(fn)` | Handle pre-payment `account.verify`; return `{"status": "match"\|"no_match"\|"no_account"}` |
| `.WithGraceSecret(prev, until)` | Accept the previous webhook secret during the rotation grace window |
| `.WithIdempotencyStore(store)` | Dedup retried deliveries by dispatch id. A store that also implements `AtomicIdempotencyStore` (such as `NewMemoryIdempotencyStore`) is claimed atomically: a delivery arriving while another of the same dispatch is still running gets `503 dispatch_in_progress` with `retry_after` (set it as `Retry-After`). The older `Has` / `Set` store still works, with a window between the two calls in which two deliveries can both process |
| `.WithToleranceSecs(n)` | Override the replay-window tolerance (default 300). Must be 1 to 86400 (`MaxToleranceSecs`); anything else panics at construction |
| `.WithLoaPublicKey(pem)` | Pin the key the consent proof (LOA) is verified against, so the handler does not fetch it. See "Consent proof (LOA)" below |
| `.WithRequireLoa(bool)` | Refuse an update with no `loa_encrypted`, or one whose LOA does not verify. **Defaults to on**; pass `false` to opt out explicitly |
| `.WithLoaPublicKeyBaseURL(url)` | Where the LOA key is fetched from when none is pinned (default `https://oneaddress.io`). Panics on a non-OneAddress host or plain http |
| `.WithPrivateKeyOperations(ops)` | Use a KMS/HSM delegate instead of the raw key (pass `""` as the key). See "Keeping the key in a KMS or HSM" |
| `.WithAcceptedUpdateTypes(kinds...)` | Declare which kinds of changed detail this code can handle: `"address"` (always), `"phone"`, `"email"`. See below |
| `.WithTest(fn)` | Handle `address.test` / `address.test-dispatch` records. **Required to pass the portal's connection check.** See "Connection verification" below |
| `.WithRetraction(fn)` | Handle `update.retracted`: disregard an update already delivered. See "Retractions" below |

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

## Address verification results

OneAddress reads an `address.verify` outcome only from a POST to the `callback_url` in the
webhook body (`/api/verify-result`), never from your 200. With `WithVerify` set, the handler
makes that POST for you once your callback returns `{"match": bool}`. It refuses an unsafe URL
and any host other than `oneaddress.io` and its subdomains (widen with
`WithAllowedCallbackHosts` or `OA_CALLBACK_HOST_ALLOWLIST`, staging only). A missing
`callback_url` or `callback_token`, a missing `match`, or a failed callback is logged and the
webhook is still answered 200: a retry would re-run your callback, and OneAddress times the
verify out on its side.

Handling `address.verify` without the `Handler`? Call `SendVerifyResult` yourself:

```go
err := oneaddress.SendVerifyResult(oneaddress.VerifyResultParams{
    CallbackURL:   body.CallbackURL,
    CallbackToken: body.CallbackToken,
    BatchID:       body.BatchID,
    PartnerID:     os.Getenv("PARTNER_ID"),
    Match:         matched,
})
```

## Confirming a dispatch

Tell OneAddress you have applied a dispatch with `ConfirmUpdate`, once per dispatch, with one
status true of the whole delivery (`ConfirmConfirmed`, `ConfirmAlreadyCurrent`,
`ConfirmFailed`, `ConfirmNoMatch`). It signs with version 2 and sends no `Authorization`
header. A non-2xx comes back in the result, never as a panic or Go error, so log it.

```go
res := oneaddress.ConfirmUpdate(oneaddress.ConfirmOptions{
    PartnerID:  os.Getenv("PARTNER_ID"),       // your partner UUID
    Secret:     os.Getenv("OA_CONFIRM_SECRET"), // or the webhook secret if you have not minted one
    DispatchID: event.DispatchID,               // from X-OneAddress-Dispatch
    Status:     oneaddress.ConfirmConfirmed,
    LoaRef:     event.LoaRef,
    Note:       "crm_updated",                  // a short code, shown to the consumer; never the address
})
if !res.OK {
    log.Printf("oneaddress confirm failed: %d %s", res.Status, res.Error)
}
```

`PartnerID` must be a UUID and `DispatchID` a positive integer; anything else is refused before
a request is sent. The request goes to `https://oneaddress.io` unless `AppBaseURL` names
`app.oneaddress.io` or a host in `AllowedHosts`.

## Connection verification (`address.test`, `address.test-dispatch`)

Before you go live, OneAddress sends five `address.test` records, and the admin stress test sends
`address.test-dispatch`. Each is a real signed D5 dispatch (session envelope + key share) carrying
**fabricated** data plus `index`, `total` and `verification_id`. With `WithTest` wired, the handler
checks the signature and replay window, decrypts the envelope exactly like a real dispatch (a
`WithPrivateKeyOperations` delegate works too), passes a `TestEvent` to your callback and **never**
to `onUpdate`, then replies:

```json
{"ok": true, "test": true, "verification": true, "index": 3, "commitment": "<64 hex characters>"}
```

`commitment` is a lowercase hex HMAC-SHA256, under the webhook secret that verified the request,
over the verification id, the index and the decrypted name and structured address. OneAddress
recomputes it over the record it sent, so it proves the envelope was decrypted. The handler adds it
whenever `index` is a positive integer and `verification_id` is present, keyed with the previous
secret when that is the one that matched inside a rotation grace window. If you answer
`address.test` without the handler, use `MatchingWebhookSecret` and `ComputeVerificationCommitment`
with the fields exactly as decrypted (`verified_name`, and `new_address`'s `street`, `suburb`,
`state`, `postcode` and `country`).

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

## Retractions (`update.retracted`)

OneAddress sends `update.retracted` when an update it already delivered must be disregarded: the
identity check that authorised it is believed not to have been passed by the consumer
(`suspected_fraud`), the consumer says they did not make the change (`consumer_disputed`), or it
was sent in error (`issued_in_error`). It is signed like every other webhook and carries no address
and nothing encrypted. `e.RetractsDispatchID` is the original delivery's `UpdateEvent.DispatchID`.

```go
handler.WithRetraction(func(e oneaddress.RetractionEvent) error {
    // Treat the update as not authorised by the consumer. Restore the value it
    // replaced or flag the record for review. Send nothing to the new address,
    // phone or email it carried. Record the retraction durably.
    return db.RetractUpdate(e.RetractsDispatchID, e.Reason)
})
```

Return nil and the handler replies `{"ok": true, "retracted": true}`, which OneAddress records as
your acknowledgement. Return an error and it replies 500, so OneAddress retries. Without
`WithRetraction` the event is acknowledged `skipped` and recorded as not acted on, and we contact
you by another channel. Keep the dispatch id of every update you apply so a retraction can find it.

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
- Timestamp replay window enforced before signature check, bounded to one day
- Consent proof enforced, verified and bound to its update by default
- Handler error detail logged locally, never returned to the caller
- Auth tag validation included in AES-256-GCM

## Update check

Call it once at startup and the SDK tells you when a newer version is published. It never installs anything: a receiver holds your decryption key, so updating stays a change you review and deploy.

```go
updates := oneaddress.StartUpdateCheck(oneaddress.UpdateCheckOptions{}) // logs to stderr
// in /metrics: oneaddress.UpdateCheckMetric(updates.Current())
```

- Asks the Go module proxy (`proxy.golang.org`) for one version number, at most once a day, in the background.
- Sends a plain GET with no partner id and no identifying header.
- When behind, logs one line: `update available: X -> Y, see https://partners.oneaddress.io/#updating-safely`.
- A refused connection or a proxy 403 logs nothing.
- `ONEADDRESS_UPDATE_CHECK=off` stops it. It does not run unless you start it.

Each confirm also sends `X-OneAddress-Client: partner-sdk-go/<version>`, which names this SDK and its version and nothing about you or your customers. The partner portal's Webhook screen uses it to show when an update exists.

We recommend against auto-updating a receiver. The guide linked above covers upgrading and rolling back.

## Licence

Apache License 2.0. See [LICENSE](./LICENSE).

Apache-2.0 rather than MIT deliberately: it carries an **express patent grant**,
bounded to this package. OneAddress holds a pending patent application over the
address-change notification architecture, and this SDK is the recipient half of
it. Partners using it is the entire point, so an explicit, bounded grant is
clearer for you than MIT's silence on patents.
