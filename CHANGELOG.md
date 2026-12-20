# Changelog

All notable changes to `github.com/OneAddress-AU/oneaddress-go-sdk` are
documented here, from this entry on. Earlier releases are recorded in the git
history only.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this module adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.0] - 2026-12-19

### Integration compatibility

- Added support for the optional ML-KEM-1024 and P-384 hybrid key type. Existing keys continue to work.
- Updated the Go toolchain pin to 1.26.12.
- Before upgrading, run conformance against your integration and refresh any legacy test fixtures that lack the signed fields described below.

### Changed: dispatches are checked against what the signed body covers

- A D5 dispatch whose id arrives in the `X-OneAddress-Dispatch` header but not in the signed body is refused, 400 `dispatch_id_unsigned`. OneAddress writes the id into every D5 body it signs.
- An update applies once. `address.updated` and `contact.updated` are also claimed in the idempotency store under `update:<update_id>:<sha256 of session_envelope>`, so a replay under a fresh dispatch id answers `duplicate: true`. `UpdateIdempotencyKey` returns the key. The envelope hash keeps a customer's second account at the same partner, which arrives under the same `update_id` with its own envelope, from being answered as a duplicate.
- The kinds sealed in the envelope must be listed in the body's `update_types` (absent means address only), or the dispatch is refused, 422 `update_types_exceed_body`.
- A consent record (LOA) with no v2 binding is refused, 422 `loa_v1_only`. Every LOA has carried v2 since 24 October 2026.
- A test record that names a `verification_id` must have been sealed for that test (`test_verification_id` in the envelope), or it is refused, 422 `test_envelope_unbound`, and no commitment is returned.

## [1.2.0]

### Added: `WithRetraction` for `update.retracted`

- A new handler option, called when OneAddress tells you to disregard an update it already delivered. `RetractionEvent` names the original delivery by its dispatch id and `update_id` and carries no address. The handler replies `{"ok": true, "retracted": true}` once the callback returns nil, 500 on an error, and `skipped` naming `WithRetraction` when the option is not set. See "Retractions" in the README.

## [1.1.1]

### Fixed: the LOA key fetch no longer follows redirects

- `FetchLoaPublicKey` (and so `CachedLoaPublicKey` and the handler's default key lookup) refuses
  a redirect rather than following it. The host allowlist is checked on the URL asked for, so a
  followed redirect could have served the key that consent proofs are verified against from
  another host. The Java and C# SDKs already refused redirects.

## [1.1.0]

**Upgrading:** This release changes a default. A dispatch now has to
carry a verified consent proof (LOA) unless the receiver opts out with `WithRequireLoa(false)`, and
with no key pinned the handler fetches OneAddress's LOA key from
`https://oneaddress.io/.well-known/oneaddress-loa-key.pem`. A receiver configured
with the webhook secret alone used to accept any dispatch that secret signed. Details
under "Changed: the consent proof is required by default" below.

Brings the handler to parity with the TypeScript SDK (`@oneaddress/partner-sdk`)
on five refusals. Every exported name is unchanged; the additions are new.

### Fixed

- Docs for the confirm and verify-result `note`: it is kept only when it is a short code such as `crm_updated`, and the consumer sees a kept code beside the result. Any other text is replaced by OneAddress's own sentence for the status. The docs had said it was free text for OneAddress support and never shown to the consumer. Documentation only.

### Added: `account.verify` opens `customer_encrypted` for RSA-OAEP and X-Wing keys

- An RSA-OAEP or X-Wing recipient now receives `customer_encrypted` in the session shape
  (`session_envelope` and `session_key_share`, as `loa_encrypted` is sealed), and `Handle` opens
  it with the existing session decrypt, so such a recipient can answer the account check. It
  also opens through a `PrivateKeyOperations` delegate. An ECDH recipient keeps the legacy
  single blob, handled exactly as before, including the refusal under a delegate.
- A session-shape blob that will not open answers 500 and the `WithAccountVerify` callback is
  not called. Validated against the shared `account_check_sealed` vectors. Same change as the
  TypeScript SDK.

### Added: the confirm names the SDK version

- Every confirm sends `X-OneAddress-Client: partner-sdk-go/<version>`. Software name and version only, outside the signature. OneAddress records it after the confirm verifies and the partner portal shows whether an update exists.

### Added: a read-only update check

- `StartUpdateCheck`, `CheckForUpdate` and `UpdateCheckMetric`: ask the public registry, at most once a day, whether a newer SDK is published, and log one line, `update available: X -> Y, see <guide URL>`, when it is. Opt-in (nothing runs unless you start it), sends no identifying data, never installs anything, and `ONEADDRESS_UPDATE_CHECK=off` stops it.

### Added: a commitment on an indexed `address.test`

- **An indexed `address.test` / `address.test-dispatch` reply now carries `commitment`**:
  `{"ok":true,"test":true,"verification":true,"index":n,"commitment":"<hex>"}`. It is the
  lowercase hex HMAC-SHA256, under the webhook secret that verified the request, of a canonical
  string over the verification id, the index and the DECRYPTED name and structured address.
  OneAddress recomputes it over the record it sent, so `verification: true` is no longer only a
  claim. Sent only when `index` is a positive integer and `verification_id` a non-empty string.
- Inside a rotation grace window the commitment is keyed with the PREVIOUS secret when that is
  the one that matched, so a probe signed before the rotation still verifies.
- Exported: **`ComputeVerificationCommitment`**, **`VerificationCommitmentString`**,
  `VerificationCommitmentRecord`, `NormaliseCommitmentField`, `VerificationCommitmentVersion`,
  `VerificationCommitmentField`, and **`MatchingWebhookSecret`**, which says which secret
  verified a request. `VerifyWithGrace` is now a wrapper over it, with unchanged behaviour.
  Validated against the shared `verification_commitment` vectors. Same change as the
  TypeScript SDK.

### Added: `Product` on product-line accounts

- **`UpdateEvent.Product`** and **`SessionData.Product`** (`*Product`, json `product`), the
  partner product line the customer's account sits under, sealed beside `account_number`.
  Route on `Product.Code`. Also exported: `ReadProduct` and `ProductCodePattern`.
- Read tolerantly: a `product` that is not an object, lacks a string `id` or `code`, or has a `code` outside `^[a-z0-9][a-z0-9_-]{0,39}$` reads as nil with a logged warning, and the update is still handled. A missing `name` reads as the `code`. Validated against the shared `session_product` vectors. Same field as the TypeScript SDK 2.10.0.

### Added: `effective_date` on scheduled moves

- **`UpdateEvent.EffectiveDate`** (`YYYY-MM-DD`), the day the change takes effect. OneAddress sends
  a scheduled move early enough for your declared notice period, so it can
  arrive before the customer moves; apply it from this date. Empty on an
  immediate update. Same field as the TypeScript SDK 2.9.0.
- **A malformed `effective_date` is refused with 400 `invalid_effective_date`**
  before `onUpdate` runs, and the dispatch is not marked seen.
- **A body `effective_date` that differs from the one sealed inside the envelope, or
  either without the other, is refused with 500** before the callback runs, like the
  other consent bindings. Validated against the shared `session_effective_date` vectors.

### Added

- **The `address.verify` result callback.** OneAddress reads a verify outcome
  only from a POST to the `callback_url` in the webhook body, and the handler
  used to merge `WithVerify`'s result into its 200 answer, where nothing reads
  it, so every verify batch from a Go receiver timed out. The handler now
  POSTs `{"match": bool}` (and `"note"`) to `callback_url` after the callback
  returns, as the TypeScript SDK does. The 200 answer and the `WithVerify`
  signature are unchanged. A missing `match`, `callback_url` or
  `callback_token`, or a failed callback, is logged and the webhook is still
  answered 200.
- **`SendVerifyResult(VerifyResultParams)`**, the same POST for a receiver
  that handles `address.verify` without the `Handler`. It refuses an unsafe
  URL (loopback, private, link-local, metadata, any IPv4 spelling) and any host
  other than `oneaddress.io` and its subdomains, plus hosts named in
  `OA_CALLBACK_HOST_ALLOWLIST` or `AllowedCallbackHosts`.
- **`WithAllowedCallbackHosts(hosts...)` and `WithCallbackHTTPClient(c)`** on
  the `Handler`.
- **`ConfirmUpdate(ConfirmOptions) ConfirmResult`**, the port of the TypeScript
  `confirmUpdate`: POST to `/api/confirm` signed with version 2, no
  `Authorization` header, the same validation (UUID partner id, positive
  integer dispatch id) and the same host rule. Tested against a vector taken
  from the TypeScript implementation. `ConfirmStatus` constants for the four
  statuses.

### Added

- **`WithLoaPublicKey(pem)`.** OneAddress's LOA signing key. With it set, an
  `address.updated` or `contact.updated` dispatch is refused (500, before
  `onUpdate`) when its consent proof is missing (`loa_missing`), fails to
  decrypt (`loa_decrypt_failed`), fails to verify (`loa_signature_invalid`) or
  names a different `update_uid` from its envelope (`loa_update_mismatch`). Both
  the D5 and the legacy paths.
- **`WithRequireLoa(bool)`.** Refuse an update with no `loa_encrypted`. Defaults
  to on when `WithLoaPublicKey` is set and off otherwise, so `false` is the
  explicit opt-out; the handler then logs once per process that consent is
  unverified.
- **`MaxToleranceSecs`** (86400), the upper bound `WithToleranceSecs` enforces.

### Changed

- **An LOA that fails to decrypt is a refusal.** It used to be dropped
  silently and the update applied, so a consent proof that could not be read
  was simply ignored. This applies with or without `WithLoaPublicKey`, as does
  the `update_uid` binding.
- **A handler's error text no longer reaches the response.** An error from
  `onUpdate`, `WithVerify`, `WithAccountVerify` or `WithTest` answers
  `500 {"error": "Internal handler error"}` and is written to the standard
  `log` package. `account.verify` decryption failures likewise answer without
  the underlying error.
- **Declared kinds are validated.** An envelope whose `update_types` names
  `address` with a required field missing, or `phone` / `email` with no value,
  is refused with `500 invalid_decrypted_payload` rather than delivered with a
  hole in it. A legacy payload missing an address field is refused the same way.
- **`WithToleranceSecs` panics on a value outside 1 to 86400.** Zero accepted
  almost nothing, a negative value nothing at all, and a very large value every
  replay. The value is the operator's own configuration, so it is refused at
  construction.
- **The README's quick start caps the request body** with
  `http.MaxBytesReader` (1 MiB) instead of an unbounded `io.ReadAll`.

### Added: LOA version 2 and the name rule (24 Oct 2026)

- When a decrypted LOA carries `oneaddress_signature_v2`, the handler verifies
  it (with the LOA key configured) and refuses the dispatch if it was signed for
  another recipient, another update or another envelope, or if the envelope's
  `verified_name` differs from the LOA's `consumer_name` after normalisation
  (case, whitespace, accents). Codes `loa_v2_*`, shared by all five SDKs.
- The LOA signs up to three typed aliases in `consumer_typed_aliases`, apart from
  the verified name, and the handler hands on those (re-checked) rather than the
  envelope's `known_names`. An alias must share the verified first name, or
  be a short form of it of at least three letters, so a married name passes and
  a relative sharing only the surname does not. Dropped, never
  refused. A v2 LOA without the list is `loa_v2_malformed`.
- New: `CheckLoaV2`, `HasLoaV2`, `AcceptTypedAliases`, `IsAcceptableAlias`, `TypedAliasesOf`, `NormaliseLoaName` and the
  canonical-form and envelope-digest helpers, tested against the shared
  `loa_v2` vectors in `packages/protocol/src/test-vectors.json`.
- An LOA without v2 fields behaves exactly as before.
- `OneAddressD5LOA` gains `PartnerID`, `EnvelopeSHA256` and `OneAddressSignatureV2`, all `*string` so a missing field is told apart from an empty one.

### Added: an atomic idempotency claim (24 Oct 2026)

- **`AtomicIdempotencyStore`**, with `Claim`, `Complete` and `Release`, and **`NewMemoryIdempotencyStore`**, an
  in-process store implementing it with a lock and a 120-second lease. The
  idempotency store used to be asked `Has` before processing and told `Set`
  after, so a relay retry arriving while the first attempt was still in the
  callback saw "not seen" and applied the update a second time. A store
  implementing the new interface is asked once, atomically; a delivery arriving
  while another of the same dispatch is still running is answered
  `503 dispatch_in_progress` (the body carries `retry_after: 30`; set it as `Retry-After`), and a claim whose attempt failed is
  released so the retry runs at once. Mirrors the TypeScript SDK's claim,
  complete and release.
- A store with only `Has` and `Set` behaves exactly as before.

### Changed: the timestamp check is bounded (24 Oct 2026)

- **`IsFreshTimestamp` accepts at most twelve digits**, the same bound as the
  other SDKs. A zero-padded thirteen-digit header used to be accepted.

### Changed: the consent proof is required by default (24 Oct 2026)

- **`requireLoa` is on by default**, matching the TypeScript SDK. It used to
  be on only when `WithLoaPublicKey` was set, so a receiver configured with a
  webhook secret and nothing else accepted any dispatch that secret signed.
  Opt out only with an explicit `WithRequireLoa(false)`.
- **With no key pinned, the handler fetches OneAddress's published key** from
  `{base}/.well-known/oneaddress-loa-key.pem` (default `https://oneaddress.io`;
  `WithLoaPublicKeyBaseURL` changes it and panics on a non-OneAddress host or
  plain http) and caches it for a day. A key it cannot fetch refuses the
  dispatch with `500 loa_key_unavailable`, so OneAddress retries; a failed
  refresh keeps the key already held. New: `FetchLoaPublicKey`,
  `CachedLoaPublicKey`, `ErrLoaPublicKeyUnavailable`, `LoaPublicKeyCacheTTL`,
  `OAAppBaseURL` and `WithLoaPublicKeyBaseURL`.
- **Upgrading:** a receiver that set neither option now refuses a dispatch
  with no `loa_encrypted`, and verifies the LOA of one that carries it.
