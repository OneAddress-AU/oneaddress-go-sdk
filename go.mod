module github.com/OneAddress-AU/oneaddress-go-sdk

go 1.26.0

// Pinned past go1.25.0's own stdlib CVEs (govulncheck GO-2025-4011
// encoding/asn1, GO-2025-4007 crypto/x509 - both reachable via this
// package's session.go key-parsing/decrypt paths): fixed in go1.25.2 and
// go1.25.3 respectively. go.mod's bare "go 1.25.0" line alone resolves to
// exactly 1.25.0 under GOTOOLCHAIN=auto, not a later patch - this line is
// required, not decorative.
//
// THIRD occurrence, 15 Aug 2026: GO-2026-5972, encoding/asn1 again, fixed
// in go1.25.13. Same reachable path as the first two -
// `decryptSessionRaw` -> `x509.ParsePKIXPublicKey` -> `asn1.Unmarshal`.
//
// Worth naming the pattern rather than just bumping again: this SDK parses
// attacker-supplied DER on its decrypt path, so stdlib ASN.1 and x509
// advisories land on it reliably rather than occasionally, and each one is
// reachable by construction. Expect this line to move on a schedule.
//
// It also reds CI on commits that changed nothing, because govulncheck
// queries the live advisory database rather than the tree. A go-sdk job
// that fails on a docs-only push is far more likely to be a newly
// published advisory than anything the push did - read the job output
// before assuming flakiness.
//
// FOURTH, 24 Oct 2026: the 1.25 line stopped receiving fixes. GO-2026-6809
// (crypto/x509, the same decrypt path) and nine net/http, net/textproto and
// crypto/tls advisories, the latter reachable once the SDK began fetching
// OneAddress's LOA key itself, are fixed only in go1.26.9 and go1.26.10.
//
// FIFTH, 13 Nov 2026: GO-2026-6859, a net/http MaxBytesReader header race
// that can crash an HTTP/1 server, reachable from this SDK. Fixed in go1.26.11.
//
// SIXTH, 10 Dec 2026: GO-2026-7049, GO-2026-7051 and GO-2026-7052, three
// net/http advisories reachable through CheckForUpdate and the LOA key fetch.
// Fixed in go1.26.12.
toolchain go1.26.12

// x/crypto is held at >= v0.52.0: v0.45.0 carried thirteen advisories, seven of
// them CRITICAL (GHSA-5cgq-3rg8-m6cv, -89gr-r52h-f8rx, -f5wc-c3c7-36mc,
// -jppx-rxg9-jmrx, -rm3j-f69w-wqmq, -vgwf-h737-ff37, -x527-x647-q7gg), all
// fixed in 0.52.0. Bumped 2 Aug 2026.
//
// GO-2026-5932 remains open against this module at EVERY version and always
// will: it says golang.org/x/crypto/openpgp is unmaintained and unsafe by
// design, so there is nothing to upgrade to. It does not apply to us — this
// module imports no openpgp package, and `govulncheck ./...` reports 0
// vulnerabilities in code we call. Do not chase it; the CI go-sdk job runs
// govulncheck precisely so the distinction between "required" and "called"
// stays measured rather than argued.
require golang.org/x/crypto v0.58.0

require golang.org/x/text v0.43.0

require (
	github.com/cloudflare/circl v1.6.5
	golang.org/x/sys v0.49.0 // indirect
)
