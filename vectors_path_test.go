package oneaddress

import "os"

// vectorsPath finds the shared protocol test vectors. In the monorepo they
// live in the protocol package beside this one; the published module carries
// a copy under testdata/, because nothing outside its own tree is there.
// The monorepo path is tried first so a stray testdata copy can never shadow
// the real vectors here.
func vectorsPath() string {
	const monorepo = "../protocol/src/test-vectors.json"
	if _, err := os.Stat(monorepo); err == nil {
		return monorepo
	}
	return "testdata/test-vectors.json"
}
