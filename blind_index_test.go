package oneaddress

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Verified against the canonical cross-language vectors in
// packages/protocol/src/test-vectors.json (loaded relative to this package).

type bidxVectors struct {
	BlindIndex struct {
		Secret string `json:"secret"`
		Single []struct {
			ID            string `json:"id"`
			Field         string `json:"field"`
			Value         string `json:"value"`
			Normalized    string `json:"normalized"`
			ExpectedIndex string `json:"expected_index"`
		} `json:"single"`
		Customer struct {
			Fields struct {
				Email         string   `json:"email"`
				AccountNumber string   `json:"account_number"`
				Name          string   `json:"name"`
				KnownNames    []string `json:"known_names"`
			} `json:"fields"`
			Expected struct {
				Email         string   `json:"email"`
				AccountNumber string   `json:"account_number"`
				Names         []string `json:"names"`
			} `json:"expected"`
		} `json:"customer"`
	} `json:"blind_index"`
}

func loadBidxVectors(t *testing.T) bidxVectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("read test vectors: %v", err)
	}
	var v bidxVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse test vectors: %v", err)
	}
	return v
}

func TestBlindIndexSingleVectors(t *testing.T) {
	v := loadBidxVectors(t)
	secret := v.BlindIndex.Secret
	for _, s := range v.BlindIndex.Single {
		if got := NormalizeForBlindIndex(BlindIndexField(s.Field), s.Value); got != s.Normalized {
			t.Errorf("%s: normalize = %q, want %q", s.ID, got, s.Normalized)
		}
		if got := ComputeBlindIndex(secret, BlindIndexField(s.Field), s.Value); got != s.ExpectedIndex {
			t.Errorf("%s: index = %q, want %q", s.ID, got, s.ExpectedIndex)
		}
	}
}

func TestBlindIndexCustomerVector(t *testing.T) {
	v := loadBidxVectors(t)
	f := v.BlindIndex.Customer.Fields
	want := v.BlindIndex.Customer.Expected
	got := ComputeCustomerBlindIndex(v.BlindIndex.Secret, CustomerMatchFields{
		Email:         f.Email,
		AccountNumber: f.AccountNumber,
		Name:          f.Name,
		KnownNames:    f.KnownNames,
	})
	if got.Email != want.Email {
		t.Errorf("email = %q, want %q", got.Email, want.Email)
	}
	if got.AccountNumber != want.AccountNumber {
		t.Errorf("account_number = %q, want %q", got.AccountNumber, want.AccountNumber)
	}
	if !reflect.DeepEqual(got.Names, want.Names) {
		t.Errorf("names = %v, want %v", got.Names, want.Names)
	}
}

func TestBlindIndexSkipsEmptyAndAccountCasePreserved(t *testing.T) {
	out := ComputeCustomerBlindIndex("s", CustomerMatchFields{Email: "  ", Name: "", KnownNames: []string{"   "}})
	if out.Email != "" || out.AccountNumber != "" || len(out.Names) != 0 {
		t.Errorf("expected all-empty match block, got %+v", out)
	}
	if got := NormalizeForBlindIndex(BlindIndexAccountNumber, " ab 12 CD "); got != "ab12CD" {
		t.Errorf("account_number normalize = %q, want ab12CD", got)
	}
	if got := NormalizeForBlindIndex(BlindIndexName, " ab 12 CD "); got != "ab 12 cd" {
		t.Errorf("name normalize = %q, want 'ab 12 cd'", got)
	}
}
