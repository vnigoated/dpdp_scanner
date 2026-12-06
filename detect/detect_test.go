package detect

import (
	"slices"
	"testing"
)

func TestVerhoeff(t *testing.T) {
	if !VerhoeffValid("2363") {
		t.Fatal("2363 should be valid (textbook example)")
	}
	if VerhoeffValid("2364") {
		t.Fatal("2364 should be invalid")
	}
	if got := VerhoeffDigit("236"); got != '3' {
		t.Fatalf("check digit for 236 = %c, want 3", got)
	}
	base := "23456789012"
	full := base + string(VerhoeffDigit(base))
	if !VerhoeffValid(full) {
		t.Fatalf("generated %s should be valid", full)
	}
}

func TestLuhn(t *testing.T) {
	if !LuhnValid("4111111111111111") {
		t.Fatal("test Visa number should pass")
	}
	if LuhnValid("4111111111111112") {
		t.Fatal("altered number should fail")
	}
}

func aadhaar(base11 string) string { return base11 + string(VerhoeffDigit(base11)) }

func gstin(body14 string) string { return body14 + string(GSTINCheckChar(body14)) }

// The expected check characters were computed with an independent implementation of
// the GSTN mod-36 algorithm. Both GSTINs are made up.
func TestGSTINCheckChar(t *testing.T) {
	for body, want := range map[string]byte{"27NPPTW5056L5Z": '9', "27LWRBE5268M3Z": '8'} {
		if got := GSTINCheckChar(body); got != want {
			t.Errorf("GSTINCheckChar(%s) = %c, want %c", body, got, want)
		}
		if !GSTINValid(body + string(want)) {
			t.Errorf("%s%c should be valid", body, want)
		}
	}
	if GSTINValid("27NPPTW5056L5Z8") {
		t.Error("27NPPTW5056L5Z8 has a wrong check character and must be invalid")
	}
}

func TestMatchValue(t *testing.T) {
	validAadhaar := aadhaar("23456789012")
	cases := []struct {
		in   string
		want Category // "" means no match expected
	}{
		{"asha.rao@example.com", Email},
		{"asha.rao@okhdfcbank", UPI},
		{"9876543210", Phone},
		{"+91 98765 43210", Phone},
		{"098765-43210", Phone},
		{"ABCPE1234F", PAN},
		{"abcpe1234f", PAN},
		{validAadhaar, Aadhaar},
		{validAadhaar[:4] + " " + validAadhaar[4:8] + " " + validAadhaar[8:], Aadhaar},
		{"4111 1111 1111 1111", Card},
		{"192.168.1.20", IP},
		{"2001:db8::1", IP},
		{"27NPPTW5056L5Z9", GSTIN},
		{"27npptw5056l5z9", GSTIN},
		// Must not match:
		{"27NPPTW5056L5Z8", ""},       // GSTIN with a wrong check character
		{gstin("45NPPTW5056L5Z"), ""}, // 45 is not a GST state code
		{gstin("27NPPDW5056L5Z"), ""}, // D is not a valid PAN holder type
		{"1234567890", ""},            // starts with 1: not an Indian mobile
		{"ABCDE1234F", ""},            // 4th letter D is not a valid PAN holder type
		{"hello world", ""},           // plain text
		{"12.5", ""},                  // price
		{"2026-12-01", ""},            // date
		{"not-an-email@", ""},
	}
	for _, c := range cases {
		got := MatchValue(c.in)
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("MatchValue(%q) = %v, want no match", c.in, got)
			}
			continue
		}
		if !slices.Contains(got, c.want) {
			t.Errorf("MatchValue(%q) = %v, want %s", c.in, got, c.want)
		}
	}
}

func TestAadhaarRejectsBadChecksum(t *testing.T) {
	v := aadhaar("23456789012")
	bad := v[:11] + string('0'+(v[11]-'0'+1)%10)
	if slices.Contains(MatchValue(bad), Aadhaar) {
		t.Fatalf("%s has a wrong check digit and must not be Aadhaar", bad)
	}
}

func TestFromColumnName(t *testing.T) {
	cases := []struct {
		table, col string
		want       Category
	}{
		{"users", "email", Email},
		{"users", "emailAddress", Email},
		{"users", "mobile_number", Phone},
		{"users", "name", Name},
		{"products", "name", ""},
		{"users", "first_name", Name},
		{"users", "dob", DOB},
		{"addresses", "address_line1", Address},
		{"addresses", "pincode", Pincode},
		{"logins", "last_login_ip", IP},
		{"logins", "ip_address", IP},
		{"devices", "mac_address", ""},
		{"users", "aadhar_no", Aadhaar},
		{"payments", "vpa", UPI},
		{"products", "product_name", ""},
		{"orders", "total", ""},
		{"users", "gstin", GSTIN},
		{"invoices", "buyer_gstin", GSTIN},
		{"users", "gst_number", GSTIN},
		{"users", "bank_account_number", BankAccount},
		{"payouts", "beneficiary_account_no", BankAccount},
		{"bank_details", "account_number", BankAccount}, // the table says bank
		{"user_bank_accounts", "account_no", BankAccount},
		{"ledger_entries", "account_number", ""}, // a ledger account, not a bank account
		{"accounts", "account_no", ""},
		{"bank_details", "ifsc", ""}, // identifies a bank branch, not a person
		{"users", "passport_no", Passport},
		{"users", "passportNumber", Passport},
		{"users", "passport_expiry", ""},
		{"users", "voter_id", VoterID},
		{"users", "voterId", VoterID},
		{"users", "epic_no", VoterID},
		{"stories", "epic", ""}, // a project-tracker epic
		{"drivers", "dl_number", DrivingLicence},
		{"users", "driving_licence_no", DrivingLicence},
		{"users", "drivingLicenseNumber", DrivingLicence},
		{"shops", "license_number", ""}, // a trade or drug licence, not a person's
	}
	for _, c := range cases {
		got, ok := FromColumnName(c.table, c.col)
		if c.want == "" {
			if ok {
				t.Errorf("FromColumnName(%s.%s) = %s, want none", c.table, c.col, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("FromColumnName(%s.%s) = %q, want %s", c.table, c.col, got, c.want)
		}
	}
}

func TestClassifyColumn(t *testing.T) {
	emails := []string{"a@x.com", "b@y.in", "c@z.co.in", "", "d@w.org"}
	f, ok := ClassifyColumn("contacts", "c1", emails)
	if !ok || f.Category != Email || f.Source != "values" || f.Sampled != 4 || f.Match != 1 {
		t.Fatalf("emails: got %+v ok=%v", f, ok)
	}

	// Mostly not emails: below threshold, no name hint, short values.
	mixed := []string{"a@x.com", "foo", "bar", "baz"}
	if f, ok := ClassifyColumn("t", "c2", mixed); ok {
		t.Fatalf("mixed column should not be flagged, got %+v", f)
	}

	// Name hint alone (e.g. column is empty in the sample).
	f, ok = ClassifyColumn("users", "dob", nil)
	if !ok || f.Category != DOB || f.Source != "name" {
		t.Fatalf("dob by name: got %+v ok=%v", f, ok)
	}

	// Free text with a phone number in some messages.
	msgs := []string{
		"Please call me back on 98765 43210 about my refund",
		"Order arrived damaged, need a replacement quickly please",
		"Where is my order? It has been ten days since I paid",
	}
	f, ok = ClassifyColumn("support_tickets", "message", msgs)
	if !ok || f.Category != FreeText || !slices.Contains(f.Contains, Phone) {
		t.Fatalf("free text: got %+v ok=%v", f, ok)
	}

	// A bank account number can look like a mobile number; for these IDs the column
	// name decides.
	accounts := []string{"9876500001", "9876500002", "9876500003"}
	f, ok = ClassifyColumn("bank_details", "account_number", accounts)
	if !ok || f.Category != BankAccount || f.Source != "name" {
		t.Fatalf("bank account with phone-shaped values: got %+v ok=%v", f, ok)
	}

	// Product descriptions with no personal data are not flagged.
	desc := []string{"Cotton kurta, hand block printed, size M", "Steel bottle 1 litre keeps water cold"}
	if f, ok := ClassifyColumn("products", "description", desc); ok {
		t.Fatalf("product description flagged: %+v", f)
	}
}

func TestNormalizeName(t *testing.T) {
	cases := map[string]string{
		"lastLoginIP":  "last_login_ip",
		"Email":        "email",
		"user-email":   "user_email",
		"PANNumber":    "pan_number",
		"addressLine1": "address_line1",
	}
	for in, want := range cases {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}
