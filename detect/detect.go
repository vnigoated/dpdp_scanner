// Package detect finds personal data in column values and column names.
//
// Detectors never return or store the values they look at; they only report
// which category matched. Callers must not log sampled values either.
package detect

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Category is a kind of personal data.
type Category string

const (
	Email    Category = "email"
	Phone    Category = "phone"
	PAN      Category = "pan"
	Aadhaar  Category = "aadhaar"
	UPI      Category = "upi_id"
	Card     Category = "card_number"
	IP       Category = "ip_address"
	Name     Category = "name"
	Address  Category = "address"
	Pincode  Category = "pincode"
	DOB      Category = "date_of_birth"
	Gender   Category = "gender"
	FreeText Category = "free_text" // a text column with personal data inside it

	GSTIN          Category = "gstin"
	BankAccount    Category = "bank_account"
	Passport       Category = "passport"
	VoterID        Category = "voter_id" // EPIC number
	DrivingLicence Category = "driving_licence"
)

// nameOnly are IDs found only by column name: their values have no reliable format
// and can look like phone, Aadhaar or card numbers, so the name decides.
var nameOnly = map[Category]bool{BankAccount: true, Passport: true, VoterID: true, DrivingLicence: true}

// NameOnly reports whether a category is found by column name alone.
func NameOnly(c Category) bool { return nameOnly[c] }

var (
	reEmail   = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$`)
	reUPI     = regexp.MustCompile(`^[A-Za-z0-9.\-_]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$`)
	rePhone   = regexp.MustCompile(`^(?:\+?91|0)?[6-9]\d{9}$`)
	rePAN     = regexp.MustCompile(`^[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]$`)
	reAadhaar = regexp.MustCompile(`^[2-9]\d{11}$`)
	reCard    = regexp.MustCompile(`^[2-6]\d{12,18}$`)
	// GSTIN: state code (01-38, 97, 99), the holder's PAN, an entity code, Z, a check character.
	reGSTIN = regexp.MustCompile(`^(0[1-9]|[12]\d|3[0-8]|97|99)[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$`)

	// Unanchored versions for finding personal data inside free text.
	reEmailIn   = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	rePhoneIn   = regexp.MustCompile(`(?:\+91[\s\-]?|\b0)?\b[6-9]\d{4}[\s\-]?\d{5}\b`)
	rePANIn     = regexp.MustCompile(`\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b`)
	reAadhaarIn = regexp.MustCompile(`\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b`)
)

// stripSep removes spaces, dashes, dots and brackets often used to format numbers.
func stripSep(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '-', '(', ')', '.':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func onlyDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// MatchValue returns the categories a whole value matches exactly.
func MatchValue(v string) []Category {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 320 {
		return nil
	}
	var out []Category
	if strings.Contains(v, "@") {
		if reEmail.MatchString(v) {
			out = append(out, Email)
		} else if reUPI.MatchString(v) {
			out = append(out, UPI)
		}
		return out
	}
	if rePAN.MatchString(strings.ToUpper(v)) {
		out = append(out, PAN)
	}
	if up := strings.ToUpper(v); reGSTIN.MatchString(up) && GSTINValid(up) {
		out = append(out, GSTIN)
	}
	if ip := net.ParseIP(v); ip != nil && (strings.Count(v, ".") == 3 || strings.Contains(v, ":")) {
		out = append(out, IP)
		return out
	}
	d := stripSep(v)
	if !onlyDigits(strings.TrimPrefix(d, "+")) {
		return out
	}
	if rePhone.MatchString(d) {
		out = append(out, Phone)
	}
	if reAadhaar.MatchString(d) && VerhoeffValid(d) {
		out = append(out, Aadhaar)
	}
	if reCard.MatchString(d) && LuhnValid(d) {
		out = append(out, Card)
	}
	return out
}

// FindInText returns the categories found anywhere inside a longer text.
func FindInText(v string) []Category {
	var out []Category
	if reEmailIn.MatchString(v) {
		out = append(out, Email)
	}
	if rePhoneIn.MatchString(v) {
		out = append(out, Phone)
	}
	if rePANIn.MatchString(strings.ToUpper(v)) {
		out = append(out, PAN)
	}
	for _, m := range reAadhaarIn.FindAllString(v, -1) {
		if VerhoeffValid(stripSep(m)) {
			out = append(out, Aadhaar)
			break
		}
	}
	return out
}

// NormalizeName turns "lastLoginIP" or "Last-Login IP" into "last_login_ip".
func NormalizeName(s string) string {
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r == '-' || r == ' ' || r == '.':
			b.WriteRune('_')
		case unicode.IsUpper(r):
			prevLower := i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]))
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1]) && i > 0 && unicode.IsUpper(rs[i-1])
			if prevLower || nextLower {
				b.WriteRune('_')
			}
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(r)
		}
	}
	return strings.Trim(b.String(), "_")
}

type nameHint struct {
	cat Category
	re  *regexp.Regexp
}

// Order matters: the first matching hint wins (ip_address before address).
var nameHints = []nameHint{
	{IP, regexp.MustCompile(`^(ip|ip_addr|ip_address|.+_ip|ip_.+|remote_addr|client_addr)$`)},
	{Email, regexp.MustCompile(`^(e_?mail|.+_e_?mail|e_?mail_.+)$`)},
	{Phone, regexp.MustCompile(`^(phone|mobile|.+_phone|phone_.+|.+_mobile|mobile_.+|contact_no|contact_number|whatsapp.*|msisdn)$`)},
	{PAN, regexp.MustCompile(`^(pan|pan_no|pan_number|pan_card.*)$`)},
	{Aadhaar, regexp.MustCompile(`^(aadhaa?r|aadhaa?r_.+|uidai.*)$`)},
	{UPI, regexp.MustCompile(`^(upi|upi_.+|.+_upi|vpa|.+_vpa)$`)},
	{Card, regexp.MustCompile(`^(card_number|card_no|cc_number|credit_card.*)$`)},
	{GSTIN, regexp.MustCompile(`^(gstin|gstin_no|gstin_number|gst_in|gst_no|gst_number|.+_gstin)$`)},
	{BankAccount, regexp.MustCompile(`^(bank|beneficiary|payee)_(account|acct|acc|ac)(_no|_num|_number)?$`)},
	{Passport, regexp.MustCompile(`^passport(_no|_num|_number)?$`)},
	{VoterID, regexp.MustCompile(`^(voter_?id(_no|_number)?|voter_card(_no|_number)?|epic_(no|number))$`)},
	{DrivingLicence, regexp.MustCompile(`^((driving|drivers?)_licen[cs]e(_no|_num|_number)?|dl_(no|num|number))$`)},
	{DOB, regexp.MustCompile(`^(dob|d_o_b|date_of_birth|birth_date|birthdate|birthday)$`)},
	{Gender, regexp.MustCompile(`^(gender|sex)$`)},
	{Pincode, regexp.MustCompile(`^(pin|pincode|pin_code|zip|zipcode|zip_code|postal_code|postcode)$`)},
	{Name, regexp.MustCompile(`^(first_name|last_name|middle_name|full_name|fname|lname|surname|given_name|display_name|customer_name|contact_name|father_?name|mother_?name|guardian_name|nominee_name|student_name|patient_name|holder_name|account_holder_name)$`)},
	{Address, regexp.MustCompile(`^(address|addr|street|street_address|landmark|locality|address_line_?\d?|line_?[12]|.+_address|address_.+)$`)},
}

var notAddress = regexp.MustCompile(`(mac|wallet|contract|server|web|url|ip)_address`)

// personTables are table names where a plain "name" column is a person's name.
var personTables = regexp.MustCompile(`^(users?|customers?|accounts?|members?|students?|patients?|employees?|contacts?|people|persons?|profiles?|user_profiles?|leads?|subscribers?|guardians?|nominees?)$`)

// bankTables are table names where a plain account number is a bank account number.
var bankTables = regexp.MustCompile(`(^|_)banks?(_|$)`)

var accountNumber = regexp.MustCompile(`^(account|acct|acc|ac)_(no|num|number)$`)

// FromColumnName guesses a category from a column name (and its table name).
func FromColumnName(table, column string) (Category, bool) {
	n := NormalizeName(column)
	if n == "name" {
		if personTables.MatchString(NormalizeName(table)) {
			return Name, true
		}
		return "", false
	}
	if accountNumber.MatchString(n) {
		if bankTables.MatchString(NormalizeName(table)) {
			return BankAccount, true
		}
		return "", false
	}
	for _, h := range nameHints {
		if h.re.MatchString(n) {
			if h.cat == Address && notAddress.MatchString(n) {
				return "", false
			}
			return h.cat, true
		}
	}
	return "", false
}

var freeTextNames = regexp.MustCompile(`(message|msg|body|note|notes|comment|comments|description|desc|remarks?|text|content|feedback|reason|details?|query|subject)$`)

// ColumnFinding is the result of classifying one column.
type ColumnFinding struct {
	Category Category   // primary category
	Source   string     // "values", "name", "values+name" or "free_text"
	Match    float64    // share of sampled non-empty values that matched (0..1)
	Sampled  int        // non-empty values looked at
	Contains []Category // for free text: what was found inside it
}

const (
	valueThreshold    = 0.5  // whole-value match share needed to call a column personal
	freeTextThreshold = 0.05 // share of values with personal data inside, for free-text columns
)

// ClassifyColumn decides whether a column holds personal data, from its name
// and a sample of its values. It returns ok=false when nothing was found.
func ClassifyColumn(table, column string, samples []string) (ColumnFinding, bool) {
	exact := map[Category]int{}
	inText := map[Category]int{}
	n := 0
	longValues := 0
	for _, s := range samples {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		n++
		if len(s) > 40 {
			longValues++
		}
		cats := MatchValue(s)
		for _, c := range cats {
			exact[c]++
		}
		if len(cats) == 0 {
			for _, c := range FindInText(s) {
				inText[c]++
			}
		}
	}

	hint, hasHint := FromColumnName(table, column)
	if hasHint && nameOnly[hint] {
		return ColumnFinding{Category: hint, Source: "name", Sampled: n}, true
	}

	// Best whole-value match.
	var best Category
	bestCount := 0
	for c, k := range exact {
		if k > bestCount || (k == bestCount && c < best) {
			best, bestCount = c, k
		}
	}
	if n > 0 && bestCount > 0 && float64(bestCount)/float64(n) >= valueThreshold {
		f := ColumnFinding{Category: best, Source: "values", Match: round2(float64(bestCount) / float64(n)), Sampled: n}
		if hasHint && hint == best {
			f.Source = "values+name"
		}
		// A phone-shaped number in an Aadhaar column (or similar) is decided by the name.
		if hasHint && hint != best && exact[hint] > 0 && float64(exact[hint])/float64(n) >= valueThreshold {
			f.Category = hint
			f.Source = "values+name"
			f.Match = round2(float64(exact[hint]) / float64(n))
		}
		return f, true
	}

	if hasHint {
		m := 0.0
		if n > 0 {
			m = round2(float64(exact[hint]) / float64(n))
		}
		return ColumnFinding{Category: hint, Source: "name", Match: m, Sampled: n}, true
	}

	// Free text: long values, or a column named like a message, with personal data inside.
	isFreeText := freeTextNames.MatchString(NormalizeName(column)) || (n > 0 && longValues*2 >= n)
	if isFreeText && n > 0 {
		hits := 0
		var found []Category
		for c, k := range inText {
			hits += k
			found = append(found, c)
		}
		for c, k := range exact {
			hits += k
			found = append(found, c)
		}
		if len(found) > 0 && float64(hits)/float64(n) >= freeTextThreshold {
			sort.Slice(found, func(i, j int) bool { return found[i] < found[j] })
			return ColumnFinding{Category: FreeText, Source: "free_text", Match: round2(float64(hits) / float64(n)), Sampled: n, Contains: found}, true
		}
	}
	return ColumnFinding{}, false
}

func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}
