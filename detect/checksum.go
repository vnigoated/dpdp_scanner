package detect

import "strings"

// Verhoeff tables, used by Aadhaar numbers for their last (check) digit.
var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
	verhoeffInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// VerhoeffValid reports whether a string of digits ends in a correct Verhoeff check digit.
func VerhoeffValid(digits string) bool {
	if digits == "" {
		return false
	}
	c := 0
	for i := 0; i < len(digits); i++ {
		ch := digits[len(digits)-1-i]
		if ch < '0' || ch > '9' {
			return false
		}
		c = verhoeffD[c][verhoeffP[i%8][ch-'0']]
	}
	return c == 0
}

// VerhoeffDigit returns the check digit to append to digits.
func VerhoeffDigit(digits string) byte {
	c := 0
	for i := 0; i < len(digits); i++ {
		ch := digits[len(digits)-1-i]
		c = verhoeffD[c][verhoeffP[(i+1)%8][ch-'0']]
	}
	return byte('0' + verhoeffInv[c])
}

// LuhnValid reports whether a string of digits passes the Luhn check (payment cards).
func LuhnValid(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return false
		}
		d := int(ch - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// LuhnDigit returns the check digit to append to digits.
func LuhnDigit(digits string) byte {
	for d := byte('0'); d <= '9'; d++ {
		if LuhnValid(digits + string(d)) {
			return d
		}
	}
	return '0'
}

const gstinChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// GSTINCheckChar returns the check (15th) character for the first 14 characters of a
// GSTIN, by the GSTN mod-36 algorithm: each character's index in 0-9A-Z is weighted 1
// and 2 alternately from the left, each product p adds p/36 + p%36, and the check
// character is (36 - sum%36) % 36. It returns 0 if body is not 14 characters of 0-9
// or uppercase A-Z.
func GSTINCheckChar(body string) byte {
	if len(body) != 14 {
		return 0
	}
	sum := 0
	for i := 0; i < len(body); i++ {
		v := strings.IndexByte(gstinChars, body[i])
		if v < 0 {
			return 0
		}
		p := v * (1 + i%2)
		sum += p/36 + p%36
	}
	return gstinChars[(36-sum%36)%36]
}

// GSTINValid reports whether a 15-character GSTIN ends in the correct check character.
func GSTINValid(s string) bool {
	if len(s) != 15 {
		return false
	}
	c := GSTINCheckChar(s[:14])
	return c != 0 && c == s[14]
}
