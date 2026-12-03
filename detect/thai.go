package detect

// thaiNationalIDRule is the opt-in PII rule (config/thai-pii.toml) whose
// matches must also pass the Thai national ID check digit.
const thaiNationalIDRule = "thai-national-id"

// validThaiNationalID reports whether s (digits, optionally separated by
// dashes or spaces) is a 13-digit Thai national ID with a valid check digit:
// d13 == (11 - sum(d_i * (14-i), i=1..12) mod 11) mod 10.
func validThaiNationalID(s string) bool {
	var d []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			d = append(d, int(r-'0'))
		}
	}
	if len(d) != 13 {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		sum += d[i] * (13 - i)
	}
	return (11-sum%11)%10 == d[12]
}
