package shamir

// Field arithmetic in GF(2^8) with the AES reduction polynomial
// x^8 + x^4 + x^3 + x + 1 (0x11B), the field most Shamir implementations use.
//
// Neither function has branches or table lookups that depend on its inputs,
// so its running time does not reveal secret bytes.

// mul returns a·b in GF(2^8).
func mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= -(b & 1) & a  // add a when the low bit of b is set
		carry := -(a >> 7) // 0xFF when the top bit of a is set, else 0
		a = (a << 1) ^ (0x1b & carry)
		b >>= 1
	}
	return p
}

// inv returns the multiplicative inverse of a, computed as a^254
// (a^255 = 1 for every non-zero a). inv(0) returns 0; callers never invert 0.
func inv(a byte) byte {
	a2 := mul(a, a)
	a3 := mul(a2, a)
	a6 := mul(a3, a3)
	a12 := mul(a6, a6)
	a15 := mul(a12, a3)
	a24 := mul(a12, a12)
	a48 := mul(a24, a24)
	a63 := mul(a48, a15)
	a126 := mul(a63, a63)
	a127 := mul(a126, a)
	return mul(a127, a127)
}
