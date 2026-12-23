package backupfmt

import (
	"errors"
	"fmt"
	"strings"
)

const (
	bech32Charset  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	bech32MaxLen   = 90
	bech32Checksum = 6
)

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32CreateChecksum(hrp string, data []byte) [bech32Checksum]byte {
	vals := append(bech32HRPExpand(hrp), data...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(vals) ^ 1
	var out [bech32Checksum]byte
	for i := 0; i < bech32Checksum; i++ {
		out[i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32VerifyChecksum(hrp string, data []byte) bool {
	return bech32Polymod(append(bech32HRPExpand(hrp), data...)) == 1
}

func bech32Encode(hrp string, data []byte) (string, error) {
	if hrp == "" || len(hrp)+1+len(data)+bech32Checksum > bech32MaxLen {
		return "", errors.New("bech32: length exceeds BIP-173 limit")
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", errors.New("bech32: invalid HRP character")
		}
	}
	lower := strings.ToLower(hrp)
	chk := bech32CreateChecksum(lower, data)
	var sb strings.Builder
	sb.Grow(len(lower) + 1 + len(data) + bech32Checksum)
	sb.WriteString(lower)
	sb.WriteByte('1')
	for _, b := range data {
		if b >= 32 {
			return "", errors.New("bech32: data value out of 5-bit range")
		}
		sb.WriteByte(bech32Charset[b])
	}
	for _, b := range chk {
		sb.WriteByte(bech32Charset[b])
	}
	return sb.String(), nil
}

func bech32Decode(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > bech32MaxLen {
		return "", nil, errors.New("bech32: invalid length")
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, errors.New("bech32: invalid ASCII character")
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, errors.New("bech32: mixed case not allowed")
	}
	lower := strings.ToLower(s)
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return "", nil, errors.New("bech32: invalid separator position")
	}
	hrp := lower[:pos]
	data := make([]byte, len(lower)-pos-1)
	for i := 0; i < len(data); i++ {
		idx := strings.IndexByte(bech32Charset, lower[pos+1+i])
		if idx < 0 {
			return "", nil, fmt.Errorf("bech32: invalid data character %q", lower[pos+1+i])
		}
		data[i] = byte(idx)
	}
	if !bech32VerifyChecksum(hrp, data) {
		return "", nil, errors.New("bech32: checksum mismatch")
	}
	return hrp, data[:len(data)-bech32Checksum], nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	maxv := uint32((1 << toBits) - 1)
	out := make([]byte, 0, (len(data)*int(fromBits)+int(toBits)-1)/int(toBits))
	for _, b := range data {
		if uint32(b)>>fromBits != 0 {
			return nil, errors.New("bech32: input byte exceeds bit width")
		}
		acc = (acc << fromBits) | uint32(b)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("bech32: non-zero padding")
	}
	return out, nil
}
