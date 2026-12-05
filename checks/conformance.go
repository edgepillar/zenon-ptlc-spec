// Offline conformance consumer for public synthetic fixtures.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

var (
	field     = number("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	order     = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	generator = &point{
		number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
		number("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
	}
)

type point struct{ x, y *big.Int }
type refusal string

func require(condition bool, reason string) {
	if !condition {
		panic(refusal(reason))
	}
}

func raw(value string) []byte {
	b, err := hex.DecodeString(value)
	require(err == nil && hex.EncodeToString(b) == value, "hex")
	return b
}

func number(text string) *big.Int { return new(big.Int).SetBytes(raw(text)) }
func fixed(n *big.Int) []byte     { return n.FillBytes(make([]byte, 32)) }
func add(a, b *big.Int) *big.Int  { return new(big.Int).Add(a, b) }
func sub(a, b *big.Int) *big.Int  { return new(big.Int).Sub(a, b) }
func mul(a, b *big.Int) *big.Int  { return new(big.Int).Mul(a, b) }
func mod(a, m *big.Int) *big.Int  { return new(big.Int).Mod(a, m) }
func inverse(a, m *big.Int) *big.Int {
	value := new(big.Int).ModInverse(a, m)
	require(value != nil, "point")
	return value
}

func hash(tag string, inputs ...[]byte) []byte {
	prefix := sha256.Sum256([]byte(tag))
	digest := sha256.New()
	digest.Write(prefix[:])
	digest.Write(prefix[:])
	for _, part := range inputs {
		digest.Write(part)
	}
	return digest.Sum(nil)
}

func scalar(data []byte, allowZero bool) *big.Int {
	require(len(data) == 32, "length")
	value := new(big.Int).SetBytes(data)
	require((allowZero || value.Sign() != 0) && value.Cmp(order) < 0, "scalar")
	return value
}

func xonly(data []byte) *point {
	require(len(data) == 32, "length")
	x := new(big.Int).SetBytes(data)
	require(x.Cmp(field) < 0, "point")
	square := mod(add(mul(mul(x, x), x), big.NewInt(7)), field)
	y := new(big.Int).ModSqrt(square, field)
	require(y != nil, "point")
	if y.Bit(0) != 0 {
		y = sub(field, y)
	}
	return &point{x, y}
}

func decoded(data []byte) *point {
	require(len(data) == 33, "length")
	require(data[0] == 2 || data[0] == 3, "prefix")
	p := xonly(data[1:])
	if data[0] == 3 {
		p.y = sub(field, p.y)
	}
	return p
}

func compressed(p *point) []byte {
	require(p != nil, "infinity")
	return append([]byte{2 + byte(p.y.Bit(0))}, fixed(p.x)...)
}

func sum(a, b *point) *point {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	sameX := a.x.Cmp(b.x) == 0
	if sameX && mod(add(a.y, b.y), field).Sign() == 0 {
		return nil
	}
	numerator, denominator := sub(b.y, a.y), sub(b.x, a.x)
	if sameX {
		numerator = mul(big.NewInt(3), mul(a.x, a.x))
		denominator = mul(big.NewInt(2), a.y)
	}
	slope := mod(mul(numerator, inverse(denominator, field)), field)
	x := mod(sub(sub(mul(slope, slope), a.x), b.x), field)
	y := mod(sub(mul(slope, sub(a.x, x)), a.y), field)
	return &point{x, y}
}

func multiple(k *big.Int, base *point) *point {
	k = mod(k, order)
	var result *point
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) != 0 {
			result = sum(result, base)
		}
		base = sum(base, base)
	}
	return result
}

func equal(a, b *point) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0
}

func evenWire(wire []byte) (*point, *big.Int, *big.Int) {
	require(len(wire) == 65, "length")
	p := decoded(wire[:33])
	s := scalar(wire[33:], false)
	if wire[0] == 3 {
		return &point{p.x, sub(field, p.y)}, s, big.NewInt(-1)
	}
	return p, s, big.NewInt(1)
}

func fieldsWire(fields map[string]any) []byte {
	require(len(fields) == 3, "fields")
	flag, ok := fields["needs_negation"].(bool)
	require(ok, "flag")
	rxText, rxOK := fields["r_x_hex"].(string)
	sText, sOK := fields["s_hat_hex"].(string)
	require(rxOK && sOK, "fields")
	rx, s := raw(rxText), raw(sText)
	require(len(rx) == 32 && len(s) == 32, "length")
	prefix := byte(2)
	if flag {
		prefix = 3
	}
	wire := append(append([]byte{prefix}, rx...), s...)
	evenWire(wire)
	return wire
}

func challenge(rx, pk, message []byte) *big.Int {
	require(len(message) == 32, "length")
	return mod(new(big.Int).SetBytes(hash("BIP0340/challenge", rx, pk, message)), order)
}

func preverify(pk, adaptor, message, wire []byte) (*big.Int, *big.Int) {
	r, s, sign := evenWire(wire)
	t := decoded(adaptor)
	e := challenge(wire[1:33], pk, message)
	require(equal(multiple(s, generator), sum(sum(r, multiple(new(big.Int).Neg(sign), t)), multiple(e, xonly(pk)))), "presignature")
	return s, sign
}

func extract(pk, adaptor, message, wire, signature []byte) []byte {
	s, sign := preverify(pk, adaptor, message, wire)
	require(len(signature) == 64, "length")
	rx := signature[:32]
	require(bytes.Equal(rx, wire[1:33]), "nonce_mismatch")
	completed := scalar(signature[32:], true)
	e := challenge(rx, pk, message)
	require(equal(multiple(completed, generator), sum(xonly(rx), multiple(e, xonly(pk)))), "signature")
	return extractedWitness(completed, s, sign, adaptor)
}

func extractedWitness(completed, pre, sign *big.Int, adaptor []byte) []byte {
	witness := mod(mul(sign, sub(completed, pre)), order)
	require(witness.Sign() != 0 && equal(multiple(witness, generator), decoded(adaptor)), "witness")
	return fixed(witness)
}

func checkEdwards(data []byte) {
	require(len(data) == 32, "length")
	prime := sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	n, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	d := mod(mul(big.NewInt(-121665), inverse(big.NewInt(121666), prime)), prime)
	reversed := append([]byte(nil), data...)
	for i := 0; i < len(reversed)/2; i++ {
		j := len(reversed) - i - 1
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	y := new(big.Int).SetBytes(reversed)
	sign := y.Bit(255)
	y.SetBit(y, 255, 0)
	require(y.Cmp(prime) < 0, "point")
	y2 := mul(y, y)
	x2 := mod(mul(sub(y2, big.NewInt(1)), inverse(add(mul(d, y2), big.NewInt(1)), prime)), prime)
	x := new(big.Int).ModSqrt(x2, prime)
	require(x != nil && !(x.Sign() == 0 && sign != 0), "point")
	if x.Bit(0) != sign {
		x = sub(prime, x)
	}
	identity := &point{big.NewInt(0), big.NewInt(1)}
	cur := &point{x, y}
	require(!equal(cur, identity), "key_order")
	edAdd := func(a, b *point) *point {
		q := mod(mul(d, mul(mul(a.x, b.x), mul(a.y, b.y))), prime)
		x := mod(mul(add(mul(a.x, b.y), mul(a.y, b.x)), inverse(add(big.NewInt(1), q), prime)), prime)
		y := mod(mul(add(mul(a.y, b.y), mul(a.x, b.x)), inverse(sub(big.NewInt(1), q), prime)), prime)
		return &point{x, y}
	}
	total := identity
	for i := 0; i < n.BitLen(); i++ {
		if n.Bit(i) != 0 {
			total = edAdd(total, cur)
		}
		cur = edAdd(cur, cur)
	}
	require(equal(total, identity), "key_order")
}

func userAddress(data []byte) {
	require(len(data) == 20, "length")
	require(data[0] == 0 && !bytes.Equal(data, make([]byte, 20)), "address_class")
}

type positive struct {
	ID         string         `json:"id"`
	Signing    string         `json:"signing_scalar"`
	AdaptorKey string         `json:"adaptor_scalar"`
	Message    string         `json:"message"`
	Auxiliary  string         `json:"auxiliary"`
	PK         string         `json:"public_key"`
	SigningOdd bool           `json:"signing_point_odd"`
	Adaptor    string         `json:"adaptor_point"`
	NonceHash  string         `json:"nonce_hash"`
	Nonce      string         `json:"nonce_scalar"`
	Wire       string         `json:"wire"`
	Fields     map[string]any `json:"schnorr_fun"`
	Signature  string         `json:"completed_signature"`
}

func nonceFromHash(digest []byte, adaptor *point) (*big.Int, []byte) {
	require(len(digest) == 32, "length")
	k := mod(new(big.Int).SetBytes(digest), order)
	require(k.Sign() != 0, "zero_nonce")
	return k, compressed(sum(multiple(k, generator), adaptor))
}

func checkPositive(row positive) {
	message, aux := raw(row.Message), raw(row.Auxiliary)
	require(len(message) == 32 && len(aux) == 32, "length")
	d := scalar(raw(row.Signing), false)
	pub := multiple(d, generator)
	odd := pub.y.Bit(0) != 0
	if odd {
		d = sub(order, d)
	}
	pk := fixed(pub.x)
	t := scalar(raw(row.AdaptorKey), false)
	adaptor := compressed(multiple(t, generator))
	masked := fixed(d)
	for i, value := range hash("BIP0340/aux", aux) {
		masked[i] ^= value
	}
	digest := hash("Zenon/PTLC/v1/adaptor/nonce", masked, pk, adaptor, message)
	k, nonce := nonceFromHash(digest, decoded(adaptor))
	e := challenge(nonce[1:], pk, message)
	sign := big.NewInt(1)
	if nonce[0] == 3 {
		sign = big.NewInt(-1)
	}
	s := mod(add(mul(sign, k), mul(e, d)), order)
	wire := append(bytes.Clone(nonce), fixed(s)...)
	signature := append(bytes.Clone(nonce[1:]), fixed(mod(add(s, mul(sign, t)), order))...)
	got := []string{hex.EncodeToString(pk), hex.EncodeToString(adaptor), hex.EncodeToString(digest),
		hex.EncodeToString(fixed(k)), hex.EncodeToString(wire), hex.EncodeToString(signature)}
	wanted := []string{row.PK, row.Adaptor, row.NonceHash, row.Nonce, row.Wire, row.Signature}
	for i := range got {
		require(got[i] == wanted[i], row.ID+": fixture mismatch")
	}
	require(odd == row.SigningOdd, row.ID+": signing parity")
	require(bytes.Equal(fieldsWire(row.Fields), wire), row.ID+": field mapping")
	require(bytes.Equal(extract(pk, adaptor, message, wire, signature), fixed(t)), row.ID+": extraction")
}

type negative struct {
	ID     string         `json:"id"`
	Check  string         `json:"check"`
	Value  string         `json:"value"`
	Error  string         `json:"error"`
	Base   string         `json:"base"`
	Fields map[string]any `json:"fields"`
}

func refusalReason(check func()) (reason string) {
	defer func() {
		if fault := recover(); fault != nil {
			if rejected, ok := fault.(refusal); ok {
				reason = string(rejected)
			} else {
				panic(fault)
			}
		}
	}()
	check()
	return ""
}

func checkNegative(row negative, positives map[string]positive, entry string) {
	value := raw(row.Value)
	switch row.Check {
	case "wire":
		evenWire(value)
	case "adaptor":
		decoded(value)
	case "witness":
		scalar(value, false)
	case "fields":
		fieldsWire(row.Fields)
	case "ed25519_key":
		checkEdwards(value)
	case "nom_user_address":
		userAddress(value)
	case "reclaim_entry":
		require(bytes.Equal(value, raw(entry)), "entry_mismatch")
	case "completion", "message", "extracted_witness":
		base, ok := positives[row.Base]
		require(ok, "fixture base")
		pk, adaptor, wire := raw(base.PK), raw(base.Adaptor), raw(base.Wire)
		if row.Check == "completion" {
			extract(pk, adaptor, raw(base.Message), wire, value)
		} else if row.Check == "extracted_witness" {
			_, pre, sign := evenWire(wire)
			extractedWitness(scalar(value, true), pre, sign, adaptor)
		} else {
			preverify(pk, adaptor, value, wire)
		}
	default:
		panic("unknown fixture check")
	}
}

func checkNonceBoundaries(path string) {
	var suite struct {
		Schema    string `json:"schema"`
		Synthetic bool   `json:"public_synthetic"`
		Adaptor   string `json:"adaptor_point"`
		Cases     []struct {
			ID           string `json:"id"`
			Hash         string `json:"nonce_hash"`
			Scalar       string `json:"nonce_scalar"`
			AdaptedNonce string `json:"adapted_nonce"`
			Error        string `json:"error"`
		} `json:"cases"`
	}
	file, err := os.ReadFile(path)
	require(err == nil && json.Unmarshal(file, &suite) == nil, "fixture")
	require(suite.Schema == "zenon-ptlc-adaptor-nonce-boundaries-v1" && suite.Synthetic, "schema")
	adaptor := decoded(raw(suite.Adaptor))
	for _, row := range suite.Cases {
		digest := raw(row.Hash)
		if row.Error != "" {
			actual := refusalReason(func() { nonceFromHash(digest, adaptor) })
			require(actual == row.Error, fmt.Sprintf("%s: expected %q, got %q", row.ID, row.Error, actual))
			continue
		}
		k, adapted := nonceFromHash(digest, adaptor)
		require(hex.EncodeToString(fixed(k)) == row.Scalar && hex.EncodeToString(adapted) == row.AdaptedNonce, row.ID)
	}
	fmt.Printf("Verified %d nonce boundary fixtures\n", len(suite.Cases))
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		panic("provide a fixture path and an optional nonce boundary fixture path")
	}
	var suite struct {
		Schema    string     `json:"schema"`
		Synthetic bool       `json:"public_synthetic"`
		Positive  []positive `json:"positive"`
		Negative  []negative `json:"negative"`
		EdKey     string     `json:"ed25519_key"`
		Address   string     `json:"nom_user_address"`
		Reclaim   struct {
			Chain       uint64 `json:"chain_id"`
			Entry       string `json:"entry_id"`
			Other       string `json:"other_entry_id"`
			Terms       string `json:"terms_digest"`
			Digest      string `json:"digest"`
			OtherDigest string `json:"other_digest"`
		} `json:"reclaim_context"`
	}
	file, err := os.ReadFile(os.Args[1])
	require(err == nil && json.Unmarshal(file, &suite) == nil, "fixture")
	require(suite.Schema == "zenon-ptlc-adaptor-v1" && suite.Synthetic, "schema")
	rows := make(map[string]positive)
	parities := make(map[[2]bool]bool)
	for _, row := range suite.Positive {
		_, exists := rows[row.ID]
		require(!exists, "duplicate")
		checkPositive(row)
		rows[row.ID] = row
		parities[[2]bool{row.SigningOdd, row.Fields["needs_negation"].(bool)}] = true
	}
	require(len(parities) == 4, "parity coverage")
	even, odd := rows["adaptor-parity-even"], rows["adaptor-parity-odd"]
	require(even.Adaptor[2:] == odd.Adaptor[2:] && even.NonceHash != odd.NonceHash, "adaptor parity binding")
	checkEdwards(raw(suite.EdKey))
	userAddress(raw(suite.Address))
	context := suite.Reclaim
	chain := binary.BigEndian.AppendUint64(nil, context.Chain)
	for _, pair := range [][2]string{{context.Entry, context.Digest}, {context.Other, context.OtherDigest}} {
		entry, terms := raw(pair[0]), raw(context.Terms)
		require(len(entry) == 32 && len(terms) == 32, "length")
		digest := hash("Zenon/PTLC/v1/reclaim-context", chain, entry, terms)
		require(hex.EncodeToString(digest) == pair[1], "reclaim context")
	}
	require(context.Digest != context.OtherDigest, "entry binding")
	for _, row := range suite.Negative {
		actual := refusalReason(func() { checkNegative(row, rows, context.Entry) })
		require(actual == row.Error, fmt.Sprintf("%s: expected %q, got %q", row.ID, row.Error, actual))
	}
	fmt.Printf("Verified %d positive and %d refusal fixtures\n", len(rows), len(suite.Negative))
	if len(os.Args) == 3 {
		checkNonceBoundaries(os.Args[2])
	}
}
