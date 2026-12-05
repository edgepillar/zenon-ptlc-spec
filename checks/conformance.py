"""Test-only affine oracle for public synthetic fixtures. Keep private inputs out."""

import argparse
import hashlib
import json
from pathlib import Path


P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
ED_P = 2**255 - 19
ED_N = 2**252 + 27742317777372353535851937790883648493
ED_D = -121665 * pow(121666, -1, ED_P) % ED_P
NONCE_TAG = b"Zenon/PTLC/v1/adaptor/nonce"
SCHEMA = "zenon-ptlc-adaptor-v1"


def require(condition, error):
    if not condition:
        raise ValueError(error)


def integer(data):
    return int.from_bytes(data, "big")


def b32(number):
    return number.to_bytes(32, "big")


def tagged(tag, data):
    prefix = hashlib.sha256(tag).digest()
    return hashlib.sha256(prefix + prefix + data).digest()


def unhex(value):
    require(isinstance(value, str), "hex")
    decoded = bytes.fromhex(value)
    require(decoded.hex() == value, "hex")
    return decoded


def scalar(data, *, allow_zero=False):
    require(len(data) == 32, "length")
    value = integer(data)
    require((allow_zero or value != 0) and value < N, "scalar")
    return value


def lift(data):
    require(len(data) == 32, "length")
    x = integer(data)
    require(x < P, "point")
    square = (x**3 + 7) % P
    y = pow(square, (P + 1) // 4, P)
    require(y * y % P == square, "point")
    return x, P - y if y & 1 else y


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    ax, ay = a
    bx, by = b
    if ax == bx:
        if (ay + by) % P == 0:
            return None
        slope = 3 * ax * ax * pow(2 * ay, -1, P) % P
    else:
        slope = (by - ay) * pow(bx - ax, -1, P) % P
    x = (slope * slope - ax - bx) % P
    return x, (slope * (ax - x) - ay) % P


def multiply(value, point=G):
    total = None
    value %= N
    while value:
        if value & 1:
            total = point_add(total, point)
        point = point_add(point, point)
        value >>= 1
    return total


def compressed(point):
    require(point is not None, "infinity")
    x, y = point
    return bytes([2 + (y & 1)]) + b32(x)


def parse_point(data):
    require(len(data) == 33, "length")
    require(data[0] in (2, 3), "prefix")
    x, even = lift(data[1:])
    return x, P - even if data[0] == 3 else even


def read_wire(wire):
    require(len(wire) == 65, "length")
    before = parse_point(wire[:33])
    sign = -1 if wire[0] == 3 else 1
    s_hat = scalar(wire[33:])
    even = before[0], sign * before[1] % P
    return even, s_hat, sign


def to_fields(wire):
    _, _, sign = read_wire(wire)
    return {
        "r_x_hex": wire[1:33].hex(),
        "s_hat_hex": wire[33:].hex(),
        "needs_negation": sign < 0,
    }


def from_fields(fields):
    require(set(fields) == {"r_x_hex", "s_hat_hex", "needs_negation"}, "fields")
    flag = fields["needs_negation"]
    require(type(flag) is bool, "flag")
    rx, s_hat = unhex(fields["r_x_hex"]), unhex(fields["s_hat_hex"])
    require(len(rx) == len(s_hat) == 32, "length")
    wire = bytes([3 if flag else 2]) + rx + s_hat
    read_wire(wire)
    return wire


def nonce_hash(signing, adaptor, message, auxiliary):
    require(len(message) == len(auxiliary) == 32, "length")
    parse_point(adaptor)
    d0 = scalar(signing)
    x, y = multiply(d0)
    d = N - d0 if y & 1 else d0
    mask = tagged(b"BIP0340/aux", auxiliary)
    masked = bytes(a ^ b for a, b in zip(b32(d), mask))
    return tagged(NONCE_TAG, masked + b32(x) + adaptor + message)


def nonce_from_hash(digest, adaptor):
    require(len(digest) == 32, "length")
    k = integer(digest) % N
    require(k != 0, "zero_nonce")
    return k, compressed(point_add(multiply(k), adaptor))


def challenge(rx, pk, message):
    require(len(message) == 32, "length")
    return integer(tagged(b"BIP0340/challenge", rx + pk + message)) % N


def verify_pre(pk, adaptor, message, wire):
    public, point = lift(pk), parse_point(adaptor)
    even, s_hat, sign = read_wire(wire)
    e = challenge(wire[1:33], pk, message)
    expected = point_add(point_add(even, multiply(-sign, point)), multiply(e, public))
    require(multiply(s_hat) == expected, "presignature")
    return s_hat, sign


def verify_signature(pk, message, signature):
    require(len(signature) == 64, "length")
    point = lift(pk)
    even = lift(signature[:32])
    s = scalar(signature[32:], allow_zero=True)
    e = challenge(signature[:32], pk, message)
    require(multiply(s) == point_add(even, multiply(e, point)), "signature")


def complete(pk, adaptor, message, wire, witness):
    s_hat, sign = verify_pre(pk, adaptor, message, wire)
    t = scalar(witness)
    require(compressed(multiply(t)) == adaptor, "witness")
    signature = wire[1:33] + b32((s_hat + sign * t) % N)
    verify_signature(pk, message, signature)
    return signature


def extracted_witness(s, s_hat, sign, adaptor):
    witness = (sign * (s - s_hat)) % N
    require(witness != 0 and compressed(multiply(witness)) == adaptor, "witness")
    return b32(witness)


def extract(pk, adaptor, message, wire, signature):
    s_hat, sign = verify_pre(pk, adaptor, message, wire)
    require(len(signature) == 64, "length")
    require(signature[:32] == wire[1:33], "nonce_mismatch")
    verify_signature(pk, message, signature)
    return extracted_witness(integer(signature[32:]), s_hat, sign, adaptor)


def positive(label, signing, witness, message, auxiliary):
    d0 = scalar(signing)
    x, y = multiply(d0)
    d = N - d0 if y & 1 else d0
    pk = b32(x)
    adaptor = compressed(multiply(scalar(witness)))
    digest = nonce_hash(signing, adaptor, message, auxiliary)
    k, adapted = nonce_from_hash(digest, parse_point(adaptor))
    sign = -1 if adapted[0] == 3 else 1
    e = challenge(adapted[1:], pk, message)
    wire = adapted + b32((sign * k + e * d) % N)
    signature = complete(pk, adaptor, message, wire, witness)
    require(extract(pk, adaptor, message, wire, signature) == witness, "witness")
    return {
        "id": label,
        "signing_scalar": signing.hex(),
        "adaptor_scalar": witness.hex(),
        "message": message.hex(),
        "auxiliary": auxiliary.hex(),
        "public_key": pk.hex(),
        "signing_point_odd": bool(y & 1),
        "adaptor_point": adaptor.hex(),
        "nonce_hash": digest.hex(),
        "nonce_scalar": b32(k).hex(),
        "wire": wire.hex(),
        "schnorr_fun": to_fields(wire),
        "completed_signature": signature.hex(),
    }


def edwards_add(a, b):
    ax, ay = a
    bx, by = b
    product = ED_D * ax * bx * ay * by % ED_P
    x = (ax * by + bx * ay) * pow(1 + product, -1, ED_P) % ED_P
    y = (ay * by + ax * bx) * pow(1 - product, -1, ED_P) % ED_P
    return x, y


def edwards_key(encoded):
    require(len(encoded) == 32, "length")
    bits = int.from_bytes(encoded, "little")
    sign, y = bits >> 255, bits & ((1 << 255) - 1)
    require(y < ED_P, "point")
    square = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_P) % ED_P
    x = pow(square, (ED_P + 3) // 8, ED_P)
    if x * x % ED_P != square:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    require(x * x % ED_P == square and not (x == 0 and sign), "point")
    if x & 1 != sign:
        x = ED_P - x
    point = x, y
    neutral = 0, 1
    require(point != neutral, "key_order")
    total, factor = neutral, ED_N
    while factor:
        if factor & 1:
            total = edwards_add(total, point)
        point = edwards_add(point, point)
        factor >>= 1
    require(total == neutral, "key_order")


def nom_address(data):
    require(len(data) == 20, "length")
    require(data[0] == 0 and any(data), "address_class")


def reclaim_context(chain, entry, terms):
    require(type(chain) is int and 0 <= chain < 1 << 64, "chain_id")
    require(len(entry) == len(terms) == 32, "length")
    return tagged(b"Zenon/PTLC/v1/reclaim-context", chain.to_bytes(8, "big") + entry + terms)


def verify_negative(row, rows, context):
    data = unhex(row["value"]) if "value" in row else None
    kind = row["check"]
    if kind == "wire":
        read_wire(data)
    elif kind == "adaptor":
        parse_point(data)
    elif kind == "witness":
        scalar(data)
    elif kind == "fields":
        from_fields(row["fields"])
    elif kind == "ed25519_key":
        edwards_key(data)
    elif kind == "nom_user_address":
        nom_address(data)
    elif kind == "reclaim_entry":
        require(data == unhex(context["entry_id"]), "entry_mismatch")
    elif kind in ("completion", "message", "extracted_witness"):
        base = rows[row["base"]]
        pk, adaptor, message, wire = [unhex(base[k]) for k in ("public_key", "adaptor_point", "message", "wire")]
        if kind == "completion":
            extract(pk, adaptor, message, wire, data)
        elif kind == "extracted_witness":
            _, s_hat, sign = read_wire(wire)
            extracted_witness(scalar(data, allow_zero=True), s_hat, sign, adaptor)
        else:
            verify_pre(pk, adaptor, data, wire)
    else:
        raise AssertionError("unknown negative check")


def generate():
    chosen = {}
    for seed in range(1, 65):
        message = hashlib.sha256(b"Zenon PTLC v1 synthetic message" + bytes([seed])).digest()
        row = positive(f"parity-{seed:02d}", b32(seed), b32(seed + 10), message, bytes([seed]) * 32)
        key = row["signing_point_odd"], row["schnorr_fun"]["needs_negation"]
        chosen.setdefault(key, row)
        if len(chosen) == 4:
            break
    require(len(chosen) == 4, "parity_coverage")
    pos = list(chosen.values())
    m = hashlib.sha256(b"Zenon PTLC v1 adaptor parity pair").digest()
    pos += [positive("adaptor-parity-even", b32(1), b32(1), m, bytes(32)),
            positive("adaptor-parity-odd", b32(1), b32(N - 1), m, bytes(32))]
    first = pos[0]
    wire = unhex(first["wire"])
    signature = unhex(first["completed_signature"])
    terms = hashlib.sha256(b"synthetic reclaim terms").digest()
    entry, changed = bytes([0x31]) * 32, bytes([0x32]) * 32
    context = {
        "chain_id": 7, "entry_id": entry.hex(), "other_entry_id": changed.hex(),
        "terms_digest": terms.hex(), "digest": reclaim_context(7, entry, terms).hex(),
        "other_digest": reclaim_context(7, changed, terms).hex(),
    }
    neg = []
    def refusal(label, check, value, error, **extra):
        neg.append({"id": label, "check": check, "value": value.hex(), "error": error, **extra})

    refusal("short-wire", "wire", wire[:-1], "length")
    refusal("long-wire", "wire", wire + b"\x00", "length")
    refusal("unknown-prefix", "wire", b"\x06" + wire[1:], "prefix")
    refusal("x-at-field-prime", "wire", wire[:1] + b32(P) + wire[33:], "point")
    refusal("x-without-lift", "wire", b"\x02" + b32(0) + wire[33:], "point")
    refusal("zero-presignature-scalar", "wire", wire[:33] + b32(0), "scalar")
    refusal("scalar-at-order", "wire", wire[:33] + b32(N), "scalar")
    refusal("scalar-above-order", "wire", wire[:33] + b32(N + 1), "scalar")
    refusal("uncompressed-adaptor", "adaptor", b"\x04" + b32(G[0]) + b32(G[1]), "length")
    refusal("zero-witness", "witness", b32(0), "scalar")
    referral = bytes([signature[0] ^ 1]) + signature[1:]
    refusal("wrong-completion-r-x", "completion", referral, "nonce_mismatch", base=first["id"])
    refusal("wrong-completion-length", "completion", signature[:-1], "length", base=first["id"])
    refusal("invalid-completion-matched-rx", "completion", signature[:-1] + bytes([signature[-1] ^ 1]),
            "signature", base=first["id"])
    refusal("zero-extracted-witness", "extracted_witness", wire[33:], "witness", base=first["id"])
    refusal("wrong-message-length", "message", bytes(31), "length", base=first["id"])
    digest = unhex(first["message"])
    refusal("wrong-message-digest", "message", bytes([digest[0] ^ 1]) + digest[1:], "presignature", base=first["id"])
    refusal("ed25519-neutral-key", "ed25519_key", b"\x01" + bytes(31), "key_order")
    refusal("ed25519-torsion", "ed25519_key", (ED_P - 1).to_bytes(32, "little"), "key_order")
    refusal("ed25519-noncanonical", "ed25519_key", (ED_P + 1).to_bytes(32, "little"), "point")
    refusal("reserved-address-low", "nom_user_address", b"\x02" + bytes([1]) * 19, "address_class")
    refusal("reserved-address-high", "nom_user_address", b"\xff" + bytes([1]) * 19, "address_class")
    refusal("embedded-address", "nom_user_address", b"\x01" + bytes([1]) * 19, "address_class")
    refusal("zero-address", "nom_user_address", bytes(20), "address_class")
    refusal("same-terms-other-entry", "reclaim_entry", changed, "entry_mismatch")
    fields = {**first["schnorr_fun"], "needs_negation": 1}
    neg.append({"id": "nonboolean-negation", "check": "fields", "fields": fields, "error": "flag"})
    return {"schema": SCHEMA, "public_synthetic": True, "positive": pos, "negative": neg,
            "reclaim_context": context, "nom_user_address": (b"\x00" + bytes([1]) * 19).hex(),
            "ed25519_key": (b"\x58" + b"\x66" * 31).hex()}


def verify(suite):
    require(suite["schema"] == SCHEMA and suite["public_synthetic"] is True, "schema")
    by_id = {}
    parities = set()
    for row in suite["positive"]:
        require(row["id"] not in by_id, "duplicate")
        expected = positive(row["id"], *[unhex(row[name]) for name in
                            ("signing_scalar", "adaptor_scalar", "message", "auxiliary")])
        require(row == expected, "fixture_mismatch")
        require(from_fields(row["schnorr_fun"]) == unhex(row["wire"]), "wire_round_trip")
        parities.add((row["signing_point_odd"], row["schnorr_fun"]["needs_negation"]))
        by_id[row["id"]] = row
    require(len(parities) == 4, "parity_coverage")
    even, odd = by_id["adaptor-parity-even"], by_id["adaptor-parity-odd"]
    require(even["adaptor_point"][2:] == odd["adaptor_point"][2:], "adaptor_pair")
    require(even["nonce_hash"] != odd["nonce_hash"], "adaptor_parity_binding")
    edwards_key(unhex(suite["ed25519_key"]))
    nom_address(unhex(suite["nom_user_address"]))
    context = suite["reclaim_context"]
    for name, expected in (("entry_id", "digest"), ("other_entry_id", "other_digest")):
        value = reclaim_context(context["chain_id"], unhex(context[name]), unhex(context["terms_digest"]))
        require(value.hex() == context[expected], "reclaim_context")
    require(context["digest"] != context["other_digest"], "entry_binding")
    for row in suite["negative"]:
        try:
            verify_negative(row, by_id, context)
        except ValueError as error:
            require(str(error) == row["error"], f"unexpected refusal for {row['id']}: {error}")
        else:
            raise ValueError(f"accepted negative fixture {row['id']}")
    print(f"Verified {len(by_id)} positive and {len(suite['negative'])} refusal fixtures")


def verify_nonce_boundaries(suite):
    require(suite["schema"] == "zenon-ptlc-adaptor-nonce-boundaries-v1" and suite["public_synthetic"] is True, "schema")
    adaptor = parse_point(unhex(suite["adaptor_point"]))
    rows = suite["cases"]
    for row in rows:
        reason = row.get("error")
        try:
            k, adapted = nonce_from_hash(unhex(row["nonce_hash"]), adaptor)
        except ValueError as error:
            require(str(error) == reason, f"{row['id']}: {error}")
        else:
            require(reason is None and b32(k).hex() == row["nonce_scalar"]
                    and adapted.hex() == row["adapted_nonce"], row["id"])
    print(f"Verified {len(rows)} nonce boundary fixtures")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("fixture", type=Path)
    parser.add_argument("nonce_boundaries", type=Path, nargs="?")
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    if args.generate:
        with args.fixture.open("x", encoding="utf-8") as output:
            json.dump(generate(), output, indent=2, sort_keys=True)
            output.write("\n")
    verify(json.loads(args.fixture.read_text(encoding="utf-8")))
    if args.nonce_boundaries is not None:
        verify_nonce_boundaries(json.loads(args.nonce_boundaries.read_text(encoding="utf-8")))


if __name__ == "__main__":
    main()
