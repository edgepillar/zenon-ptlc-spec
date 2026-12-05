// Offline consumer for public synthetic fixtures.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

typedef Point = (BigInt, BigInt);

final p = BigInt.parse('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', radix: 16);
final n = BigInt.parse('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', radix: 16);
final g = (
  BigInt.parse('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', radix: 16),
  BigInt.parse('483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8', radix: 16),
);
final two = BigInt.two;
final one = BigInt.one;
final zero = BigInt.zero;

class Refusal implements Exception {
  const Refusal(this.reason);
  final String reason;
  @override
  String toString() => reason;
}

void require(bool condition, String reason) {
  if (!condition) throw Refusal(reason);
}

String asHex(List<int> bytes) => bytes.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Uint8List hex(String text) {
  require(RegExp(r'^(?:[a-f0-9]{2})*$').hasMatch(text), 'hex');
  return Uint8List.fromList([
    for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16),
  ]);
}

BigInt number(List<int> bytes) => BigInt.parse('0${asHex(bytes)}', radix: 16);
Uint8List fixed(BigInt value, [int length = 32]) => hex(value.toRadixString(16).padLeft(length * 2, '0'));

List<int> tagged(String name, List<int> data) {
  final prefix = sha256.convert(ascii.encode(name)).bytes;
  return sha256.convert([...prefix, ...prefix, ...data]).bytes;
}

BigInt scalar(List<int> data, {bool allowZero = false}) {
  require(data.length == 32, 'length');
  final value = number(data);
  require(value < n && (allowZero || value != zero), 'scalar');
  return value;
}

Point lift(List<int> bytes) {
  require(bytes.length == 32, 'length');
  final x = number(bytes);
  require(x < p, 'point');
  final square = (x * x * x + BigInt.from(7)) % p;
  final y = square.modPow((p + one) >> 2, p);
  require(y * y % p == square, 'point');
  return (x, y.isOdd ? p - y : y);
}

Point decoded(List<int> bytes) {
  require(bytes.length == 33, 'length');
  require(bytes[0] == 2 || bytes[0] == 3, 'prefix');
  final (x, even) = lift(bytes.sublist(1));
  return (x, bytes[0] == 3 ? p - even : even);
}

List<int> compressed(Point? point) {
  require(point != null, 'infinity');
  final (x, y) = point!;
  return [y.isOdd ? 3 : 2, ...fixed(x)];
}

Point? plus(Point? a, Point? b) {
  if (a == null) return b;
  if (b == null) return a;
  final (ax, ay) = a;
  final (bx, by) = b;
  if (ax == bx && (ay + by) % p == zero) return null;
  final slope = ax == bx
      ? (BigInt.from(3) * ax * ax * (two * ay).modInverse(p)) % p
      : ((by - ay) * (bx - ax).modInverse(p)) % p;
  final x = (slope * slope - ax - bx) % p;
  return (x, (slope * (ax - x) - ay) % p);
}

Point? multiply(BigInt value, [Point? fixedPoint]) {
  var point = fixedPoint ?? g;
  Point? result;
  for (var k = value % n; k != zero; k >>= 1) {
    if (k.isOdd) result = plus(result, point);
    if (k > one) point = plus(point, point)!;
  }
  return result;
}

(Point, BigInt, BigInt) readWire(List<int> wire) {
  require(wire.length == 65, 'length');
  final (x, y) = decoded(wire.sublist(0, 33));
  final sign = wire[0] == 3 ? -one : one;
  return ((x, sign * y % p), scalar(wire.sublist(33)), sign);
}

List<int> fieldsWire(Map<String, dynamic> fields) {
  require(fields.length == 3 && fields.containsKey('r_x_hex') && fields.containsKey('s_hat_hex'), 'fields');
  final flag = fields['needs_negation'];
  require(flag is bool, 'flag');
  final x = hex(fields['r_x_hex'] as String);
  final s = hex(fields['s_hat_hex'] as String);
  require(x.length == 32 && s.length == 32, 'length');
  final wire = [flag as bool ? 3 : 2, ...x, ...s];
  readWire(wire);
  return wire;
}

BigInt challenge(List<int> rx, List<int> publicKey, List<int> message) {
  require(message.length == 32, 'length');
  return number(tagged('BIP0340/challenge', [...rx, ...publicKey, ...message])) % n;
}

(BigInt, BigInt) checkPre(List<int> pk, List<int> adaptor, List<int> m, List<int> wire) {
  final (r, pre, sign) = readWire(wire);
  final e = challenge(wire.sublist(1, 33), pk, m);
  final expected = plus(plus(r, multiply(-sign, decoded(adaptor))), multiply(e, lift(pk)));
  require(multiply(pre) == expected, 'presignature');
  return (pre, sign);
}

List<int> recover(List<int> pk, List<int> adaptor, List<int> m, List<int> wire, List<int> signature) {
  final (pre, sign) = checkPre(pk, adaptor, m, wire);
  require(signature.length == 64, 'length');
  final rx = signature.sublist(0, 32);
  require(asHex(rx) == asHex(wire.sublist(1, 33)), 'nonce_mismatch');
  final s = scalar(signature.sublist(32), allowZero: true);
  final expected = plus(lift(rx), multiply(challenge(rx, pk, m), lift(pk)));
  require(multiply(s) == expected, 'signature');
  return extractedWitness(s, pre, sign, adaptor);
}

List<int> extractedWitness(BigInt s, BigInt pre, BigInt sign, List<int> adaptor) {
  final t = (sign * (s - pre)) % n;
  require(t != zero && multiply(t) == decoded(adaptor), 'witness');
  return fixed(t);
}

(BigInt, List<int>) nonceFromHash(List<int> digest, Point adaptor) {
  require(digest.length == 32, 'length');
  final k = number(digest) % n;
  require(k != zero, 'zero_nonce');
  return (k, compressed(plus(multiply(k), adaptor)));
}

void checkPositive(Map<String, dynamic> row) {
  final m = hex(row['message'] as String);
  final aux = hex(row['auxiliary'] as String);
  require(m.length == 32 && aux.length == 32, 'length');
  final d0 = scalar(hex(row['signing_scalar'] as String));
  final (x, y) = multiply(d0)!;
  final pk = fixed(x);
  final d = fixed(y.isOdd ? n - d0 : d0);
  final t = scalar(hex(row['adaptor_scalar'] as String));
  final adaptor = compressed(multiply(t));
  final mask = tagged('BIP0340/aux', aux);
  final masked = [for (var j = 0; j < 32; j++) d[j] ^ mask[j]];
  final digest = tagged('Zenon/PTLC/v1/adaptor/nonce', [...masked, ...pk, ...adaptor, ...m]);
  final (k, r) = nonceFromHash(digest, decoded(adaptor));
  final sign = r[0] == 3 ? -one : one;
  final e = challenge(r.sublist(1), pk, m);
  final pre = (sign * k + e * number(d)) % n;
  final wire = [...r, ...fixed(pre)];
  final signature = [...r.sublist(1), ...fixed((pre + sign * t) % n)];
  final expected = {
    'public_key': pk, 'adaptor_point': adaptor, 'nonce_hash': digest,
    'nonce_scalar': fixed(k), 'wire': wire, 'completed_signature': signature,
  };
  for (final value in expected.entries) {
    require(asHex(value.value) == row[value.key], '${row['id']}: ${value.key}');
  }
  require(y.isOdd == row['signing_point_odd'], 'key parity');
  require(asHex(fieldsWire(row['schnorr_fun'] as Map<String, dynamic>)) == asHex(wire), 'wire round trip');
  require(asHex(recover(pk, adaptor, m, wire, signature)) == asHex(fixed(t)), 'witness');
}

void edKey(List<int> data) {
  require(data.length == 32, 'length');
  final q = (one << 255) - BigInt.from(19);
  final l = (one << 252) + BigInt.parse('27742317777372353535851937790883648493');
  final d = -BigInt.from(121665) * BigInt.from(121666).modInverse(q) % q;
  final packed = number(data.reversed.toList());
  final sign = (packed >> 255) == one;
  final y = packed & ((one << 255) - one);
  require(y < q, 'point');
  final y2 = y * y % q;
  final x2 = (y2 - one) * (d * y2 + one).modInverse(q) % q;
  var x = x2.modPow((q + BigInt.from(3)) >> 3, q);
  if (x * x % q != x2) x = x * two.modPow((q - one) >> 2, q) % q;
  require(x * x % q == x2 && !(x == zero && sign), 'point');
  if (x.isOdd != sign) x = q - x;
  final identity = (zero, one);
  var point = (x, y);
  require(point != identity, 'key_order');
  Point add(Point a, Point b) {
    final (ax, ay) = a;
    final (bx, by) = b;
    final product = d * ax * bx * ay * by % q;
    return ((ax * by + ay * bx) * (one + product).modInverse(q) % q,
        (ay * by + ax * bx) * (one - product).modInverse(q) % q);
  }
  var sum = identity;
  for (var k = l; k != zero; k >>= 1) {
    if (k.isOdd) sum = add(sum, point);
    point = add(point, point);
  }
  require(sum == identity, 'key_order');
}

void userAddress(List<int> data) {
  require(data.length == 20, 'length');
  require(data[0] == 0 && data.any((v) => v != 0), 'address_class');
}

void checkNegative(Map<String, dynamic> test, Map<String, Map<String, dynamic>> rows, String entry) {
  final value = test['value'] == null ? <int>[] : hex(test['value'] as String);
  switch (test['check']) {
    case 'wire': readWire(value);
    case 'adaptor': decoded(value);
    case 'witness': scalar(value);
    case 'fields': fieldsWire(test['fields'] as Map<String, dynamic>);
    case 'ed25519_key': edKey(value);
    case 'nom_user_address': userAddress(value);
    case 'reclaim_entry': require(asHex(value) == entry, 'entry_mismatch');
    case 'completion':
    case 'message':
    case 'extracted_witness':
      final base = rows[test['base']]!;
      final pk = hex(base['public_key'] as String);
      final adaptor = hex(base['adaptor_point'] as String);
      final wire = hex(base['wire'] as String);
      if (test['check'] == 'completion') {
        recover(pk, adaptor, hex(base['message'] as String), wire, value);
      } else if (test['check'] == 'extracted_witness') {
        final (_, pre, sign) = readWire(wire);
        extractedWitness(scalar(value, allowZero: true), pre, sign, adaptor);
      } else {
        checkPre(pk, adaptor, value, wire);
      }
    default: throw StateError('Unknown check');
  }
}

void checkNonceBoundaries(String path) {
  final suite = jsonDecode(File(path).readAsStringSync()) as Map<String, dynamic>;
  require(suite['schema'] == 'zenon-ptlc-adaptor-nonce-boundaries-v1' &&
      suite['public_synthetic'] == true, 'schema');
  final adaptor = decoded(hex(suite['adaptor_point'] as String));
  final rows = (suite['cases'] as List).cast<Map<String, dynamic>>();
  for (final row in rows) {
    final digest = hex(row['nonce_hash'] as String);
    if (row['error'] case final String expected) {
      String? reason;
      try {
        nonceFromHash(digest, adaptor);
      } on Refusal catch (error) {
        reason = error.reason;
      }
      require(reason == expected, '${row['id']}: expected $expected, got $reason');
    } else {
      final (k, adapted) = nonceFromHash(digest, adaptor);
      require(asHex(fixed(k)) == row['nonce_scalar'] && asHex(adapted) == row['adapted_nonce'], row['id'] as String);
    }
  }
  print('Verified ${rows.length} nonce boundary fixtures');
}

void main(List<String> args) {
  require(args.isNotEmpty && args.length <= 2,
      'provide a fixture path and an optional nonce boundary fixture path');
  final suite = jsonDecode(File(args.first).readAsStringSync()) as Map<String, dynamic>;
  require(suite['schema'] == 'zenon-ptlc-adaptor-v1' && suite['public_synthetic'] == true, 'schema');
  final rows = <String, Map<String, dynamic>>{};
  final parity = <(Object?, Object?)>{};
  for (final row in (suite['positive'] as List).cast<Map<String, dynamic>>()) {
    require(!rows.containsKey(row['id']), 'duplicate');
    checkPositive(row);
    rows[row['id'] as String] = row;
    parity.add((row['signing_point_odd'], (row['schnorr_fun'] as Map)['needs_negation']));
  }
  require(parity.length == 4, 'parity coverage');
  final even = rows['adaptor-parity-even']!, odd = rows['adaptor-parity-odd']!;
  require((even['adaptor_point'] as String).substring(2) == (odd['adaptor_point'] as String).substring(2) &&
      even['nonce_hash'] != odd['nonce_hash'], 'adaptor parity binding');
  edKey(hex(suite['ed25519_key'] as String));
  userAddress(hex(suite['nom_user_address'] as String));
  final context = suite['reclaim_context'] as Map<String, dynamic>;
  final chain = fixed(BigInt.from(context['chain_id'] as int), 8);
  for (final (entry, digest) in [('entry_id', 'digest'), ('other_entry_id', 'other_digest')]) {
    final input = [...chain, ...hex(context[entry] as String), ...hex(context['terms_digest'] as String)];
    require(asHex(tagged('Zenon/PTLC/v1/reclaim-context', input)) == context[digest], 'reclaim context');
  }
  require(context['digest'] != context['other_digest'], 'entry binding');
  final negative = (suite['negative'] as List).cast<Map<String, dynamic>>();
  for (final row in negative) {
    String? reason;
    try {
      checkNegative(row, rows, context['entry_id'] as String);
    } on Refusal catch (error) {
      reason = error.reason;
    }
    require(reason == row['error'], '${row['id']}: expected ${row['error']}, got $reason');
  }
  print('Verified ${rows.length} positive and ${negative.length} refusal fixtures');
  if (args.length == 2) checkNonceBoundaries(args[1]);
}
