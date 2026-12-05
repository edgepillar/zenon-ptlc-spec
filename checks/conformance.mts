// Offline vector consumer. All scalars in the fixture are public test values.
import assert from 'node:assert/strict';
import { createECDH, createHash, ECDH } from 'node:crypto';
import { readFileSync } from 'node:fs';

const field = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
type Point = readonly [bigint, bigint];
type Fields = { r_x_hex: string; s_hat_hex: string; needs_negation: unknown };
type Positive = {
  id: string; message: string; auxiliary: string; signing_scalar: string;
  signing_point_odd: boolean; adaptor_scalar: string; public_key: string;
  adaptor_point: string; nonce_hash: string; nonce_scalar: string; wire: string;
  completed_signature: string; schnorr_fun: Fields;
};
type Kind = 'wire' | 'adaptor' | 'witness' | 'fields' | 'ed25519_key' |
  'nom_user_address' | 'reclaim_entry' | 'completion' | 'message' | 'extracted_witness';
type Negative = { id: string; check: Kind; error: string; value?: string; fields?: Fields; base?: string };
type Suite = {
  schema: string; public_synthetic: boolean; positive: Positive[];
  negative: Negative[]; ed25519_key: string; nom_user_address: string;
  reclaim_context: { chain_id: number; entry_id: string; other_entry_id: string;
    terms_digest: string; digest: string; other_digest: string };
};
type NonceBoundary = { id: string; nonce_hash: string } &
  ({ error: string } | { nonce_scalar: string; adapted_nonce: string });

const sha256 = (data: string | Uint8Array) => createHash('sha256').update(data).digest();
const int = (data: Buffer) => BigInt('0x' + data.toString('hex'));
const unsigned = (n: bigint, size = 32) => Buffer.from(n.toString(16).padStart(size * 2, '0'), 'hex');
const mod = (n: bigint, m: bigint) => (n % m + m) % m;

function require(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Error(reason);
}

function hex(value: string) {
  require(typeof value === 'string' && /^(?:[a-f0-9]{2})*$/.test(value), 'hex');
  return Buffer.from(value, 'hex');
}

function tagged(tag: string, ...pieces: Uint8Array[]) {
  const prefix = sha256(tag);
  return sha256(Buffer.concat([prefix, prefix, ...pieces]));
}

function readScalar(bytes: Buffer, allowZero = false) {
  require(bytes.length === 32, 'length');
  const n = int(bytes);
  require(n < order && (allowZero || n !== 0n), 'scalar');
  return n;
}

function pow(base: bigint, exponent: bigint, modulus: bigint) {
  let answer = 1n;
  base = mod(base, modulus);
  for (; exponent > 0n; exponent >>= 1n) {
    if ((exponent & 1n) !== 0n) answer = answer * base % modulus;
    base = base * base % modulus;
  }
  return answer;
}

function fromCompressed(bytes: Buffer): Point {
  require(bytes.length === 33, 'length');
  require(bytes[0] === 2 || bytes[0] === 3, 'prefix');
  require(int(bytes.subarray(1)) < field, 'point');
  try {
    const raw = ECDH.convertKey(bytes, 'secp256k1', undefined, undefined, 'uncompressed');
    require(Buffer.isBuffer(raw), 'point');
    return [int(raw.subarray(1, 33)), int(raw.subarray(33))];
  } catch {
    throw new Error('point');
  }
}

function compressed(point: Point | null) {
  require(point !== null, 'infinity');
  return Buffer.concat([Buffer.from([2 + Number(point[1] & 1n)]), unsigned(point[0])]);
}

function basePoint(k: bigint) {
  if (k === 0n) return null;
  const key = createECDH('secp256k1');
  key.setPrivateKey(unsigned(k));
  return fromCompressed(key.getPublicKey(undefined, 'compressed'));
}

function plus(a: Point | null, b: Point | null): Point | null {
  if (a === null) return b;
  if (b === null) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], field) === 0n) return null;
  const numerator = a[0] === b[0] ? 3n * a[0] * a[0] : b[1] - a[1];
  const denominator = a[0] === b[0] ? 2n * a[1] : b[0] - a[0];
  const slope = mod(numerator * pow(denominator, field - 2n, field), field);
  const x = mod(slope * slope - a[0] - b[0], field);
  return [x, mod(slope * (a[0] - x) - a[1], field)];
}

function multiply(n: bigint, initial: Point) {
  let point: Point | null = initial;
  let result: Point | null = null;
  for (n = mod(n, order); n > 0n; n >>= 1n) {
    if ((n & 1n) !== 0n) result = plus(result, point);
    point = plus(point, point);
  }
  return result;
}

function readWire(wire: Buffer): { nonce: Point; preScalar: bigint; sign: bigint } {
  require(wire.length === 65, 'length');
  const [x, y] = fromCompressed(wire.subarray(0, 33));
  const sign = wire[0] === 3 ? -1n : 1n;
  return { nonce: [x, mod(y * sign, field)], preScalar: readScalar(wire.subarray(33)), sign };
}

function fromFields(fields: Fields) {
  require(Object.keys(fields).sort().join(',') === 'needs_negation,r_x_hex,s_hat_hex', 'fields');
  require(typeof fields.needs_negation === 'boolean', 'flag');
  const x = hex(fields.r_x_hex);
  const s = hex(fields.s_hat_hex);
  require(x.length === 32 && s.length === 32, 'length');
  const wire = Buffer.concat([Buffer.from([fields.needs_negation ? 3 : 2]), x, s]);
  readWire(wire);
  return wire;
}

function challenge(rx: Buffer, pk: Buffer, message: Buffer) {
  require(message.length === 32, 'length');
  return int(tagged('BIP0340/challenge', rx, pk, message)) % order;
}

function lift(x: Buffer) {
  require(x.length === 32, 'length');
  return fromCompressed(Buffer.concat([Buffer.from([2]), x]));
}

function checkPre(pk: Buffer, adaptor: Buffer, message: Buffer, wire: Buffer) {
  const { nonce, preScalar, sign } = readWire(wire);
  const point = fromCompressed(adaptor);
  const publicKey = lift(pk);
  const expected = plus(plus(nonce, [point[0], mod(-sign * point[1], field)]),
    multiply(challenge(wire.subarray(1, 33), pk, message), publicKey));
  require(expected !== null && preScalar !== 0n, 'presignature');
  require(compressed(basePoint(preScalar)).equals(compressed(expected)), 'presignature');
  return { preScalar, sign };
}

function extractedWitness(s: bigint, preScalar: bigint, sign: bigint, adaptor: Buffer) {
  const witness = mod(sign * (s - preScalar), order);
  require(witness !== 0n && compressed(basePoint(witness)).equals(adaptor), 'witness');
  return unsigned(witness);
}

function extract(pk: Buffer, adaptor: Buffer, message: Buffer, wire: Buffer, signature: Buffer) {
  const { preScalar, sign } = checkPre(pk, adaptor, message, wire);
  require(signature.length === 64, 'length');
  const rx = signature.subarray(0, 32);
  require(rx.equals(wire.subarray(1, 33)), 'nonce_mismatch');
  const s = readScalar(signature.subarray(32), true);
  const expected = plus(lift(rx), multiply(challenge(rx, pk, message), lift(pk)));
  const actual = basePoint(s);
  require(actual?.[0] === expected?.[0] && actual?.[1] === expected?.[1], 'signature');
  return extractedWitness(s, preScalar, sign, adaptor);
}

function nonceFromHash(digest: Buffer, adaptor: Point) {
  require(digest.length === 32, 'length');
  const k = int(digest) % order;
  require(k !== 0n, 'zero_nonce');
  return { k, adapted: compressed(plus(basePoint(k), adaptor)) };
}

function checkPositive(row: Positive) {
  const message = hex(row.message);
  const aux = hex(row.auxiliary);
  require(message.length === 32 && aux.length === 32, 'length');
  const d0 = readScalar(hex(row.signing_scalar));
  const publicPoint = basePoint(d0);
  require(publicPoint !== null, 'public point');
  const [x, y] = publicPoint;
  const d = y & 1n ? order - d0 : d0;
  const pk = unsigned(x);
  const t = readScalar(hex(row.adaptor_scalar));
  const adaptor = compressed(basePoint(t));
  const mask = tagged('BIP0340/aux', aux);
  const masked = unsigned(d).map((byte, i) => byte ^ mask[i]);
  const rawNonce = tagged('Zenon/PTLC/v1/adaptor/nonce', masked, pk, adaptor, message);
  const { k, adapted } = nonceFromHash(rawNonce, fromCompressed(adaptor));
  const e = challenge(adapted.subarray(1), pk, message);
  const sign = adapted[0] === 3 ? -1n : 1n;
  const preScalar = mod(sign * k + e * d, order);
  const wire = Buffer.concat([adapted, unsigned(preScalar)]);
  const signature = Buffer.concat([wire.subarray(1, 33), unsigned(mod(preScalar + sign * t, order))]);
  const expected = {public_key: pk, adaptor_point: adaptor,
    nonce_hash: rawNonce, nonce_scalar: unsigned(k), wire, completed_signature: signature};
  for (const name of Object.keys(expected) as (keyof typeof expected)[]) {
    const value = expected[name];
    assert.equal(value.toString('hex'), row[name], `${row.id}: ${name}`);
  }
  assert.equal(Boolean(y & 1n), row.signing_point_odd);
  assert.deepEqual(fromFields(row.schnorr_fun), wire);
  assert.deepEqual(extract(pk, adaptor, message, wire, signature), unsigned(t));
}

function edKey(bytes: Buffer) {
  require(bytes.length === 32, 'length');
  const prime = (1n << 255n) - 19n;
  const groupOrder = (1n << 252n) + 27742317777372353535851937790883648493n;
  const inverse = (n: bigint) => pow(n, prime - 2n, prime);
  const d = mod(-121665n * inverse(121666n), prime);
  const bits = int(Buffer.from(bytes).reverse());
  const sign = bits >> 255n;
  const y = bits & ((1n << 255n) - 1n);
  require(y < prime, 'point');
  const x2 = mod((y * y - 1n) * inverse(d * y * y + 1n), prime);
  let x = pow(x2, (prime + 3n) / 8n, prime);
  if (x * x % prime !== x2) x = x * pow(2n, (prime - 1n) / 4n, prime) % prime;
  require(x * x % prime === x2 && !(x === 0n && sign !== 0n), 'point');
  if ((x & 1n) !== sign) x = prime - x;
  require(x !== 0n || y !== 1n, 'key_order');
  const add = ([ax, ay]: Point, [bx, by]: Point): Point => {
    const q = mod(d * ax * bx * ay * by, prime);
    return [mod((ax * by + ay * bx) * inverse(1n + q), prime),
      mod((ay * by + ax * bx) * inverse(1n - q), prime)];
  };
  let accumulated: Point = [0n, 1n];
  let point: Point = [x, y];
  for (let n = groupOrder; n > 0n; n >>= 1n) {
    if ((n & 1n) !== 0n) accumulated = add(accumulated, point);
    point = add(point, point);
  }
  require(accumulated[0] === 0n && accumulated[1] === 1n, 'key_order');
}

function userAddress(bytes: Buffer) {
  require(bytes.length === 20, 'length');
  require(bytes[0] === 0 && bytes.some(b => b !== 0), 'address_class');
}

const suite = JSON.parse(readFileSync(process.argv[2], 'utf8')) as Suite;
assert.equal(suite.schema, 'zenon-ptlc-adaptor-v1');
assert.equal(suite.public_synthetic, true);
const rows = new Map<string, Positive>();
for (const row of suite.positive) {
  assert(!rows.has(row.id));
  checkPositive(row);
  rows.set(row.id, row);
}
assert.equal(new Set([...rows.values()].map(row => `${row.signing_point_odd}/${row.schnorr_fun.needs_negation}`)).size, 4);
const even = rows.get('adaptor-parity-even');
const odd = rows.get('adaptor-parity-odd');
require(even && odd, 'adaptor parity pair');
assert.equal(even.adaptor_point.slice(2), odd.adaptor_point.slice(2));
assert.notEqual(even.nonce_hash, odd.nonce_hash);

edKey(hex(suite.ed25519_key));
userAddress(hex(suite.nom_user_address));
const context = suite.reclaim_context;
for (const [entry, expected] of [['entry_id', 'digest'], ['other_entry_id', 'other_digest']] as const) {
  const digest = tagged('Zenon/PTLC/v1/reclaim-context', unsigned(BigInt(context.chain_id), 8),
    hex(context[entry]), hex(context.terms_digest));
  assert.equal(digest.toString('hex'), context[expected]);
}
assert.notEqual(context.digest, context.other_digest);

const checks: Record<Kind, (data: Buffer, row: Negative) => unknown> = {
  wire: data => readWire(data),
  adaptor: data => fromCompressed(data),
  witness: data => readScalar(data),
  fields: (_, row) => {
    require(row.fields, 'fields');
    return fromFields(row.fields);
  },
  ed25519_key: edKey,
  nom_user_address: userAddress,
  reclaim_entry: data => require(data.equals(hex(context.entry_id)), 'entry_mismatch'),
  completion: (data, row) => {
    const base = row.base && rows.get(row.base);
    require(base, 'fixture base');
    return extract(hex(base.public_key), hex(base.adaptor_point), hex(base.message), hex(base.wire), data);
  },
  message: (data, row) => {
    const base = row.base && rows.get(row.base);
    require(base, 'fixture base');
    return checkPre(hex(base.public_key), hex(base.adaptor_point), data, hex(base.wire));
  },
  extracted_witness: (data, row) => {
    const base = row.base && rows.get(row.base);
    require(base, 'fixture base');
    const { preScalar, sign } = readWire(hex(base.wire));
    return extractedWitness(readScalar(data, true), preScalar, sign, hex(base.adaptor_point));
  },
};
for (const row of suite.negative) {
  assert.throws(() => checks[row.check](row.value === undefined ? Buffer.alloc(0) : hex(row.value), row),
    (error: unknown) => error instanceof Error && error.message === row.error, row.id);
}
console.log(`Verified ${rows.size} positive and ${suite.negative.length} refusal fixtures`);

if (process.argv[3] !== undefined) {
  const boundaries = JSON.parse(readFileSync(process.argv[3], 'utf8')) as {
    schema: string; public_synthetic: boolean; adaptor_point: string; cases: NonceBoundary[];
  };
  assert.equal(boundaries.schema, 'zenon-ptlc-adaptor-nonce-boundaries-v1');
  assert.equal(boundaries.public_synthetic, true);
  const adaptor = fromCompressed(hex(boundaries.adaptor_point));
  for (const row of boundaries.cases) {
    const digest = hex(row.nonce_hash);
    if ('error' in row) {
      assert.throws(() => nonceFromHash(digest, adaptor),
        (error: unknown) => error instanceof Error && error.message === row.error, row.id);
    } else {
      const { k, adapted } = nonceFromHash(digest, adaptor);
      assert.equal(unsigned(k).toString('hex'), row.nonce_scalar, row.id);
      assert.equal(adapted.toString('hex'), row.adapted_nonce, row.id);
    }
  }
  console.log(`Verified ${boundaries.cases.length} nonce boundary fixtures`);
}
