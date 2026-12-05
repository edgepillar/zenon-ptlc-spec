//! Offline vector consumer with the pinned schnorr_fun library.

use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use schnorr_fun::{
    Message, Schnorr, Signature,
    adaptor::{Adaptor, EncryptedSignature},
    fun::{G, Point, Scalar, g, marker::*, s},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

type Check<T> = Result<T, &'static str>;
type AdaptorPoint = Point<Normal, Public, NonZero>;

fn raw(bytes: &str) -> Check<Vec<u8>> {
    if bytes.len() % 2 != 0
        || !bytes
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("hex");
    }
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).map_err(|_| "hex"))
        .collect()
}

fn bytes<const N: usize>(value: &Value) -> Check<[u8; N]> {
    raw(value.as_str().ok_or("hex")?)?
        .try_into()
        .map_err(|_| "length")
}

fn tag(name: &str, pieces: &[&[u8]]) -> [u8; 32] {
    let prefix = Sha256::digest(name.as_bytes());
    let mut sha = Sha256::new();
    sha.update(prefix);
    sha.update(prefix);
    for piece in pieces {
        sha.update(piece);
    }
    sha.finalize().into()
}

fn point(data: &[u8]) -> Check<AdaptorPoint> {
    let data: [u8; 33] = data.try_into().map_err(|_| "length")?;
    if !matches!(data[0], 2 | 3) {
        return Err("prefix");
    }
    AdaptorPoint::from_bytes(data).ok_or("point")
}

fn nonzero(data: &[u8]) -> Check<Scalar<Secret, NonZero>> {
    Scalar::from_bytes(data.try_into().map_err(|_| "length")?).ok_or("scalar")
}

fn decode(wire: &[u8]) -> Check<EncryptedSignature> {
    if wire.len() != 65 {
        return Err("length");
    }
    let (r, needs_negation) = point(&wire[..33])?.into_point_with_even_y();
    Ok(EncryptedSignature {
        R: r,
        s_hat: nonzero(&wire[33..])?.public().mark_zero(),
        needs_negation,
    })
}

fn encode(pre: &EncryptedSignature) -> [u8; 65] {
    let mut wire = [0; 65];
    wire[0] = if pre.needs_negation { 3 } else { 2 };
    wire[1..33].copy_from_slice(&pre.R.to_xonly_bytes());
    wire[33..].copy_from_slice(&pre.s_hat.to_bytes());
    wire
}

fn convert_fields(fields: &Value) -> Check<[u8; 65]> {
    if fields.as_object().is_none_or(|object| {
        object.len() != 3 || !object.contains_key("r_x_hex") || !object.contains_key("s_hat_hex")
    }) {
        return Err("fields");
    }
    let flag = fields["needs_negation"].as_bool().ok_or("flag")?;
    let mut wire = [0; 65];
    wire[0] = if flag { 3 } else { 2 };
    wire[1..33].copy_from_slice(&bytes::<32>(&fields["r_x_hex"])?);
    wire[33..].copy_from_slice(&bytes::<32>(&fields["s_hat_hex"])?);
    decode(&wire)?;
    Ok(wire)
}

fn nonce_from_hash(
    digest: [u8; 32],
    adaptor: &AdaptorPoint,
) -> Check<(Scalar<Secret, NonZero>, AdaptorPoint)> {
    let k = Scalar::<Secret, Zero>::from_bytes_mod_order(digest)
        .non_zero()
        .ok_or("zero_nonce")?;
    let adapted = g!(k * G + adaptor)
        .non_zero()
        .ok_or("infinity")?
        .normalize()
        .public();
    Ok((k, adapted))
}

fn positive(row: &Value) -> Check<()> {
    let schnorr = Schnorr::<Sha256>::verify_only();
    let secret = nonzero(&bytes::<32>(&row["signing_scalar"])?)?;
    let witness = nonzero(&bytes::<32>(&row["adaptor_scalar"])?)?;
    let aux = bytes::<32>(&row["auxiliary"])?;
    let message = bytes::<32>(&row["message"])?;
    let (_, signing_odd) = g!(secret * G).into_point_with_even_y();
    assert_eq!(Some(signing_odd), row["signing_point_odd"].as_bool());
    let key = schnorr.new_keypair(secret);
    let (d, public) = key.as_tuple();
    let adaptor = schnorr.encryption_key_for(&witness);
    let pk = public.to_xonly_bytes();
    let t = adaptor.to_bytes();
    let mask = tag("BIP0340/aux", &[&aux]);
    let mut masked = d.to_bytes();
    for (a, b) in masked.iter_mut().zip(mask) {
        *a ^= b;
    }
    let digest = tag("Zenon/PTLC/v1/adaptor/nonce", &[&masked, &pk, &t, &message]);
    let (mut k, adapted) = nonce_from_hash(digest, &adaptor)?;
    assert_eq!(k.to_bytes(), bytes::<32>(&row["nonce_scalar"])?);
    let (r, needs_negation) = adapted.into_point_with_even_y();
    let e = Scalar::<Public, Zero>::from_bytes_mod_order(tag(
        "BIP0340/challenge",
        &[&r.to_xonly_bytes(), &pk, &message],
    ));
    k.conditional_negate(needs_negation);
    let preset = EncryptedSignature {
        R: r.public(),
        s_hat: s!(k + e * d).public(),
        needs_negation,
    };
    let wire = encode(&preset);
    assert_eq!(pk, bytes::<32>(&row["public_key"])?);
    assert_eq!(t, bytes::<33>(&row["adaptor_point"])?);
    assert_eq!(digest, bytes::<32>(&row["nonce_hash"])?);
    assert_eq!(wire, bytes::<65>(&row["wire"])?);
    assert_eq!(wire, convert_fields(&row["schnorr_fun"])?);
    let pre = decode(&wire)?;
    assert!(schnorr.verify_encrypted_signature(&public, &adaptor, Message::raw(&message), &pre));
    let signature = schnorr.decrypt_signature(witness, pre.clone());
    assert_eq!(
        signature.to_bytes(),
        bytes::<64>(&row["completed_signature"])?
    );
    assert!(schnorr.verify(&public, Message::raw(&message), &signature));
    let recovered = schnorr
        .recover_decryption_key(&adaptor, &pre, &signature)
        .ok_or("witness")?;
    assert_eq!(witness.to_bytes(), recovered.to_bytes());
    Ok(())
}

fn edwards_key(data: &[u8]) -> Check<()> {
    let encoded = CompressedEdwardsY(data.try_into().map_err(|_| "length")?);
    let point = encoded.decompress().ok_or("point")?;
    if point.compress() != encoded {
        return Err("point");
    }
    if point.is_identity() || !point.is_torsion_free() {
        return Err("key_order");
    }
    Ok(())
}

fn address(data: &[u8]) -> Check<()> {
    if data.len() != 20 {
        return Err("length");
    }
    if data[0] != 0 || data.iter().all(|b| *b == 0) {
        return Err("address_class");
    }
    Ok(())
}

fn reject_case(row: &Value, rows: &[Value], context: &Value) -> Check<()> {
    let data = raw(row["value"].as_str().unwrap_or(""))?;
    match row["check"].as_str() {
        Some("wire") => {
            decode(&data)?;
        }
        Some("adaptor") => {
            point(&data)?;
        }
        Some("witness") => {
            nonzero(&data)?;
        }
        Some("fields") => {
            convert_fields(&row["fields"])?;
        }
        Some("nom_user_address") => address(&data)?,
        Some("ed25519_key") => edwards_key(&data)?,
        Some("reclaim_entry") => {
            if data != bytes::<32>(&context["entry_id"])? {
                return Err("entry_mismatch");
            }
        }
        Some("extracted_witness") => {
            let base = rows
                .iter()
                .find(|v| v["id"] == row["base"])
                .expect("known fixture");
            let wire = bytes::<65>(&base["wire"])?;
            let pre = decode(&wire)?;
            let adaptor = point(&bytes::<33>(&base["adaptor_point"])?)?;
            let scalar: &[u8; 32] = data.as_slice().try_into().map_err(|_| "length")?;
            let mut encoded = [0; 64];
            encoded[..32].copy_from_slice(&wire[1..33]);
            encoded[32..].copy_from_slice(scalar);
            let signature = Signature::from_bytes(encoded).ok_or("scalar")?;
            Schnorr::<Sha256>::verify_only()
                .recover_decryption_key(&adaptor, &pre, &signature)
                .ok_or("witness")?;
        }
        Some("message" | "completion") => {
            let base = rows
                .iter()
                .find(|v| v["id"] == row["base"])
                .expect("known fixture");
            let wire = bytes::<65>(&base["wire"])?;
            let pre = decode(&wire)?;
            let schnorr = Schnorr::<Sha256>::verify_only();
            let pk = Point::<EvenY, Public, NonZero>::from_xonly_bytes(bytes(&base["public_key"])?)
                .ok_or("point")?;
            let adaptor = point(&bytes::<33>(&base["adaptor_point"])?)?;
            let is_completion = row["check"] == "completion";
            let m: [u8; 32] = if is_completion {
                bytes(&base["message"])?
            } else {
                data.as_slice().try_into().map_err(|_| "length")?
            };
            if !schnorr.verify_encrypted_signature(&pk, &adaptor, Message::raw(&m), &pre) {
                return Err("presignature");
            }
            if is_completion {
                let encoded: [u8; 64] = data.as_slice().try_into().map_err(|_| "length")?;
                if encoded[..32] != wire[1..33] {
                    return Err("nonce_mismatch");
                }
                let signature = Signature::from_bytes(encoded).ok_or("scalar")?;
                if !schnorr.verify(&pk, Message::raw(&m), &signature) {
                    return Err("signature");
                }
                schnorr
                    .recover_decryption_key(&adaptor, &pre, &signature)
                    .ok_or("witness")?;
            }
        }
        _ => panic!("unknown test case"),
    }
    Ok(())
}

pub fn check(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let suite: Value = serde_json::from_slice(data)?;
    assert_eq!(suite["schema"], "zenon-ptlc-adaptor-v1");
    assert_eq!(suite["public_synthetic"], true);
    let rows = suite["positive"].as_array().expect("positive rows");
    let mut coverage = BTreeSet::new();
    for row in rows {
        positive(row)?;
        coverage.insert((
            row["signing_point_odd"].as_bool().unwrap(),
            row["schnorr_fun"]["needs_negation"].as_bool().unwrap(),
        ));
    }
    assert_eq!(coverage.len(), 4);
    let find = |id: &str| {
        rows.iter()
            .find(|row| row["id"] == id)
            .expect("known fixture")
    };
    let even = find("adaptor-parity-even");
    let odd = find("adaptor-parity-odd");
    assert_eq!(
        &even["adaptor_point"].as_str().unwrap()[2..],
        &odd["adaptor_point"].as_str().unwrap()[2..]
    );
    assert_ne!(even["nonce_hash"], odd["nonce_hash"]);
    edwards_key(&bytes::<32>(&suite["ed25519_key"])?)?;
    address(&bytes::<20>(&suite["nom_user_address"])?)?;
    let context = &suite["reclaim_context"];
    let chain = context["chain_id"]
        .as_u64()
        .expect("chain ID")
        .to_be_bytes();
    let terms = bytes::<32>(&context["terms_digest"])?;
    for (name, expected) in [("entry_id", "digest"), ("other_entry_id", "other_digest")] {
        let digest = tag(
            "Zenon/PTLC/v1/reclaim-context",
            &[&chain, &bytes::<32>(&context[name])?, &terms],
        );
        assert_eq!(digest, bytes::<32>(&context[expected])?);
    }
    assert_ne!(context["digest"], context["other_digest"]);
    let negative = suite["negative"].as_array().expect("negative rows");
    for row in negative {
        assert_eq!(
            reject_case(row, rows, context).err(),
            row["error"].as_str(),
            "{}",
            row["id"]
        );
    }
    println!(
        "Verified {} positive and {} refusal fixtures",
        rows.len(),
        negative.len()
    );
    Ok(())
}

pub fn check_nonce_boundaries(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let suite: Value = serde_json::from_slice(data)?;
    assert_eq!(suite["schema"], "zenon-ptlc-adaptor-nonce-boundaries-v1");
    assert_eq!(suite["public_synthetic"], true);
    let adaptor = point(&bytes::<33>(&suite["adaptor_point"])?)?;
    let rows = suite["cases"].as_array().expect("nonce boundary rows");
    for row in rows {
        let result = nonce_from_hash(bytes::<32>(&row["nonce_hash"])?, &adaptor);
        if let Some(expected) = row["error"].as_str() {
            assert_eq!(result.err(), Some(expected), "{}", row["id"]);
        } else {
            let (k, adapted) = result?;
            assert_eq!(
                k.to_bytes(),
                bytes::<32>(&row["nonce_scalar"])?,
                "{}",
                row["id"]
            );
            assert_eq!(
                adapted.to_bytes(),
                bytes::<33>(&row["adapted_nonce"])?,
                "{}",
                row["id"]
            );
        }
    }
    println!("Verified {} nonce boundary fixtures", rows.len());
    Ok(())
}

#[test]
fn shared_v1_vectors() {
    check(include_bytes!("../../../vectors/v1.json")).expect("v1 vector conformance");
}

#[test]
fn shared_nonce_boundary_vectors() {
    check_nonce_boundaries(include_bytes!("../../../vectors/nonce_boundaries_v1.json"))
        .expect("nonce boundary conformance");
}

#[test]
fn rejects_edwards_torsion_and_noncanonical_encoding() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

    let torsion = EIGHT_TORSION[1];
    assert_eq!(edwards_key(torsion.compress().as_bytes()), Err("key_order"));
    let mixed = ED25519_BASEPOINT_POINT + torsion;
    assert_eq!(edwards_key(mixed.compress().as_bytes()), Err("key_order"));

    let mut signed_identity = [0; 32];
    signed_identity[0] = 1;
    signed_identity[31] = 0x80;
    assert_eq!(edwards_key(&signed_identity), Err("point"));
}

#[test]
fn rejects_invalid_completion_with_matched_nonce() {
    let suite: Value = serde_json::from_slice(include_bytes!("../../../vectors/v1.json")).unwrap();
    let rows = suite["positive"].as_array().unwrap();
    let mut signature = bytes::<64>(&rows[0]["completed_signature"]).unwrap();
    signature[63] ^= 1;
    let encoded: String = signature.iter().map(|byte| format!("{byte:02x}")).collect();
    let row = serde_json::json!({
        "check": "completion",
        "base": rows[0]["id"],
        "value": encoded,
    });
    assert_eq!(
        reject_case(&row, rows, &suite["reclaim_context"]),
        Err("signature")
    );
}
