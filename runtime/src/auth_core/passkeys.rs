//! WebAuthn / FIDO2 Passkey Verification (ES256 / EdDSA / RS256)
//!
//! Supports Apple Passkeys (iPhone Face ID / Touch ID, MacBook Touch ID, iCloud Keychain synced),
//! Android Passkeys, and hardware security keys using `ciborium` + `ring`.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ciborium::Value as CborValue;
use ring::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    pub kind: String,
    pub challenge: String,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedPasskeyRegistration {
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub aaguid: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedPasskeyAssertion {
    pub new_sign_count: u32,
    pub backup_state: bool,
}

pub fn decode_b64url(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|e| anyhow!("Invalid base64url payload: {}", e))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn verify_client_data(
    client_data_bytes: &[u8],
    expected_type: &str,
    expected_challenge_b64url: &str,
    rp_id: &str,
    allowed_origins: &[String],
) -> Result<()> {
    let cd: ClientDataJson = serde_json::from_slice(client_data_bytes)
        .map_err(|e| anyhow!("Invalid clientDataJSON: {}", e))?;
    if cd.kind != expected_type {
        return Err(anyhow!(
            "WebAuthn clientData.type mismatch: expected '{}', got '{}'",
            expected_type,
            cd.kind
        ));
    }
    if cd.challenge.trim_end_matches('=') != expected_challenge_b64url.trim_end_matches('=') {
        return Err(anyhow!("WebAuthn challenge mismatch"));
    }
    let origin_norm = cd.origin.trim().trim_end_matches('/');
    let ok = if !allowed_origins.is_empty() {
        allowed_origins
            .iter()
            .any(|o| o.trim().trim_end_matches('/').eq_ignore_ascii_case(origin_norm))
    } else {
        // Safe default when allowed_origins is unconfigured: require https://<rp_id>
        // (and permit http://localhost[:port] only when rp_id is "localhost").
        let expected_https = format!("https://{}", rp_id.trim());
        origin_norm.eq_ignore_ascii_case(&expected_https)
            || (rp_id.eq_ignore_ascii_case("localhost")
                && (origin_norm.eq_ignore_ascii_case("http://localhost")
                    || origin_norm.to_ascii_lowercase().starts_with("http://localhost:")))
    };
    if !ok {
        return Err(anyhow!("WebAuthn origin '{}' is not allowed", cd.origin));
    }
    Ok(())
}

/// Parses and verifies a WebAuthn registration response (`attestationObject` + `clientDataJSON`).
pub fn verify_registration(
    client_data_b64: &str,
    attestation_object_b64: &str,
    expected_challenge_b64: &str,
    rp_id: &str,
    allowed_origins: &[String],
    require_uv: bool,
) -> Result<VerifiedPasskeyRegistration> {
    let client_data_bytes = decode_b64url(client_data_b64)?;
    verify_client_data(
        &client_data_bytes,
        "webauthn.create",
        expected_challenge_b64,
        rp_id,
        allowed_origins,
    )?;

    let att_bytes = decode_b64url(attestation_object_b64)?;
    let att_cbor: CborValue = ciborium::from_reader(att_bytes.as_slice())
        .map_err(|e| anyhow!("Failed to decode CBOR attestationObject: {}", e))?;

    let auth_data = cbor_map_get_bytes(&att_cbor, "authData")
        .ok_or_else(|| anyhow!("attestationObject missing 'authData'"))?;

    if auth_data.len() < 37 {
        return Err(anyhow!("authenticatorData too short ({} bytes)", auth_data.len()));
    }

    let expected_rp_hash = sha256_bytes(rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash {
        return Err(anyhow!("WebAuthn rpIdHash mismatch for rp_id '{}'", rp_id));
    }

    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let be = (flags & 0x08) != 0;
    let bs = (flags & 0x10) != 0;
    let at = (flags & 0x40) != 0;

    if !up {
        return Err(anyhow!("WebAuthn User Present (UP) flag not set"));
    }
    if require_uv && !uv {
        return Err(anyhow!("WebAuthn User Verified (UV) flag required but not set"));
    }
    if !at {
        return Err(anyhow!("WebAuthn Attested Credential Data (AT) flag not set"));
    }

    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if auth_data.len() < 55 {
        return Err(anyhow!("authenticatorData missing attested credential header"));
    }

    let aaguid_bytes = &auth_data[37..53];
    let aaguid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        aaguid_bytes[0], aaguid_bytes[1], aaguid_bytes[2], aaguid_bytes[3],
        aaguid_bytes[4], aaguid_bytes[5], aaguid_bytes[6], aaguid_bytes[7],
        aaguid_bytes[8], aaguid_bytes[9], aaguid_bytes[10], aaguid_bytes[11],
        aaguid_bytes[12], aaguid_bytes[13], aaguid_bytes[14], aaguid_bytes[15],
    );

    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if auth_data.len() <= cred_end {
        return Err(anyhow!("authenticatorData truncated before COSE public key"));
    }

    let credential_id = auth_data[55..cred_end].to_vec();
    let cose_slice = &auth_data[cred_end..];
    // Validate COSE key parses cleanly as a supported algorithm (ES256, EdDSA, RS256)
    let mut cursor = std::io::Cursor::new(cose_slice);
    let cose_val: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|e| anyhow!("Invalid COSE public key CBOR: {}", e))?;
    let cose_len = cursor.position() as usize;
    let public_key_cose = cose_slice[..cose_len].to_vec();
    let _ = extract_cose_verifier(&cose_val)?;

    Ok(VerifiedPasskeyRegistration {
        credential_id,
        public_key_cose,
        sign_count,
        aaguid,
        backup_eligible: be,
        backup_state: bs,
    })
}

/// Verifies a WebAuthn authentication assertion (`authenticatorData` + `clientDataJSON` + `signature`).
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    client_data_b64: &str,
    authenticator_data_b64: &str,
    signature_b64: &str,
    public_key_cose: &[u8],
    stored_sign_count: u32,
    backup_eligible: bool,
    expected_challenge_b64: &str,
    rp_id: &str,
    allowed_origins: &[String],
    require_uv: bool,
) -> Result<VerifiedPasskeyAssertion> {
    let client_data_bytes = decode_b64url(client_data_b64)?;
    verify_client_data(
        &client_data_bytes,
        "webauthn.get",
        expected_challenge_b64,
        rp_id,
        allowed_origins,
    )?;

    let auth_data = decode_b64url(authenticator_data_b64)?;
    if auth_data.len() < 37 {
        return Err(anyhow!("authenticatorData too short"));
    }

    let expected_rp_hash = sha256_bytes(rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash {
        return Err(anyhow!("WebAuthn rpIdHash mismatch for rp_id '{}'", rp_id));
    }

    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let bs = (flags & 0x10) != 0;
    if !up {
        return Err(anyhow!("WebAuthn User Present (UP) flag not set"));
    }
    if require_uv && !uv {
        return Err(anyhow!("WebAuthn User Verified (UV) flag required"));
    }

    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Apple iCloud Keychain synced passkeys keep sign_count == 0 when backup_eligible == true.
    // For non-zero counters, enforce strict monotonic increment (clone detection).
    if (stored_sign_count > 0 || new_sign_count > 0) && new_sign_count <= stored_sign_count {
        if !(backup_eligible && new_sign_count == 0) {
            return Err(anyhow!(
                "WebAuthn sign_count regression detected (stored={}, got={})",
                stored_sign_count,
                new_sign_count
            ));
        }
    }

    let client_data_hash = sha256_bytes(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let signature = decode_b64url(signature_b64)?;
    let cose_val: CborValue = ciborium::from_reader(public_key_cose)
        .map_err(|e| anyhow!("Failed to decode stored COSE key: {}", e))?;

    let verifier = extract_cose_verifier(&cose_val)?;
    verifier.verify(&signed_data, &signature)?;

    Ok(VerifiedPasskeyAssertion {
        new_sign_count,
        backup_state: bs,
    })
}

enum CoseVerifier {
    Es256(Vec<u8>),
    Ed25519(Vec<u8>),
    Rs256(Vec<u8>),
}

impl CoseVerifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::Es256(uncompressed) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, uncompressed)
                    .verify(message, signature)
                    .map_err(|_| anyhow!("WebAuthn ES256 signature verification failed"))
            }
            Self::Ed25519(raw) => UnparsedPublicKey::new(&ED25519, raw)
                .verify(message, signature)
                .map_err(|_| anyhow!("WebAuthn Ed25519 signature verification failed")),
            Self::Rs256(der) => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der)
                .verify(message, signature)
                .map_err(|_| anyhow!("WebAuthn RS256 signature verification failed")),
        }
    }
}

fn extract_cose_verifier(cose: &CborValue) -> Result<CoseVerifier> {
    let kty = cbor_int_map_get_i64(cose, 1)
        .ok_or_else(|| anyhow!("COSE key missing kty (1)"))?;
    let alg = cbor_int_map_get_i64(cose, 3)
        .ok_or_else(|| anyhow!("COSE key missing alg (3)"))?;

    match (kty, alg) {
        // EC2 P-256 / ES256 (Apple Face ID / Touch ID / iCloud Keychain default)
        (2, -7) => {
            let crv = cbor_int_map_get_i64(cose, -1)
                .ok_or_else(|| anyhow!("COSE ES256 key missing crv (-1)"))?;
            if crv != 1 {
                return Err(anyhow!("COSE ES256 key must use P-256 curve (crv=1), got {}", crv));
            }
            let x = cbor_int_map_get_bytes(cose, -2)
                .ok_or_else(|| anyhow!("COSE ES256 key missing x (-2)"))?;
            let y = cbor_int_map_get_bytes(cose, -3)
                .ok_or_else(|| anyhow!("COSE ES256 key missing y (-3)"))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(anyhow!("COSE P-256 coordinates must be 32 bytes each"));
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            Ok(CoseVerifier::Es256(uncompressed))
        }
        // OKP Ed25519 / EdDSA
        (1, -8) => {
            let crv = cbor_int_map_get_i64(cose, -1)
                .ok_or_else(|| anyhow!("COSE Ed25519 key missing crv (-1)"))?;
            if crv != 6 {
                return Err(anyhow!("COSE EdDSA key must use Ed25519 curve (crv=6), got {}", crv));
            }
            let x = cbor_int_map_get_bytes(cose, -2)
                .ok_or_else(|| anyhow!("COSE Ed25519 key missing x (-2)"))?;
            Ok(CoseVerifier::Ed25519(x))
        }
        // RSA / RS256
        (3, -257) => {
            let n = cbor_int_map_get_bytes(cose, -1)
                .ok_or_else(|| anyhow!("COSE RSA key missing n (-1)"))?;
            let e = cbor_int_map_get_bytes(cose, -2)
                .ok_or_else(|| anyhow!("COSE RSA key missing e (-2)"))?;
            Ok(CoseVerifier::Rs256(rsa_pkcs1_der(&n, &e)))
        }
        _ => Err(anyhow!("Unsupported COSE key type/alg: kty={}, alg={}", kty, alg)),
    }
}

fn cbor_map_get_bytes(val: &CborValue, key: &str) -> Option<Vec<u8>> {
    let CborValue::Map(entries) = val else { return None; };
    for (k, v) in entries {
        if let CborValue::Text(s) = k {
            if s == key {
                if let CborValue::Bytes(b) = v {
                    return Some(b.clone());
                }
            }
        }
    }
    None
}

fn cbor_int_map_get_i64(val: &CborValue, target: i64) -> Option<i64> {
    let CborValue::Map(entries) = val else { return None; };
    for (k, v) in entries {
        if let CborValue::Integer(ki) = k {
            if i128::from(*ki) == target as i128 {
                if let CborValue::Integer(vi) = v {
                    return i64::try_from(i128::from(*vi)).ok();
                }
            }
        }
    }
    None
}

fn cbor_int_map_get_bytes(val: &CborValue, target: i64) -> Option<Vec<u8>> {
    let CborValue::Map(entries) = val else { return None; };
    for (k, v) in entries {
        if let CborValue::Integer(ki) = k {
            if i128::from(*ki) == target as i128 {
                if let CborValue::Bytes(b) = v {
                    return Some(b.clone());
                }
            }
        }
    }
    None
}

fn rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn enc_int(bytes: &[u8]) -> Vec<u8> {
        let mut s = bytes;
        while s.len() > 1 && s[0] == 0 { s = &s[1..]; }
        let pad = !s.is_empty() && (s[0] & 0x80) != 0;
        let len = s.len() + usize::from(pad);
        let mut out = vec![0x02];
        enc_len(&mut out, len);
        if pad { out.push(0x00); }
        out.extend_from_slice(s);
        out
    }
    fn enc_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 { out.push(len as u8); }
        else if len < 0x100 { out.push(0x81); out.push(len as u8); }
        else { out.push(0x82); out.push((len >> 8) as u8); out.push((len & 0xff) as u8); }
    }
    let ne = enc_int(n);
    let ee = enc_int(e);
    let mut seq = vec![0x30];
    enc_len(&mut seq, ne.len() + ee.len());
    seq.extend_from_slice(&ne);
    seq.extend_from_slice(&ee);
    seq
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn test_apple_es256_passkey_register_and_synced_assertion_roundtrip() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_bytes = key_pair.public_key().as_ref(); // 0x04 || x(32) || y(32)
        assert_eq!(pub_bytes.len(), 65);

        // Build COSE EC2 P-256 public key
        let cose_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),   // kty: EC2
            (CborValue::Integer(3.into()), CborValue::Integer((-7).into())), // alg: ES256
            (CborValue::Integer((-1).into()), CborValue::Integer(1.into())), // crv: P-256
            (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes[1..33].to_vec())),
            (CborValue::Integer((-3).into()), CborValue::Bytes(pub_bytes[33..65].to_vec())),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose_map, &mut cose_bytes).unwrap();

        let rp_id = "example.com";
        let origin = "https://example.com";
        let challenge = "test_challenge_12345";
        let cred_id = b"apple_passkey_cred_01";

        // Build authenticatorData with UP | UV | BE | BS | AT (flags = 0x5d) and sign_count = 0 (iCloud Keychain synced)
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_bytes(rp_id.as_bytes()));
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10 | 0x40);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // aaguid
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_bytes);

        let att_obj = CborValue::Map(vec![
            (CborValue::Text("fmt".to_string()), CborValue::Text("none".to_string())),
            (CborValue::Text("authData".to_string()), CborValue::Bytes(auth_data)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();

        let reg_cd = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin
        })
        .to_string();

        let reg = verify_registration(
            &URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
            &URL_SAFE_NO_PAD.encode(&att_bytes),
            challenge,
            rp_id,
            &[origin.to_string()],
            true,
        )
        .expect("ES256 registration should succeed");
        assert_eq!(reg.credential_id, cred_id);
        assert!(reg.backup_eligible);

        // Now verify a login assertion (sign_count = 0, synced Apple passkey)
        let login_challenge = "login_challenge_999";
        let login_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": login_challenge,
            "origin": origin
        })
        .to_string();
        let mut login_auth_data = Vec::new();
        login_auth_data.extend_from_slice(&sha256_bytes(rp_id.as_bytes()));
        login_auth_data.push(0x01 | 0x04 | 0x08 | 0x10);
        login_auth_data.extend_from_slice(&0u32.to_be_bytes());

        let mut signed = login_auth_data.clone();
        signed.extend_from_slice(&sha256_bytes(login_cd.as_bytes()));
        let sig = key_pair.sign(&rng, &signed).unwrap();

        let assertion = verify_assertion(
            &URL_SAFE_NO_PAD.encode(login_cd.as_bytes()),
            &URL_SAFE_NO_PAD.encode(&login_auth_data),
            &URL_SAFE_NO_PAD.encode(sig.as_ref()),
            &reg.public_key_cose,
            0,
            reg.backup_eligible,
            login_challenge,
            rp_id,
            &[origin.to_string()],
            true,
        )
        .expect("ES256 assertion should succeed");
        assert_eq!(assertion.new_sign_count, 0);

        // Origin mismatch must fail
        let bad_origin = verify_assertion(
            &URL_SAFE_NO_PAD.encode(login_cd.as_bytes()),
            &URL_SAFE_NO_PAD.encode(&login_auth_data),
            &URL_SAFE_NO_PAD.encode(sig.as_ref()),
            &reg.public_key_cose,
            0,
            reg.backup_eligible,
            login_challenge,
            rp_id,
            &["https://evil.example.com".to_string()],
            true,
        );
        assert!(bad_origin.is_err());
    }
}
