use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use p256::PublicKey as P256PublicKey;
use p256::ecdsa::signature::Verifier as EcdsaVerifier;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::jcs::{canonicalize_jcs, canonicalize_value, sha256_hex, verify_jcs_canonical_bytes};
use crate::types::{DenialCode, JwsAlg, KernelError, SignerKey, TrustBundle};

#[derive(Debug, Clone)]
pub struct VerifiedJws<T> {
    pub kid: String,
    pub alg: JwsAlg,
    pub typ: String,
    pub payload_bytes: Vec<u8>,
    pub payload_sha256: String,
    pub claims: T,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    typ: String,
    alg: JwsAlg,
    kid: String,
}

pub fn generate_keypair(alg: JwsAlg) -> Result<(String, String), KernelError> {
    match alg {
        JwsAlg::EdDSA => {
            let signing_key = EdSigningKey::try_generate().map_err(|e| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, e.to_string())
            })?;
            let pem = signing_key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, e.to_string())
            })?;
            let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
            let jwk = json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
            });
            Ok((pem.to_string(), jwk.to_string()))
        }
        JwsAlg::ES256 => {
            let signing_key = P256SigningKey::try_generate().map_err(|e| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, e.to_string())
            })?;
            let pem = signing_key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, e.to_string())
            })?;
            let point = signing_key.verifying_key().to_sec1_point(false);
            let x_bytes = point.x().ok_or_else(|| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, "missing ES256 x")
            })?;
            let y_bytes = point.y().ok_or_else(|| {
                KernelError::new(DenialCode::ManifestSignatureInvalid, "missing ES256 y")
            })?;
            let jwk = json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(&x_bytes[..]),
                "y": URL_SAFE_NO_PAD.encode(&y_bytes[..]),
            });
            Ok((pem.to_string(), jwk.to_string()))
        }
    }
}

pub fn canonical_jws_header_b64(typ: &str, kid: &str, alg: JwsAlg) -> Result<String, KernelError> {
    let header_val = json!({
        "alg": alg.as_str(),
        "kid": kid,
        "typ": typ,
    });
    let header_bytes = canonicalize_value(&header_val)?;
    Ok(URL_SAFE_NO_PAD.encode(header_bytes))
}

pub fn sign_jws_jcs(
    typ: &str,
    kid: &str,
    alg: JwsAlg,
    private_pkcs8_pem: &str,
    payload_json: &str,
) -> Result<String, KernelError> {
    let header_b64 = canonical_jws_header_b64(typ, kid, alg)?;
    let payload_bytes = canonicalize_jcs(payload_json)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let sig_bytes: [u8; 64] = match alg {
        JwsAlg::EdDSA => {
            let signing_key = EdSigningKey::from_pkcs8_pem(private_pkcs8_pem).map_err(|e| {
                KernelError::new(
                    DenialCode::ManifestSignatureInvalid,
                    format!("invalid Ed25519 PKCS#8 PEM: {e}"),
                )
            })?;
            signing_key.sign(signing_input.as_bytes()).to_bytes()
        }
        JwsAlg::ES256 => {
            let signing_key = P256SigningKey::from_pkcs8_pem(private_pkcs8_pem).map_err(|e| {
                KernelError::new(
                    DenialCode::ManifestSignatureInvalid,
                    format!("invalid P-256 PKCS#8 PEM: {e}"),
                )
            })?;
            let sig: P256Signature = signing_key.sign(signing_input.as_bytes());
            sig.to_bytes().into()
        }
    };

    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    Ok(format!("{signing_input}.{sig_b64}"))
}

enum ParsedVerifyingKey {
    Ed25519(EdVerifyingKey),
    Es256(P256VerifyingKey),
}

fn parse_verifying_key(
    alg: JwsAlg,
    jwk: &serde_json::Value,
    failure_code: DenialCode,
) -> Result<ParsedVerifyingKey, KernelError> {
    let obj = jwk
        .as_object()
        .ok_or_else(|| KernelError::new(failure_code, "JWK must be a JSON object"))?;
    if obj.contains_key("d") {
        return Err(KernelError::new(
            failure_code,
            "JWK must not contain private key parameter 'd'",
        ));
    }

    match alg {
        JwsAlg::EdDSA => {
            if obj.get("kty").and_then(|v| v.as_str()) != Some("OKP")
                || obj.get("crv").and_then(|v| v.as_str()) != Some("Ed25519")
            {
                return Err(KernelError::new(
                    failure_code,
                    "EdDSA JWK must specify kty='OKP' and crv='Ed25519'",
                ));
            }
            let x_str = obj
                .get("x")
                .and_then(|v| v.as_str())
                .ok_or_else(|| KernelError::new(failure_code, "EdDSA JWK missing 'x'"))?;
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x_str.as_bytes())
                .map_err(|e| KernelError::new(failure_code, format!("invalid JWK x: {e}")))?;
            let arr: [u8; 32] = x_bytes
                .try_into()
                .map_err(|_| KernelError::new(failure_code, "EdDSA JWK 'x' must be 32 bytes"))?;
            let vk = EdVerifyingKey::from_bytes(&arr)
                .map_err(|e| KernelError::new(failure_code, format!("invalid Ed25519 key: {e}")))?;
            Ok(ParsedVerifyingKey::Ed25519(vk))
        }
        JwsAlg::ES256 => {
            if obj.get("kty").and_then(|v| v.as_str()) != Some("EC")
                || obj.get("crv").and_then(|v| v.as_str()) != Some("P-256")
            {
                return Err(KernelError::new(
                    failure_code,
                    "ES256 JWK must specify kty='EC' and crv='P-256'",
                ));
            }
            let x_str = obj
                .get("x")
                .and_then(|v| v.as_str())
                .ok_or_else(|| KernelError::new(failure_code, "ES256 JWK missing 'x'"))?;
            let y_str = obj
                .get("y")
                .and_then(|v| v.as_str())
                .ok_or_else(|| KernelError::new(failure_code, "ES256 JWK missing 'y'"))?;
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x_str.as_bytes())
                .map_err(|e| KernelError::new(failure_code, format!("invalid JWK x: {e}")))?;
            let y_bytes = URL_SAFE_NO_PAD
                .decode(y_str.as_bytes())
                .map_err(|e| KernelError::new(failure_code, format!("invalid JWK y: {e}")))?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return Err(KernelError::new(
                    failure_code,
                    "ES256 JWK 'x' and 'y' must each be 32 bytes",
                ));
            }
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(&x_bytes);
            sec1[33..65].copy_from_slice(&y_bytes);
            let pub_key = P256PublicKey::from_sec1_bytes(&sec1)
                .map_err(|_| KernelError::new(failure_code, "invalid P-256 public key point"))?;
            Ok(ParsedVerifyingKey::Es256(P256VerifyingKey::from(&pub_key)))
        }
    }
}

pub fn validate_public_jwk(
    alg: JwsAlg,
    jwk: &serde_json::Value,
    failure_code: DenialCode,
) -> Result<(), KernelError> {
    parse_verifying_key(alg, jwk, failure_code).map(|_| ())
}

pub fn validate_trust_bundle(bundle: &TrustBundle) -> Result<(), KernelError> {
    if bundle.schema_version != "2.0" {
        return Err(KernelError::new(
            DenialCode::ManifestSignatureInvalid,
            "TrustBundle schema_version must be '2.0'",
        ));
    }

    let mut seen_kids: BTreeSet<&str> = BTreeSet::new();
    let role_lists = [
        (&bundle.manifest_signers, false),
        (&bundle.policy_signers, false),
        (&bundle.approval_signers, false),
        (&bundle.ledger_verifiers, true),
    ];

    for (keys, requires_issuer_id) in role_lists {
        for key in keys {
            if key.kid.is_empty() || !seen_kids.insert(key.kid.as_str()) {
                return Err(KernelError::new(
                    DenialCode::ManifestSignatureInvalid,
                    format!("duplicate or empty kid in TrustBundle: {}", key.kid),
                ));
            }
            if requires_issuer_id && key.issuer_id.as_deref().is_none_or(str::is_empty) {
                return Err(KernelError::new(
                    DenialCode::ManifestSignatureInvalid,
                    format!("ledger_verifiers key {} must define issuer_id", key.kid),
                ));
            }
            validate_public_jwk(key.alg, &key.jwk, DenialCode::ManifestSignatureInvalid)?;
        }
    }
    Ok(())
}

pub fn verify_jws_jcs<'a, T: DeserializeOwned>(
    jws_compact: &str,
    expected_typ: &str,
    keys: &'a [SignerKey],
    failure_code: DenialCode,
) -> Result<(VerifiedJws<T>, &'a SignerKey), KernelError> {
    let mut parts = jws_compact.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| KernelError::new(failure_code, "missing JWS header segment"))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| KernelError::new(failure_code, "missing JWS payload segment"))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| KernelError::new(failure_code, "missing JWS signature segment"))?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(KernelError::new(
            failure_code,
            "malformed compact RFC 7515 JWS",
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|e| KernelError::new(failure_code, format!("invalid JWS header b64url: {e}")))?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| KernelError::new(failure_code, format!("invalid JWS header JSON: {e}")))?;

    if header.typ != expected_typ {
        return Err(KernelError::new(
            failure_code,
            format!("unexpected JWS typ '{}'", header.typ),
        ));
    }

    let matched_key = keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or_else(|| KernelError::new(failure_code, format!("unknown kid '{}'", header.kid)))?;
    if matched_key.alg != header.alg {
        return Err(KernelError::new(
            failure_code,
            "JWS header alg does not match trusted SignerKey alg",
        ));
    }

    let verifying_key = parse_verifying_key(matched_key.alg, &matched_key.jwk, failure_code)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|e| KernelError::new(failure_code, format!("invalid signature b64url: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    match verifying_key {
        ParsedVerifyingKey::Ed25519(vk) => {
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| KernelError::new(failure_code, "EdDSA signature must be 64 bytes"))?;
            let sig = EdSignature::from_bytes(&sig_arr);
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .map_err(|e| KernelError::new(failure_code, format!("EdDSA verify failed: {e}")))?;
        }
        ParsedVerifyingKey::Es256(vk) => {
            if sig_bytes.len() != 64 {
                return Err(KernelError::new(
                    failure_code,
                    "ES256 signature must be 64-byte IEEE P1363",
                ));
            }
            let sig = P256Signature::from_slice(&sig_bytes).map_err(|e| {
                KernelError::new(failure_code, format!("invalid ES256 signature: {e}"))
            })?;
            vk.verify(signing_input.as_bytes(), &sig)
                .map_err(|e| KernelError::new(failure_code, format!("ES256 verify failed: {e}")))?;
        }
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|e| KernelError::new(failure_code, format!("invalid payload b64url: {e}")))?;
    let payload_value = verify_jcs_canonical_bytes(&payload_bytes)?;
    let payload_sha256 = sha256_hex(&payload_bytes);
    let claims: T = serde_json::from_value(payload_value)
        .map_err(|e| KernelError::new(failure_code, format!("invalid JWS payload schema: {e}")))?;

    Ok((
        VerifiedJws {
            kid: header.kid,
            alg: header.alg,
            typ: header.typ,
            payload_bytes,
            payload_sha256,
            claims,
        },
        matched_key,
    ))
}
