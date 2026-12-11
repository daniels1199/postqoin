use ed25519_dalek::{Signature as EdSignature, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Verifier as SlhVerifier};
use sha2::{Digest, Sha256};

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(&first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

pub fn derive_address(slh_pk: &[u8; 32]) -> [u8; 20] {
    let hash = Sha256::digest(slh_pk);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[..20]);
    addr
}

pub fn verify_slh_dsa(pk_bytes: &[u8; 32], message: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk) = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 7856], _> = sig_bytes.try_into() else {
        return false;
    };
    pk.verify(message, &sig_arr, &[])
}

pub fn verify_ed25519(pk_bytes: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(pk) = EdVerifyingKey::from_bytes(pk_bytes) else {
        return false;
    };
    let sig = EdSignature::from_bytes(sig_bytes);
    pk.verify(message, &sig).is_ok()
}
