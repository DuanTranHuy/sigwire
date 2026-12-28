//! Test keys, and signatures as wallets and agents make them.

use alloy_primitives::keccak256;
use k256::ecdsa::SigningKey;
use sigwire::{
	eip712::{cancel_digest, order_digest, CancelMessage, OrderMessage},
	ClobDomain,
};

/// A test wallet's key, the hash of its name. It holds nothing on any chain.
pub fn dev_key(name: &str) -> SigningKey {
	SigningKey::from_slice(keccak256(name).as_slice()).expect("a valid scalar")
}

/// The account of a key: the last 20 bytes of the hash of its public key.
pub fn address_of(key: &SigningKey) -> [u8; 20] {
	let point = key.verifying_key().to_encoded_point(false);
	let hash = keccak256(&point.as_bytes()[1..]);
	hash[12..].try_into().expect("20 bytes")
}

/// Signs a digest as wallets do: `r ++ s ++ v` with `v` in {27, 28}.
pub fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> [u8; 65] {
	let (signature, recovery) = key.sign_prehash_recoverable(digest).expect("signs");
	let mut sig = [0; 65];
	sig[..64].copy_from_slice(&signature.to_bytes());
	sig[64] = 27 + recovery.to_byte();
	sig
}

/// Signs `m` with `key` after setting `m.account` to the key's address. Returns the signature
/// and the message as signed.
pub fn signed_order(
	key: &SigningKey,
	domain: &ClobDomain,
	m: OrderMessage,
) -> ([u8; 65], OrderMessage) {
	let m = OrderMessage {
		account: address_of(key),
		..m
	};
	(sign_digest(key, &order_digest(domain, &m)), m)
}

/// Signs `m` with `key` after setting `m.account` to the key's address. Returns the signature
/// and the message as signed.
pub fn signed_cancel(
	key: &SigningKey,
	domain: &ClobDomain,
	m: CancelMessage,
) -> ([u8; 65], CancelMessage) {
	let m = CancelMessage {
		account: address_of(key),
		..m
	};
	(sign_digest(key, &cancel_digest(domain, &m)), m)
}

/// A deterministic P-256 agent key from a non-zero seed byte.
pub fn agent_signing_key(seed: u8) -> p256::ecdsa::SigningKey {
	let mut scalar = [0u8; 32];
	scalar[31] = seed;
	scalar[0] = 0x11;
	p256::ecdsa::SigningKey::from_bytes(&scalar.into()).expect("a valid scalar")
}

/// The 65-byte uncompressed SEC1 public key of an agent key.
pub fn agent_public_key(key: &p256::ecdsa::SigningKey) -> [u8; 65] {
	let point = key.verifying_key().to_encoded_point(false);
	point.as_bytes().try_into().expect("65 bytes uncompressed")
}

/// Signs an EIP-712 digest as WebCrypto does: ECDSA P-256 over `SHA-256(digest)`, `r || s`.
pub fn agent_sign(key: &p256::ecdsa::SigningKey, digest: &[u8; 32]) -> [u8; 64] {
	use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature};
	use sha2::Digest;
	let prehash = sha2::Sha256::digest(digest);
	let sig: Signature = key.sign_prehash(&prehash).expect("signs");
	sig.to_bytes().into()
}
