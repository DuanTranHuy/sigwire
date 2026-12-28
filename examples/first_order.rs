//! Signs an order with a made-up wallet and prints the body to send.
//!
//! ```sh
//! cargo run --example first_order
//! ```

use k256::ecdsa::SigningKey;
use sigwire::{
	eip712::{order_digest, verify_order, OrderMessage},
	ClobDomain, Domain, PostOrderBody, SignatureHex,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
	// What `GET /v1/domain` answers.
	let domain: Domain = serde_json::from_str(
		r#"{
			"name": "Clob",
			"version": "1",
			"chainId": "42",
			"verifyingContract": "0x6D6f646c70792F636c6F625f0000000000000000"
		}"#,
	)?;
	let domain = ClobDomain {
		chain_id: domain.chain_id,
		verifying_contract: domain.verifying_contract.0,
	};

	// The wallet. Any secp256k1 signer will do; this one is a key made up for the example.
	let wallet = SigningKey::from_slice(&[7; 32])?;
	let point = wallet.verifying_key().to_encoded_point(false);
	let hash = alloy_primitives::keccak256(&point.as_bytes()[1..]);
	let account: [u8; 20] = hash[12..].try_into()?;

	let order = OrderMessage {
		account,
		market: 0,
		side: 0,       // buy
		order_type: 0, // limit
		tif: 0,        // good till cancelled
		price_ticks: 50,
		qty_lots: 10,
		nonce: 1_796_000_000_000_123,
		expiry: 1_796_000_060_000, // Unix milliseconds
	};

	// Sign the digest itself, with no further prefix or hash: `r ++ s ++ v`.
	let (signature, recovery) = wallet.sign_prehash_recoverable(&order_digest(&domain, &order))?;
	let mut bytes = [0; 65];
	bytes[..64].copy_from_slice(&signature.to_bytes());
	bytes[64] = 27 + recovery.to_byte();
	assert!(verify_order(&domain, &order, &bytes).is_ok());

	// The body of `POST /v1/orders`.
	let body = PostOrderBody {
		order: order.into(),
		signed: SignatureHex(bytes).into(),
	};
	println!("POST /v1/orders");
	println!("{}", serde_json::to_string_pretty(&body)?);
	Ok(())
}
