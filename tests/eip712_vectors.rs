//! The EIP-712 verifier against the golden vectors (`tests/fixtures/eip712.json`), which the
//! TypeScript client signs with.

mod common;

use alloy_primitives::{keccak256, U256};
use andvari::{ApproveAgent, RevokeAgent};
use clob_engine_core::{
	AccountId, Amend, CancelAll, CancelOrder, CancelTarget, OrderKind, PlaceOrder, Side, Signer,
	TimeInForce,
};
use common::{
	sign::{address_of, dev_key, sign_digest, signed_cancel, signed_order},
	vectors::{
		amend_message, approve_agent_message, bytes, cancel_all_message, cancel_message, digest_of,
		domain, fixture, kind, order_message, revoke_agent_message, stop_message, template_order,
		vector, vectors, Kind,
	},
};
use serde_json::Value;
use sigwire::{
	eip712::{
		agent_id, cancel_digest, order_digest, parse_signature, recover_signer, verify_amend,
		verify_approve_agent, verify_cancel, verify_cancel_all, verify_order, verify_revoke_agent,
		verify_stop, Auth, CancelAllMessage, CancelMessage, OrderMessage, SigError, AMEND_TYPE,
		APPROVE_AGENT_TYPE, CANCEL_ALL_TYPE, CANCEL_TYPE, ORDER_TYPE, REVOKE_AGENT_TYPE,
		STOP_ORDER_TYPE,
	},
	ClobDomain,
};

/// The secp256k1 group order.
const SECP256K1_N: [u8; 32] =
	hex_literal::hex!("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

/// Whether the vector's message verifies with `sig`, by its kind.
fn verifies(d: &ClobDomain, v: &Value, sig: &[u8; 65]) -> Result<(), SigError> {
	match kind(v) {
		Kind::Order => verify_order(d, &order_message(&v["message"]), sig).map(|_| ()),
		Kind::Cancel => verify_cancel(d, &cancel_message(&v["message"]), sig).map(|_| ()),
		Kind::CancelAll => {
			verify_cancel_all(d, &cancel_all_message(&v["message"]), sig).map(|_| ())
		}
		Kind::ApproveAgent => {
			verify_approve_agent(d, &approve_agent_message(&v["message"]), sig).map(|_| ())
		}
		Kind::RevokeAgent => {
			verify_revoke_agent(d, &revoke_agent_message(&v["message"]), &Auth::Wallet(*sig))
				.map(|_| ())
		}
		Kind::Amend => {
			verify_amend(d, &amend_message(&v["message"]), &Auth::Wallet(*sig)).map(|_| ())
		}
		Kind::StopOrder => {
			verify_stop(d, &stop_message(&v["message"]), &Auth::Wallet(*sig)).map(|_| ())
		}
	}
}

fn word_u64(x: u64) -> [u8; 32] {
	U256::from(x).to_be_bytes()
}

fn word_address(a: &[u8; 20]) -> [u8; 32] {
	let mut out = [0u8; 32];
	out[12..].copy_from_slice(a);
	out
}

/// EIP-712 by hand from the type strings, independent of `sol!`.
fn manual_digest(d: &ClobDomain, v: &Value) -> [u8; 32] {
	let domain_type =
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
	let separator = keccak256(
		[
			keccak256(domain_type).0,
			keccak256("Clob").0,
			keccak256("1").0,
			word_u64(d.chain_id),
			word_address(&d.verifying_contract),
		]
		.concat(),
	);
	let words: Vec<[u8; 32]> = match kind(v) {
		Kind::Order => {
			let m = order_message(&v["message"]);
			vec![
				keccak256(ORDER_TYPE).0,
				word_address(&m.account),
				word_u64(m.market.into()),
				word_u64(m.side.into()),
				word_u64(m.order_type.into()),
				word_u64(m.tif.into()),
				word_u64(m.price_ticks),
				word_u64(m.qty_lots),
				word_u64(m.nonce),
				word_u64(m.expiry),
			]
		}
		Kind::Cancel => {
			let m = cancel_message(&v["message"]);
			vec![
				keccak256(CANCEL_TYPE).0,
				word_address(&m.account),
				word_u64(m.market.into()),
				word_u64(m.nonce),
			]
		}
		Kind::CancelAll => {
			let m = cancel_all_message(&v["message"]);
			vec![
				keccak256(CANCEL_ALL_TYPE).0,
				word_address(&m.account),
				word_u64(m.market.into()),
				word_u64(m.nonce),
			]
		}
		// `bytes` members encode as the keccak of their contents.
		Kind::ApproveAgent => {
			let m = approve_agent_message(&v["message"]);
			vec![
				keccak256(APPROVE_AGENT_TYPE).0,
				word_address(&m.account),
				word_u64(m.key_type.into()),
				keccak256(m.agent_key).0,
				word_u64(m.expiry),
				word_u64(m.nonce),
			]
		}
		Kind::RevokeAgent => {
			let m = revoke_agent_message(&v["message"]);
			vec![
				keccak256(REVOKE_AGENT_TYPE).0,
				word_address(&m.account),
				keccak256(m.agent_key).0,
				word_u64(m.nonce),
			]
		}
		Kind::Amend => {
			let m = amend_message(&v["message"]);
			vec![
				keccak256(AMEND_TYPE).0,
				word_address(&m.account),
				word_u64(m.market.into()),
				word_u64(m.order_nonce),
				word_u64(m.price_ticks),
				word_u64(m.qty_lots),
				word_u64(m.nonce),
				word_u64(m.expiry),
			]
		}
		Kind::StopOrder => {
			let m = stop_message(&v["message"]);
			vec![
				keccak256(STOP_ORDER_TYPE).0,
				word_address(&m.account),
				word_u64(m.market.into()),
				word_u64(m.side.into()),
				word_u64(m.order_type.into()),
				word_u64(m.trigger_ticks),
				word_u64(m.price_ticks),
				word_u64(m.qty_lots),
				word_u64(m.nonce),
				word_u64(m.expiry),
			]
		}
	};
	let struct_hash = keccak256(words.concat());
	keccak256([&[0x19u8, 0x01][..], &separator.0, &struct_hash.0].concat()).0
}

fn with_v(sig: &[u8; 65], v: u8) -> [u8; 65] {
	let mut out = *sig;
	out[64] = v;
	out
}

#[test]
fn type_strings_are_pinned() {
	assert_eq!(
		ORDER_TYPE,
		"Order(address account,uint32 market,uint8 side,uint8 orderType,uint8 tif,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)"
	);
	assert_eq!(
		CANCEL_TYPE,
		"Cancel(address account,uint32 market,uint64 nonce)"
	);
	assert_eq!(
		CANCEL_ALL_TYPE,
		"CancelAll(address account,uint32 market,uint64 nonce)"
	);
	assert_eq!(
		APPROVE_AGENT_TYPE,
		"ApproveAgent(address account,uint8 keyType,bytes agentKey,uint64 expiry,uint64 nonce)"
	);
	assert_eq!(
		REVOKE_AGENT_TYPE,
		"RevokeAgent(address account,bytes agentKey,uint64 nonce)"
	);
	assert_eq!(
		AMEND_TYPE,
		"Amend(address account,uint32 market,uint64 orderNonce,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)"
	);
	// `cast keccak` of the string, which the TypeScript client pins too.
	assert_eq!(
		keccak256(AMEND_TYPE).0,
		hex_literal::hex!("dd90adfbc53b2050ae2551cfafdd30ad3917b7b4ad9fb0be2e1861a7f820b2e1")
	);
	assert_eq!(
		STOP_ORDER_TYPE,
		"StopOrder(address account,uint32 market,uint8 side,uint8 orderType,uint64 triggerTicks,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)"
	);
	assert_eq!(
		keccak256(STOP_ORDER_TYPE).0,
		hex_literal::hex!("28d70f28be9b64135ea0d2f6a3251eecad2364e2ad5dde25a8c963054557e44a")
	);
	// The typehash the TypeScript client pins independently.
	assert_eq!(
		keccak256(CANCEL_ALL_TYPE).0,
		hex_literal::hex!("cd7940a90c270089b101d54851060c022b5f2e0393fae82ec617e43dc2515cf5")
	);
	let f = fixture();
	let d = domain(&f);
	for v in vectors(&f) {
		assert_eq!(
			manual_digest(&d, v),
			bytes::<32>(&v["digest"]),
			"{}",
			v["name"]
		);
	}
}

#[test]
fn every_vector_digest_matches() {
	let f = fixture();
	let d = domain(&f);
	assert_eq!(vectors(&f).len(), 15);
	let count = |k: Kind| vectors(&f).iter().filter(|v| kind(v) == k).count();
	assert_eq!(count(Kind::CancelAll), 2);
	assert_eq!(count(Kind::ApproveAgent), 2);
	assert_eq!(count(Kind::RevokeAgent), 1);
	assert_eq!(count(Kind::Amend), 2);
	assert_eq!(count(Kind::StopOrder), 3);
	for v in vectors(&f) {
		assert_eq!(digest_of(&d, v), bytes::<32>(&v["digest"]), "{}", v["name"]);
	}
}

#[test]
fn valid_vectors_recover_their_account() {
	let f = fixture();
	let d = domain(&f);
	let mut checked = 0;
	for v in vectors(&f).iter().filter(|v| v["expect"] == "valid") {
		let sig: [u8; 65] = bytes(&v["signature"]);
		let recovered: [u8; 20] = bytes(&v["recovered"]);
		assert_eq!(
			recover_signer(&digest_of(&d, v), &sig),
			Ok(recovered),
			"{}",
			v["name"]
		);
		match kind(v) {
			Kind::Order => {
				let m = order_message(&v["message"]);
				assert_eq!(m.account, recovered);
				let placed = verify_order(&d, &m, &sig).expect("valid order");
				assert_eq!(placed.account, AccountId(m.account));
				assert_eq!(placed.market, m.market);
				assert_eq!(placed.price_ticks, m.price_ticks);
				assert_eq!(placed.qty_lots, m.qty_lots);
				assert_eq!(placed.nonce, m.nonce);
				assert_eq!(placed.expiry, m.expiry);
			}
			Kind::Cancel => {
				let m = cancel_message(&v["message"]);
				assert_eq!(m.account, recovered);
				verify_cancel(&d, &m, &sig).expect("valid cancel");
			}
			Kind::CancelAll => {
				let m = cancel_all_message(&v["message"]);
				assert_eq!(m.account, recovered);
				verify_cancel_all(&d, &m, &sig).expect("valid cancel-all");
			}
			Kind::ApproveAgent => {
				let m = approve_agent_message(&v["message"]);
				assert_eq!(m.account, recovered);
				assert_eq!(
					verify_approve_agent(&d, &m, &sig),
					Ok(ApproveAgent {
						account: AccountId(m.account),
						key_type: 1,
						agent_id: agent_id(&m.agent_key),
						expiry: m.expiry,
						nonce: m.nonce,
						agent_key: m.agent_key,
					})
				);
			}
			Kind::RevokeAgent => {
				let m = revoke_agent_message(&v["message"]);
				assert_eq!(m.account, recovered);
				assert_eq!(
					verify_revoke_agent(&d, &m, &Auth::Wallet(sig)),
					Ok(RevokeAgent {
						account: AccountId(m.account),
						agent_id: agent_id(&m.agent_key),
						nonce: m.nonce,
						signer: Signer::Account,
					})
				);
			}
			Kind::Amend => {
				let m = amend_message(&v["message"]);
				assert_eq!(m.account, recovered);
				assert_eq!(
					verify_amend(&d, &m, &Auth::Wallet(sig)),
					Ok(Amend {
						account: AccountId(m.account),
						market: m.market,
						order_nonce: m.order_nonce,
						price_ticks: m.price_ticks,
						qty_lots: m.qty_lots,
						nonce: m.nonce,
						expiry: m.expiry,
						signer: Signer::Account,
					})
				);
			}
			Kind::StopOrder => {
				let m = stop_message(&v["message"]);
				assert_eq!(m.account, recovered);
				let placed = verify_stop(&d, &m, &Auth::Wallet(sig)).expect("the stop verifies");
				assert_eq!(placed.account, AccountId(m.account));
				assert_eq!(placed.signer, Signer::Account);
			}
		}
		checked += 1;
	}
	assert_eq!(checked, 14);

	let buy = vector(&f, "limitBuyGtc");
	assert_eq!(
		verify_order(
			&d,
			&order_message(&buy["message"]),
			&bytes(&buy["signature"])
		),
		Ok(PlaceOrder {
			account: AccountId(bytes(&buy["recovered"])),
			market: 0,
			side: Side::Buy,
			kind: OrderKind::Limit,
			tif: TimeInForce::Gtc,
			price_ticks: 50,
			qty_lots: 10,
			nonce: 1_796_000_000_000_123,
			expiry: 1_796_000_060_000,
			signer: Signer::Account,
		})
	);
	let sell = vector(&f, "marketTabSellIoc");
	let placed = verify_order(
		&d,
		&order_message(&sell["message"]),
		&bytes(&sell["signature"]),
	)
	.expect("valid sell");
	assert_eq!(
		(placed.side, placed.kind, placed.tif),
		(Side::Sell, OrderKind::Limit, TimeInForce::Ioc)
	);

	let max = vector(&f, "millisecondExpiryAndU64Max");
	assert_eq!(
		verify_order(
			&d,
			&order_message(&max["message"]),
			&bytes(&max["signature"])
		),
		Ok(PlaceOrder {
			account: AccountId(bytes(&max["recovered"])),
			market: u32::MAX,
			side: Side::Buy,
			kind: OrderKind::Limit,
			tif: TimeInForce::PostOnly,
			price_ticks: u64::MAX,
			qty_lots: 1,
			nonce: u64::MAX,
			expiry: 1_796_000_060_123,
			signer: Signer::Account,
		})
	);
}

#[test]
fn signer_mismatch_vector_fails_with_recovered() {
	let f = fixture();
	let d = domain(&f);
	let v = vector(&f, "signerMismatch");
	assert_eq!(v["expect"], "InvalidSignature");
	let m = order_message(&v["message"]);
	let recovered: [u8; 20] = bytes(&v["recovered"]);
	assert_ne!(m.account, recovered);
	assert_eq!(
		verify_order(&d, &m, &bytes(&v["signature"])),
		Err(SigError::Mismatch { recovered })
	);
}

#[test]
fn v_values_0_1_27_28_accepted_others_malformed() {
	let f = fixture();
	let d = domain(&f);
	for v in vectors(&f).iter().filter(|v| v["expect"] == "valid") {
		let sig: [u8; 65] = bytes(&v["signature"]);
		let digest = digest_of(&d, v);
		let recovered: [u8; 20] = bytes(&v["recovered"]);
		assert!(matches!(sig[64], 27 | 28), "{}", v["name"]);
		let parity = sig[64] - 27;
		for good in [parity, parity + 27] {
			assert_eq!(
				recover_signer(&digest, &with_v(&sig, good)),
				Ok(recovered),
				"{good}"
			);
		}
		// The other parity is well formed and recovers a different key.
		for other in [1 - parity, 28 - parity] {
			let got = recover_signer(&digest, &with_v(&sig, other)).expect("well formed");
			assert_ne!(got, recovered, "{other}");
		}
		for bad in [2u8, 26, 29, 35, 36, 37, 38, 255] {
			assert_eq!(
				recover_signer(&digest, &with_v(&sig, bad)),
				Err(SigError::Malformed),
				"{bad}"
			);
			assert_eq!(
				verifies(&d, v, &with_v(&sig, bad)),
				Err(SigError::Malformed),
				"{}",
				v["name"]
			);
		}
	}
}

#[test]
fn high_s_is_accepted_and_same_signer() {
	let f = fixture();
	let d = domain(&f);
	let n = U256::from_be_bytes(SECP256K1_N);
	let half = n >> 1;
	for v in vectors(&f).iter().filter(|v| v["expect"] == "valid") {
		let sig: [u8; 65] = bytes(&v["signature"]);
		let s = U256::from_be_slice(&sig[32..64]);
		assert!(s <= half, "{} is low-s", v["name"]);
		let high = n - s;
		assert!(high > half);
		let mut flipped = sig;
		flipped[32..64].copy_from_slice(&high.to_be_bytes::<32>());
		flipped[64] = if sig[64] == 27 { 28 } else { 27 };
		let recovered: [u8; 20] = bytes(&v["recovered"]);
		assert_eq!(
			recover_signer(&digest_of(&d, v), &flipped),
			Ok(recovered),
			"{}",
			v["name"]
		);
		assert_eq!(verifies(&d, v, &flipped), Ok(()), "{}", v["name"]);
		if kind(v) == Kind::Order {
			let m = order_message(&v["message"]);
			assert_eq!(
				verify_order(&d, &m, &flipped),
				verify_order(&d, &m, &sig),
				"{}",
				v["name"]
			);
		}
	}
}

#[test]
fn short_or_long_signature_is_malformed() {
	let f = fixture();
	let v = vector(&f, "limitBuyGtc");
	let sig: [u8; 65] = bytes(&v["signature"]);
	assert_eq!(parse_signature(&sig), Ok(sig));
	assert_eq!(parse_signature(&sig[..64]), Err(SigError::Malformed));
	assert_eq!(parse_signature(&[]), Err(SigError::Malformed));
	let long = [&sig[..], &[0u8]].concat();
	assert_eq!(parse_signature(&long), Err(SigError::Malformed));
	let long = [&sig[..], &sig[..]].concat();
	assert_eq!(parse_signature(&long), Err(SigError::Malformed));
}

#[test]
fn degenerate_r_or_s_is_malformed() {
	let f = fixture();
	let d = domain(&f);
	let v = vector(&f, "limitBuyGtc");
	let sig: [u8; 65] = bytes(&v["signature"]);
	let digest = digest_of(&d, v);
	let mut zero_r = sig;
	zero_r[..32].fill(0);
	let mut zero_s = sig;
	zero_s[32..64].fill(0);
	let mut r_is_n = sig;
	r_is_n[..32].copy_from_slice(&SECP256K1_N);
	let mut s_is_n = sig;
	s_is_n[32..64].copy_from_slice(&SECP256K1_N);
	let mut all_ff = [0xFFu8; 65];
	all_ff[64] = 27;
	for bad in [zero_r, zero_s, r_is_n, s_is_n, all_ff] {
		assert_eq!(recover_signer(&digest, &bad), Err(SigError::Malformed));
		assert_eq!(
			verify_order(&d, &order_message(&v["message"]), &bad),
			Err(SigError::Malformed)
		);
	}
}

#[test]
fn enum_codes_out_of_range_are_bad_enum() {
	let d = domain(&fixture());
	let alith = dev_key("alith");
	let bad = [
		OrderMessage {
			side: 2,
			..template_order()
		},
		OrderMessage {
			side: 255,
			..template_order()
		},
		OrderMessage {
			order_type: 2,
			..template_order()
		},
		OrderMessage {
			order_type: 255,
			..template_order()
		},
		OrderMessage {
			tif: 4,
			..template_order()
		},
		OrderMessage {
			tif: 255,
			..template_order()
		},
	];
	for m in bad {
		let (sig, m) = signed_order(&alith, &d, m);
		assert_eq!(
			recover_signer(&order_digest(&d, &m), &sig),
			Ok(address_of(&alith))
		);
		assert_eq!(verify_order(&d, &m, &sig), Err(SigError::BadEnum), "{m:?}");
		// The enum check comes first, so a bad signature does not change the answer.
		assert_eq!(
			verify_order(&d, &m, &with_v(&sig, 29)),
			Err(SigError::BadEnum)
		);
	}

	let table = [
		((0, 0, 0), (Side::Buy, OrderKind::Limit, TimeInForce::Gtc)),
		((1, 0, 1), (Side::Sell, OrderKind::Limit, TimeInForce::Ioc)),
		((0, 1, 1), (Side::Buy, OrderKind::Market, TimeInForce::Ioc)),
		((1, 1, 0), (Side::Sell, OrderKind::Market, TimeInForce::Gtc)),
		(
			(1, 0, 2),
			(Side::Sell, OrderKind::Limit, TimeInForce::PostOnly),
		),
		((0, 0, 3), (Side::Buy, OrderKind::Limit, TimeInForce::Fok)),
		((1, 1, 3), (Side::Sell, OrderKind::Market, TimeInForce::Fok)),
	];
	for ((side, order_type, tif), expected) in table {
		let (sig, m) = signed_order(
			&alith,
			&d,
			OrderMessage {
				side,
				order_type,
				tif,
				..template_order()
			},
		);
		let placed = verify_order(&d, &m, &sig).expect("in range");
		assert_eq!((placed.side, placed.kind, placed.tif), expected);
	}
}

#[test]
fn cancel_maps_to_nonce_target() {
	let f = fixture();
	let d = domain(&f);
	let v = vector(&f, "cancelByNonce");
	let m = cancel_message(&v["message"]);
	assert_eq!(
		verify_cancel(&d, &m, &bytes(&v["signature"])),
		Ok(CancelOrder {
			account: AccountId(bytes(&v["recovered"])),
			market: 0,
			target: CancelTarget::Nonce(1_796_000_000_000_123),
			signer: Signer::Account,
		})
	);

	let baltathar = dev_key("baltathar");
	let (sig, m) = signed_cancel(
		&baltathar,
		&d,
		CancelMessage {
			account: [0u8; 20],
			market: u32::MAX,
			nonce: u64::MAX,
		},
	);
	assert_eq!(
		verify_cancel(&d, &m, &sig),
		Ok(CancelOrder {
			account: AccountId(address_of(&baltathar)),
			market: u32::MAX,
			target: CancelTarget::Nonce(u64::MAX),
			signer: Signer::Account,
		})
	);
	let wrong = CancelMessage {
		account: address_of(&dev_key("charleth")),
		..m
	};
	assert_eq!(
		verify_cancel(&d, &wrong, &sig),
		Err(SigError::Mismatch {
			recovered: recover_signer(&cancel_digest(&d, &wrong), &sig).expect("well formed")
		})
	);
}

#[test]
fn signature_is_bound_to_domain_and_kind() {
	let f = fixture();
	let d = domain(&f);
	let alith = dev_key("alith");
	let (sig, m) = signed_order(&alith, &d, template_order());
	assert!(verify_order(&d, &m, &sig).is_ok());

	let other_chain = ClobDomain { chain_id: 43, ..d };
	assert!(matches!(
		verify_order(&other_chain, &m, &sig),
		Err(SigError::Mismatch { .. })
	));
	let other_contract = ClobDomain {
		verifying_contract: *b"modlpy/other\0\0\0\0\0\0\0\0",
		..d
	};
	assert!(matches!(
		verify_order(&other_contract, &m, &sig),
		Err(SigError::Mismatch { .. })
	));
	let changed = OrderMessage {
		qty_lots: m.qty_lots + 1,
		..m
	};
	assert!(matches!(
		verify_order(&d, &changed, &sig),
		Err(SigError::Mismatch { .. })
	));

	// An order signature is not a cancel signature for the same account, market, and nonce.
	let cancel = CancelMessage {
		account: m.account,
		market: m.market,
		nonce: m.nonce,
	};
	assert!(matches!(
		verify_cancel(&d, &cancel, &sig),
		Err(SigError::Mismatch { .. })
	));

	// Wallet-style `v` from the helper, checked against the raw digest.
	let digest = order_digest(&d, &m);
	assert_eq!(sign_digest(&alith, &digest), sig);
}

#[test]
fn cancel_all_vectors_map_to_core_inputs() {
	let f = fixture();
	let d = domain(&f);
	let one = vector(&f, "cancelAllOneMarket");
	assert_eq!(
		digest_of(&d, one),
		hex_literal::hex!("9490472b7f03c464993c3def50459f97d85e1bd6b65b89e049a7b79edf4bfb4b")
	);
	assert_eq!(
		verify_cancel_all(
			&d,
			&cancel_all_message(&one["message"]),
			&bytes(&one["signature"])
		),
		Ok(CancelAll {
			account: AccountId(bytes(&one["recovered"])),
			market: Some(0),
			nonce: 1_796_000_000_000_200,
			signer: Signer::Account,
		})
	);
	let every = vector(&f, "cancelAllEveryMarket");
	assert_eq!(
		digest_of(&d, every),
		hex_literal::hex!("6b2ac7de4678047487c000ba48f66ae0c3a624eefa42626a6996b2baf100871a")
	);
	assert_eq!(
		verify_cancel_all(
			&d,
			&cancel_all_message(&every["message"]),
			&bytes(&every["signature"])
		),
		Ok(CancelAll {
			account: AccountId(bytes(&every["recovered"])),
			market: None,
			nonce: 1_796_000_000_000_201,
			signer: Signer::Account,
		})
	);

	// A cancel-all signature is not a cancel signature over the same fields, nor the reverse.
	let m = cancel_all_message(&one["message"]);
	let cancel = CancelMessage {
		account: m.account,
		market: m.market,
		nonce: m.nonce,
	};
	assert!(matches!(
		verify_cancel(&d, &cancel, &bytes(&one["signature"])),
		Err(SigError::Mismatch { .. })
	));
	let by_nonce = vector(&f, "cancelByNonce");
	let c = cancel_message(&by_nonce["message"]);
	let as_all = CancelAllMessage {
		account: c.account,
		market: c.market,
		nonce: c.nonce,
	};
	assert!(matches!(
		verify_cancel_all(&d, &as_all, &bytes(&by_nonce["signature"])),
		Err(SigError::Mismatch { .. })
	));
}
