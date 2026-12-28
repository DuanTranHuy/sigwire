//! Agent signatures, and amends and stop orders signed by a wallet or an agent, against the
//! golden vectors (`tests/fixtures/eip712.json` and `p256-agent.json`).

mod common;

use alloy_primitives::{keccak256, U256};
use andvari::RevokeAgent;
use clob_engine_core::{AccountId, Amend, PlaceStop, Side, Signer, StopKind};
use common::{
	sign::{address_of, agent_public_key, agent_sign, agent_signing_key, dev_key},
	vectors::{
		amend_message, approve_agent_message, bytes, digest_of, domain, fixture, order_message,
		read_fixture, stop_message, str_of, template_order, vector,
	},
};
use serde_json::Value;
use sigwire::eip712::{
	agent_id, order_digest, verify_agent, verify_amend, verify_approve_agent, verify_order,
	verify_order_by, verify_revoke_agent, verify_stop, AmendMessage, ApproveAgentMessage, Auth,
	OrderMessage, RevokeAgentMessage, SigError, StopOrderMessage,
};

/// `p256-agent.json`: the WebCrypto signature over a golden digest.
fn p256_fixture() -> (Value, [u8; 65], [u8; 32], [u8; 64]) {
	let f = read_fixture("p256-agent.json");
	let key = bytes(&f["publicKey"]);
	let digest = bytes(&f["typedDataDigest"]);
	let sig = bytes(&f["signature"]);
	(f, key, digest, sig)
}

#[test]
fn p256_fixture_verifies_over_its_golden_digest() {
	let (p, key, digest, sig) = p256_fixture();
	let f = fixture();
	let v = vector(&f, str_of(&p["vector"]));
	assert_eq!(digest_of(&domain(&f), v), digest);
	assert_eq!(verify_agent(&key, digest, &sig), Ok(agent_id(&key)));
	assert_eq!(agent_id(&key), keccak256(key).0);

	// The same check through the order path yields the agent signer.
	let m = order_message(&v["message"]);
	let placed = verify_order_by(&domain(&f), &m, &Auth::Agent { key, sig }).expect("verifies");
	assert_eq!(placed.signer, Signer::Agent(keccak256(key).0));
	assert_eq!(placed.account, AccountId(m.account));
}

#[test]
fn p256_fixture_with_one_bit_flipped_fails() {
	let (_, key, digest, sig) = p256_fixture();
	for (byte, bit) in [(0usize, 0u8), (31, 7), (32, 1), (63, 6)] {
		let mut flipped = sig;
		flipped[byte] ^= 1 << bit;
		assert_eq!(
			verify_agent(&key, digest, &flipped),
			Err(SigError::BadAgentSignature),
			"signature byte {byte} bit {bit}"
		);
	}
	let mut other = digest;
	other[5] ^= 0x10;
	assert_eq!(
		verify_agent(&key, other, &sig),
		Err(SigError::BadAgentSignature)
	);
	// r = 0 and s = 0 are not signatures.
	assert_eq!(
		verify_agent(&key, digest, &[0u8; 64]),
		Err(SigError::BadAgentSignature)
	);
}

#[test]
fn bad_agent_points_are_bad_agent_key() {
	let (_, key, digest, sig) = p256_fixture();
	let mut off_curve = key;
	off_curve[64] ^= 1;
	let mut compressed_tag = key;
	compressed_tag[0] = 0x02;
	let mut identity = [0u8; 65];
	identity[0] = 0x04;
	for bad in [off_curve, compressed_tag, identity, [0u8; 65], [0xFFu8; 65]] {
		assert_eq!(
			verify_agent(&bad, digest, &sig),
			Err(SigError::BadAgentKey),
			"{}",
			hex::encode(bad)
		);
	}
	// A malformed key on an approval is refused before the wallet signature counts.
	let f = fixture();
	let v = vector(&f, "approveAgentSevenDays");
	let m = ApproveAgentMessage {
		agent_key: off_curve,
		..approve_agent_message(&v["message"])
	};
	assert_eq!(
		verify_approve_agent(&domain(&f), &m, &bytes(&v["signature"])),
		Err(SigError::BadAgentKey)
	);
	let wrong_type = ApproveAgentMessage {
		key_type: 2,
		..approve_agent_message(&v["message"])
	};
	assert_eq!(
		verify_approve_agent(&domain(&f), &wrong_type, &bytes(&v["signature"])),
		Err(SigError::BadEnum)
	);
}

#[test]
fn p256_high_s_is_accepted() {
	// The P-256 group order.
	let n = U256::from_be_bytes(hex_literal::hex!(
		"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"
	));
	let (_, key, digest, sig) = p256_fixture();
	let s = U256::from_be_slice(&sig[32..]);
	let mut other = sig;
	other[32..].copy_from_slice(&(n - s).to_be_bytes::<32>());
	assert_eq!(verify_agent(&key, digest, &sig), Ok(agent_id(&key)));
	assert_eq!(verify_agent(&key, digest, &other), Ok(agent_id(&key)));
}

#[test]
fn agent_signatures_bind_kind_and_account() {
	let f = fixture();
	let d = domain(&f);
	let agent = agent_signing_key(7);
	let key = agent_public_key(&agent);
	let m = OrderMessage {
		account: address_of(&dev_key("alith")),
		..template_order()
	};
	let sig = agent_sign(&agent, &order_digest(&d, &m));
	let auth = Auth::Agent { key, sig };
	assert_eq!(
		verify_order_by(&d, &m, &auth).map(|p| p.signer),
		Ok(Signer::Agent(agent_id(&key)))
	);
	// The account is signed: the same signature for another account fails.
	let other = OrderMessage {
		account: address_of(&dev_key("baltathar")),
		..m
	};
	assert_eq!(
		verify_order_by(&d, &other, &auth),
		Err(SigError::BadAgentSignature)
	);
	// A revoke signed by the agent names the agent as signer.
	let revoke = RevokeAgentMessage {
		account: m.account,
		agent_key: key,
		nonce: 9,
	};
	let sig = agent_sign(&agent, &revoke.digest(&d));
	assert_eq!(
		verify_revoke_agent(&d, &revoke, &Auth::Agent { key, sig }),
		Ok(RevokeAgent {
			account: AccountId(m.account),
			agent_id: agent_id(&key),
			nonce: 9,
			signer: Signer::Agent(agent_id(&key)),
		})
	);
	// An order signature is not a revoke signature.
	let order_sig = agent_sign(&agent, &order_digest(&d, &m));
	assert_eq!(
		verify_revoke_agent(
			&d,
			&revoke,
			&Auth::Agent {
				key,
				sig: order_sig
			}
		),
		Err(SigError::BadAgentSignature)
	);
}

#[test]
fn amend_vector_maps_to_the_core_input_and_binds_every_field() {
	let f = fixture();
	let d = domain(&f);
	let v = vector(&f, "amendPriceAndQuantity");
	let m = amend_message(&v["message"]);
	let sig: [u8; 65] = bytes(&v["signature"]);
	assert_eq!(
		verify_amend(&d, &m, &Auth::Wallet(sig)),
		Ok(Amend {
			account: AccountId(bytes(&v["recovered"])),
			market: 0,
			order_nonce: 1_796_000_000_000_400,
			price_ticks: 51,
			qty_lots: 7,
			nonce: 1_796_000_000_000_500,
			expiry: 1_796_000_060_000,
			signer: Signer::Account,
		})
	);
	// Any changed field is another message: the signature recovers someone else.
	let changed = [
		AmendMessage { market: 1, ..m },
		AmendMessage {
			order_nonce: m.order_nonce + 1,
			..m
		},
		AmendMessage {
			price_ticks: 52,
			..m
		},
		AmendMessage { qty_lots: 8, ..m },
		AmendMessage {
			nonce: m.nonce + 1,
			..m
		},
		AmendMessage {
			expiry: m.expiry + 1,
			..m
		},
		// `orderNonce` and `nonce` swapped: the fields are not interchangeable.
		AmendMessage {
			order_nonce: m.nonce,
			nonce: m.order_nonce,
			..m
		},
	];
	for other in changed {
		assert!(
			matches!(
				verify_amend(&d, &other, &Auth::Wallet(sig)),
				Err(SigError::Mismatch { .. })
			),
			"{other:?}"
		);
	}
	// An amend signed by an agent names the agent, and its signature is no order signature.
	let agent = agent_signing_key(7);
	let key = agent_public_key(&agent);
	let agent_sig = agent_sign(&agent, &m.digest(&d));
	let by_agent = Auth::Agent {
		key,
		sig: agent_sig,
	};
	assert_eq!(
		verify_amend(&d, &m, &by_agent).map(|amend| amend.signer),
		Ok(Signer::Agent(agent_id(&key)))
	);
	let order = OrderMessage {
		account: m.account,
		market: m.market,
		price_ticks: m.price_ticks,
		qty_lots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
		..template_order()
	};
	assert_eq!(
		verify_order_by(&d, &order, &by_agent),
		Err(SigError::BadAgentSignature)
	);
}

#[test]
fn stop_vectors_map_to_the_core_input_and_bind_every_field() {
	let f = fixture();
	let d = domain(&f);
	let v = vector(&f, "stopLimitBuy");
	let m = stop_message(&v["message"]);
	let sig: [u8; 65] = bytes(&v["signature"]);
	let account = AccountId(bytes(&v["recovered"]));
	assert_eq!(
		verify_stop(&d, &m, &Auth::Wallet(sig)),
		Ok(PlaceStop {
			account,
			market: 0,
			side: Side::Buy,
			kind: StopKind::Limit,
			trigger_ticks: 52,
			price_ticks: 53,
			qty_lots: 5,
			nonce: 1_796_000_000_000_600,
			expiry: 1_796_000_060_000,
			signer: Signer::Account,
		})
	);
	let market = vector(&f, "stopMarketSell");
	let market_sig: [u8; 65] = bytes(&market["signature"]);
	assert_eq!(
		verify_stop(
			&d,
			&stop_message(&market["message"]),
			&Auth::Wallet(market_sig)
		),
		Ok(PlaceStop {
			account,
			market: 0,
			side: Side::Sell,
			kind: StopKind::Market,
			trigger_ticks: 48,
			price_ticks: 0,
			qty_lots: 4,
			nonce: 1_796_000_000_000_601,
			expiry: 1_796_000_060_000,
			signer: Signer::Account,
		})
	);
	// Any changed field is another message: the signature recovers someone else.
	let changed = [
		StopOrderMessage { market: 1, ..m },
		StopOrderMessage { side: 1, ..m },
		StopOrderMessage { order_type: 1, ..m },
		StopOrderMessage {
			trigger_ticks: 51,
			..m
		},
		StopOrderMessage {
			price_ticks: 54,
			..m
		},
		StopOrderMessage { qty_lots: 6, ..m },
		StopOrderMessage {
			nonce: m.nonce + 1,
			..m
		},
		StopOrderMessage {
			expiry: m.expiry + 1,
			..m
		},
		// `triggerTicks` and `priceTicks` swapped: the fields are not interchangeable.
		StopOrderMessage {
			trigger_ticks: m.price_ticks,
			price_ticks: m.trigger_ticks,
			..m
		},
	];
	for other in changed {
		assert!(
			matches!(
				verify_stop(&d, &other, &Auth::Wallet(sig)),
				Err(SigError::Mismatch { .. })
			),
			"{other:?}"
		);
	}
	// A code outside its enum is refused before the signature is looked at.
	for bad in [
		StopOrderMessage { side: 2, ..m },
		StopOrderMessage { order_type: 2, ..m },
	] {
		assert_eq!(
			verify_stop(&d, &bad, &Auth::Wallet(sig)),
			Err(SigError::BadEnum)
		);
	}
	// A stop signed by an agent names the agent. `StopOrder` has its own typehash: a stop
	// signature is no order signature, and an order signature no stop signature.
	let agent = agent_signing_key(7);
	let key = agent_public_key(&agent);
	let by_agent = Auth::Agent {
		key,
		sig: agent_sign(&agent, &m.digest(&d)),
	};
	assert_eq!(
		verify_stop(&d, &m, &by_agent).map(|stop| stop.signer),
		Ok(Signer::Agent(agent_id(&key)))
	);
	let order = OrderMessage {
		account: m.account,
		market: m.market,
		side: m.side,
		order_type: m.order_type,
		tif: 0,
		price_ticks: m.price_ticks,
		qty_lots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
	};
	assert_eq!(
		verify_order_by(&d, &order, &by_agent),
		Err(SigError::BadAgentSignature)
	);
	let order_sig = Auth::Agent {
		key,
		sig: agent_sign(&agent, &order_digest(&d, &order)),
	};
	assert_eq!(
		verify_stop(&d, &m, &order_sig),
		Err(SigError::BadAgentSignature)
	);
	assert!(matches!(
		verify_order(&d, &order, &sig),
		Err(SigError::Mismatch { .. })
	));
}
