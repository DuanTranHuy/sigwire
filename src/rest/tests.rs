use super::*;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

fn decode<T: DeserializeOwned>(v: Value) -> Result<T, serde_json::Error> {
	serde_json::from_value(v)
}

#[test]
fn book_level_is_a_pair_of_strings() {
	let level = BookLevel(u64::MAX, 40);
	let v = serde_json::to_value(level).unwrap();
	assert_eq!(v, json!([u64::MAX.to_string(), "40"]));
	assert_eq!(decode::<BookLevel>(v).unwrap(), level);
	for bad in [
		json!(["1"]),
		json!(["1", "2", "3"]),
		json!([1, 2]),
		json!({ "0": "1", "1": "2" }),
		json!(["1", "02"]),
	] {
		assert!(decode::<BookLevel>(bad.clone()).is_err(), "{bad}");
	}
	let book = BookResponse {
		seq: 17,
		bids: vec![BookLevel(1_249, 40)],
		asks: vec![],
	};
	assert_eq!(
		serde_json::to_value(&book).unwrap(),
		json!({ "seq": "17", "bids": [["1249", "40"]], "asks": [] })
	);
}

#[test]
fn pages_omit_next_on_the_last_page() {
	let last = OrdersPage {
		items: vec![],
		next: None,
	};
	assert_eq!(serde_json::to_value(&last).unwrap(), json!({ "items": [] }));
	assert_eq!(decode::<OrdersPage>(json!({ "items": [] })).unwrap(), last);
	let more = WithdrawalsPage {
		items: vec![],
		next: Some(8),
	};
	assert_eq!(
		serde_json::to_value(&more).unwrap(),
		json!({ "items": [], "next": "8" })
	);
	assert!(decode::<WithdrawalsPage>(json!({ "items": [], "next": null })).is_err());
}

fn signature_hex(digits: &str) -> Value {
	json!(format!("0x{digits}"))
}

#[test]
fn signature_is_0x_and_130_hex_digits() {
	let mut raw = [0u8; 65];
	raw[0] = 0xAB;
	raw[64] = 0x1C;
	let lower = format!("ab{}1c", "00".repeat(63));
	let sig = decode::<SignatureHex>(signature_hex(&lower)).unwrap();
	assert_eq!(sig, SignatureHex(raw));
	assert_eq!(
		decode::<SignatureHex>(signature_hex(&lower.to_uppercase())).unwrap(),
		sig
	);
	assert_eq!(serde_json::to_value(sig).unwrap(), signature_hex(&lower));

	for bad in [
		json!(lower.clone()),
		json!(format!("0X{lower}")),
		signature_hex(&lower[2..]),
		signature_hex(&format!("{lower}00")),
		signature_hex(&format!("{}g", &lower[1..])),
		signature_hex(&format!(" {}", &lower[1..])),
		json!(null),
		json!(65),
	] {
		assert!(decode::<SignatureHex>(bad.clone()).is_err(), "{bad}");
	}
}

#[test]
fn true_is_only_true() {
	assert_eq!(
		serde_json::to_value(PostCancelResponse { accepted: True }).unwrap(),
		json!({ "accepted": true })
	);
	assert!(decode::<PostCancelResponse>(json!({ "accepted": true })).is_ok());
	for bad in [json!(false), json!("true"), json!(1), json!(null)] {
		assert!(
			decode::<PostCancelResponse>(json!({ "accepted": bad })).is_err(),
			"{bad}"
		);
	}
	let order = PostOrderResponse {
		accepted: True,
		nonce: u64::MAX,
		order_id: 301,
	};
	assert_eq!(
		serde_json::to_value(order).unwrap(),
		json!({ "accepted": true, "nonce": u64::MAX.to_string(), "orderId": "301" })
	);
}

fn order_wire() -> OrderMessageWire {
	OrderMessageWire {
		account: WireAddress([0x44; 20]),
		market: u32::MAX,
		side: 1,
		order_type: 1,
		tif: 2,
		price_ticks: u64::MAX,
		qty_lots: 10,
		nonce: u64::MAX,
		expiry: 1_796_000_060_000,
	}
}

#[test]
fn order_message_checks_enum_codes_and_keeps_every_field() {
	let wire = order_wire();
	let message = wire.into_message().unwrap();
	assert_eq!(
		message,
		OrderMessage {
			account: [0x44; 20],
			market: u32::MAX,
			side: 1,
			order_type: 1,
			tif: 2,
			price_ticks: u64::MAX,
			qty_lots: 10,
			nonce: u64::MAX,
			expiry: 1_796_000_060_000,
		}
	);
	assert_eq!(OrderMessageWire::from(message), wire);

	for bad in [
		OrderMessageWire { side: 2, ..wire },
		OrderMessageWire {
			order_type: 2,
			..wire
		},
		OrderMessageWire { tif: 4, ..wire },
		OrderMessageWire {
			side: u8::MAX,
			..wire
		},
	] {
		assert_eq!(bad.into_message(), Err(SigError::BadEnum), "{bad:?}");
	}
}

#[test]
fn request_bodies_accept_any_case_and_need_every_field() {
	let lower = json!({
		"order": {
			"account": "0x044e2634de2bf5fea2a70441893e53d033679161", "market": "0",
			"side": "0", "orderType": "0", "tif": "0", "priceTicks": "50", "qtyLots": "10",
			"nonce": "1796000000000123", "expiry": "1796000060000"
		},
		"signature": format!("0x{}", "11".repeat(65))
	});
	let body = decode::<PostOrderBody>(lower.clone()).unwrap();
	assert_eq!(body.order.side, 0);
	assert_eq!(body.signed, Signed::Wallet(SignatureHex([0x11; 65])));
	let out = serde_json::to_value(body).unwrap();
	assert_eq!(
		out["order"]["account"],
		"0x044e2634De2Bf5FEA2a70441893e53d033679161"
	);

	for field in ["side", "orderType", "tif", "expiry", "account"] {
		let mut missing = lower.clone();
		missing["order"].as_object_mut().unwrap().remove(field);
		assert!(decode::<PostOrderBody>(missing).is_err(), "{field}");
	}
	let mut wide = lower.clone();
	wide["order"]["side"] = json!("256");
	assert!(decode::<PostOrderBody>(wide).is_err());
	let mut number = lower;
	number["order"]["market"] = json!(0);
	assert!(decode::<PostOrderBody>(number).is_err());

	let cancel = CancelMessage {
		account: [7; 20],
		market: 3,
		nonce: u64::MAX,
	};
	let body = PostCancelBody {
		cancel: cancel.into(),
		signed: SignatureHex([0; 65]).into(),
	};
	let v = serde_json::to_value(body).unwrap();
	assert_eq!(v["cancel"]["nonce"], u64::MAX.to_string());
	let back = decode::<PostCancelBody>(v).unwrap();
	assert_eq!(back.cancel.into_message(), cancel);
}

fn agent_json() -> Value {
	json!({
		"key": format!("0x04{}", "ab".repeat(64)),
		"signature": format!("0x{}", "cd".repeat(64)),
	})
}

#[test]
fn signed_bodies_need_exactly_one_signer() {
	let order = json!({
		"account": "0x044e2634de2bf5fea2a70441893e53d033679161", "market": "0",
		"side": "0", "orderType": "0", "tif": "0", "priceTicks": "50", "qtyLots": "10",
		"nonce": "1", "expiry": "2"
	});
	let wallet = json!(format!("0x{}", "11".repeat(65)));
	let by_agent = decode::<PostOrderBody>(json!({ "order": order, "agent": agent_json() }))
		.expect("agent-signed");
	let mut key = [0xAB; 65];
	key[0] = 0x04;
	assert_eq!(
		by_agent.signed,
		Signed::Agent(AgentAuthWire {
			key: AgentKeyHex(key),
			signature: AgentSignatureHex([0xCD; 64]),
		})
	);
	assert_eq!(
		by_agent.signed.auth(),
		Auth::Agent {
			key,
			sig: [0xCD; 64]
		}
	);
	let out = serde_json::to_value(by_agent).unwrap();
	assert!(out.get("signature").is_none());
	assert_eq!(out["agent"], agent_json());
	let by_wallet =
		decode::<PostOrderBody>(json!({ "order": order, "signature": wallet })).unwrap();
	let out = serde_json::to_value(by_wallet).unwrap();
	assert!(out.get("agent").is_none());

	for bad in [
		json!({ "order": order }),
		json!({ "order": order, "signature": wallet, "agent": agent_json() }),
		json!({ "order": order, "signature": null }),
	] {
		assert!(decode::<PostOrderBody>(bad.clone()).is_err(), "{bad}");
	}
	let cancel = json!({ "account": "0x044e2634de2bf5fea2a70441893e53d033679161",
		"market": "0", "nonce": "1" });
	assert!(decode::<PostCancelBody>(json!({ "cancel": cancel })).is_err());
	assert!(decode::<PostCancelAllBody>(json!({ "cancelAll": cancel })).is_err());
	assert!(
		decode::<PostCancelAllBody>(json!({ "cancelAll": cancel, "agent": agent_json() })).is_ok()
	);
}

#[test]
fn agent_hex_fields_have_fixed_shapes() {
	let mut bad_lead = agent_json();
	bad_lead["key"] = json!(format!("0x02{}", "ab".repeat(64)));
	let mut short_sig = agent_json();
	short_sig["signature"] = json!(format!("0x{}", "cd".repeat(65)));
	for bad in [bad_lead, short_sig] {
		assert!(decode::<AgentAuthWire>(bad.clone()).is_err(), "{bad}");
	}
	let id = AgentIdHex([0xEF; 32]);
	let v = serde_json::to_value(id).unwrap();
	assert_eq!(v, json!(format!("0x{}", "ef".repeat(32))));
	assert_eq!(decode::<AgentIdHex>(v).unwrap(), id);
}

#[test]
fn approve_body_refuses_an_agent_signer() {
	let approve = json!({
		"account": "0x044e2634de2bf5fea2a70441893e53d033679161", "keyType": "1",
		"agentKey": format!("0x04{}", "ab".repeat(64)), "expiry": "5", "nonce": "6"
	});
	let wallet = json!(format!("0x{}", "11".repeat(65)));
	let body =
		decode::<PostApproveAgentBody>(json!({ "approveAgent": approve, "signature": wallet }))
			.unwrap();
	assert_eq!(body.approve_agent.into_message().expiry, 5);
	for bad in [
		json!({ "approveAgent": approve, "agent": agent_json() }),
		json!({ "approveAgent": approve, "signature": wallet, "agent": agent_json() }),
		json!({ "approveAgent": approve }),
	] {
		assert!(
			decode::<PostApproveAgentBody>(bad.clone()).is_err(),
			"{bad}"
		);
	}
}

#[test]
fn error_and_segment_bodies() {
	assert_eq!(
		serde_json::to_value(ErrorBody {
			code: "NonceReused".into(),
			message: "used".into()
		})
		.unwrap(),
		json!({ "code": "NonceReused", "message": "used" })
	);
	let segment = SegmentInfo {
		first_seq: 1,
		bytes: 67_108_864,
		sealed: true,
	};
	let v = serde_json::to_value(segment).unwrap();
	assert_eq!(
		v,
		json!({ "firstSeq": "1", "bytes": "67108864", "sealed": true })
	);
	assert_eq!(decode::<SegmentInfo>(v).unwrap(), segment);
}
