//! The golden vectors (`tests/fixtures/eip712.json`) as typed-data messages.

use serde_json::Value;
use sigwire::{
	eip712::{
		cancel_all_digest, cancel_digest, order_digest, AmendMessage, ApproveAgentMessage,
		CancelAllMessage, CancelMessage, OrderMessage, RevokeAgentMessage, StopOrderMessage,
	},
	ClobDomain,
};

pub fn read_fixture(name: &str) -> Value {
	let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
	let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
	serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

pub fn fixture() -> Value {
	read_fixture("eip712.json")
}

pub fn vectors(f: &Value) -> &Vec<Value> {
	f["vectors"].as_array().expect("vectors array")
}

pub fn vector<'a>(f: &'a Value, name: &str) -> &'a Value {
	vectors(f)
		.iter()
		.find(|v| v["name"] == name)
		.expect("vector by name")
}

pub fn str_of(v: &Value) -> &str {
	v.as_str().expect("string")
}

pub fn dec<T: std::str::FromStr>(v: &Value) -> T {
	str_of(v).parse().ok().expect("decimal string")
}

pub fn bytes<const N: usize>(v: &Value) -> [u8; N] {
	let digits = str_of(v).strip_prefix("0x").expect("0x prefix");
	let mut out = [0u8; N];
	hex::decode_to_slice(digits, &mut out).expect("hex of the right length");
	out
}

pub fn domain(f: &Value) -> ClobDomain {
	ClobDomain {
		chain_id: dec(&f["domain"]["chainId"]),
		verifying_contract: bytes(&f["domain"]["verifyingContract"]),
	}
}

pub fn order_message(m: &Value) -> OrderMessage {
	OrderMessage {
		account: bytes(&m["account"]),
		market: dec(&m["market"]),
		side: dec(&m["side"]),
		order_type: dec(&m["orderType"]),
		tif: dec(&m["tif"]),
		price_ticks: dec(&m["priceTicks"]),
		qty_lots: dec(&m["qtyLots"]),
		nonce: dec(&m["nonce"]),
		expiry: dec(&m["expiry"]),
	}
}

pub fn cancel_message(m: &Value) -> CancelMessage {
	CancelMessage {
		account: bytes(&m["account"]),
		market: dec(&m["market"]),
		nonce: dec(&m["nonce"]),
	}
}

pub fn cancel_all_message(m: &Value) -> CancelAllMessage {
	CancelAllMessage {
		account: bytes(&m["account"]),
		market: dec(&m["market"]),
		nonce: dec(&m["nonce"]),
	}
}

pub fn approve_agent_message(m: &Value) -> ApproveAgentMessage {
	ApproveAgentMessage {
		account: bytes(&m["account"]),
		key_type: dec(&m["keyType"]),
		agent_key: bytes(&m["agentKey"]),
		expiry: dec(&m["expiry"]),
		nonce: dec(&m["nonce"]),
	}
}

pub fn revoke_agent_message(m: &Value) -> RevokeAgentMessage {
	RevokeAgentMessage {
		account: bytes(&m["account"]),
		agent_key: bytes(&m["agentKey"]),
		nonce: dec(&m["nonce"]),
	}
}

pub fn amend_message(m: &Value) -> AmendMessage {
	AmendMessage {
		account: bytes(&m["account"]),
		market: dec(&m["market"]),
		order_nonce: dec(&m["orderNonce"]),
		price_ticks: dec(&m["priceTicks"]),
		qty_lots: dec(&m["qtyLots"]),
		nonce: dec(&m["nonce"]),
		expiry: dec(&m["expiry"]),
	}
}

pub fn stop_message(m: &Value) -> StopOrderMessage {
	StopOrderMessage {
		account: bytes(&m["account"]),
		market: dec(&m["market"]),
		side: dec(&m["side"]),
		order_type: dec(&m["orderType"]),
		trigger_ticks: dec(&m["triggerTicks"]),
		price_ticks: dec(&m["priceTicks"]),
		qty_lots: dec(&m["qtyLots"]),
		nonce: dec(&m["nonce"]),
		expiry: dec(&m["expiry"]),
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	Order,
	Cancel,
	CancelAll,
	ApproveAgent,
	RevokeAgent,
	Amend,
	StopOrder,
}

pub fn kind(v: &Value) -> Kind {
	match str_of(&v["primaryType"]) {
		"Order" => Kind::Order,
		"Cancel" => Kind::Cancel,
		"CancelAll" => Kind::CancelAll,
		"ApproveAgent" => Kind::ApproveAgent,
		"RevokeAgent" => Kind::RevokeAgent,
		"Amend" => Kind::Amend,
		"StopOrder" => Kind::StopOrder,
		other => panic!("unknown primaryType {other}"),
	}
}

pub fn digest_of(d: &ClobDomain, v: &Value) -> [u8; 32] {
	match kind(v) {
		Kind::Order => order_digest(d, &order_message(&v["message"])),
		Kind::Cancel => cancel_digest(d, &cancel_message(&v["message"])),
		Kind::CancelAll => cancel_all_digest(d, &cancel_all_message(&v["message"])),
		Kind::ApproveAgent => approve_agent_message(&v["message"]).digest(d),
		Kind::RevokeAgent => revoke_agent_message(&v["message"]).digest(d),
		Kind::Amend => amend_message(&v["message"]).digest(d),
		Kind::StopOrder => stop_message(&v["message"]).digest(d),
	}
}

pub fn template_order() -> OrderMessage {
	OrderMessage {
		account: [0u8; 20],
		market: 3,
		side: 0,
		order_type: 0,
		tif: 0,
		price_ticks: 50,
		qty_lots: 10,
		nonce: 1_796_000_000_000_777,
		expiry: 1_796_000_060_000,
	}
}
