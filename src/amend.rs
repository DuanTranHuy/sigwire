//! `POST /v1/amends` bodies.

use super::eip712::AmendMessage;
use super::{
	address::WireAddress,
	ints::dec,
	rest::{signed_body, AgentAuthWire, SignatureHex, Signed},
};
use serde::{Deserialize, Serialize};

/// The EIP-712 `Amend` as `POST /v1/amends` carries it. `orderNonce` names the resting order
/// by the nonce it was placed with, `qtyLots` is its new remaining quantity, and `nonce` is the
/// amend's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmendMessageWire {
	/// The account that owns the order.
	pub account: WireAddress,
	/// Market id of the resting order.
	#[serde(with = "dec")]
	pub market: u32,
	/// Nonce the resting order was placed with.
	#[serde(with = "dec")]
	pub order_nonce: u64,
	/// New limit price, in ticks.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// New remaining quantity, in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// The amend's own nonce, for replay protection.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
}

impl AmendMessageWire {
	/// The typed-data message.
	pub fn into_message(self) -> AmendMessage {
		AmendMessage {
			account: self.account.0,
			market: self.market,
			order_nonce: self.order_nonce,
			price_ticks: self.price_ticks,
			qty_lots: self.qty_lots,
			nonce: self.nonce,
			expiry: self.expiry,
		}
	}
}

impl From<AmendMessage> for AmendMessageWire {
	fn from(m: AmendMessage) -> Self {
		AmendMessageWire {
			account: WireAddress(m.account),
			market: m.market,
			order_nonce: m.order_nonce,
			price_ticks: m.price_ticks,
			qty_lots: m.qty_lots,
			nonce: m.nonce,
			expiry: m.expiry,
		}
	}
}

signed_body!(
	/// `POST /v1/amends`, signed by the wallet or by an agent.
	PostAmendBody,
	RawPostAmendBody,
	"RawPostAmendBody",
	amend,
	"amend",
	AmendMessageWire
);

/// The answer to an amend the core applied: the order's id, its price and remaining quantity
/// as amended (before any fill the amend itself caused), and whether it kept its place in the
/// queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostAmendResponse {
	/// Id of the amended order.
	#[serde(with = "dec")]
	pub order_id: u64,
	/// The order's price after the amend, in ticks.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Remaining quantity as amended, in lots, before any fill the amend caused.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Whether the order kept its place in the queue.
	pub kept_priority: bool,
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::{json, Value};

	fn amend_json() -> Value {
		json!({
			"account": WireAddress([0xab; 20]).to_checksum(),
			"market": "0",
			"orderNonce": "7",
			"priceTicks": "51",
			"qtyLots": "3",
			"nonce": "8",
			"expiry": "1796000060000",
		})
	}

	#[test]
	fn amend_body_needs_every_field_and_exactly_one_signer() {
		let wallet = json!(format!("0x{}", "cd".repeat(65)));
		let agent = json!({
			"key": format!("0x04{}", "ab".repeat(64)),
			"signature": format!("0x{}", "ef".repeat(64)),
		});
		let by_wallet = json!({ "amend": amend_json(), "signature": wallet });
		let body: PostAmendBody = serde_json::from_value(by_wallet.clone()).unwrap();
		assert_eq!(
			body.amend.into_message(),
			AmendMessage {
				account: [0xab; 20],
				market: 0,
				order_nonce: 7,
				price_ticks: 51,
				qty_lots: 3,
				nonce: 8,
				expiry: 1_796_000_060_000,
			}
		);
		assert!(matches!(body.signed, Signed::Wallet(_)));
		assert_eq!(serde_json::to_value(body).unwrap(), by_wallet);
		assert_eq!(
			AmendMessageWire::from(body.amend.into_message()),
			body.amend
		);

		let by_agent = json!({ "amend": amend_json(), "agent": agent });
		let body: PostAmendBody = serde_json::from_value(by_agent.clone()).unwrap();
		assert!(matches!(body.signed, Signed::Agent(_)));
		assert_eq!(serde_json::to_value(body).unwrap(), by_agent);

		let both = json!({ "amend": amend_json(), "signature": wallet, "agent": agent });
		assert!(serde_json::from_value::<PostAmendBody>(both).is_err());
		let neither = json!({ "amend": amend_json() });
		assert!(serde_json::from_value::<PostAmendBody>(neither).is_err());

		for field in [
			"account",
			"market",
			"orderNonce",
			"priceTicks",
			"qtyLots",
			"nonce",
			"expiry",
		] {
			let mut amend = amend_json();
			amend.as_object_mut().unwrap().remove(field);
			let body = json!({ "amend": amend, "signature": wallet });
			assert!(
				serde_json::from_value::<PostAmendBody>(body).is_err(),
				"{field}"
			);
		}
		let mut numeric = amend_json();
		numeric["qtyLots"] = json!(3);
		let body = json!({ "amend": numeric, "signature": wallet });
		assert!(serde_json::from_value::<PostAmendBody>(body).is_err());
	}

	#[test]
	fn amend_response_is_decimal_strings_and_a_boolean() {
		let response = PostAmendResponse {
			order_id: 301,
			price_ticks: 51,
			qty_lots: u64::MAX,
			kept_priority: true,
		};
		assert_eq!(
			serde_json::to_value(response).unwrap(),
			json!({
				"orderId": "301",
				"priceTicks": "51",
				"qtyLots": u64::MAX.to_string(),
				"keptPriority": true,
			})
		);
	}
}
