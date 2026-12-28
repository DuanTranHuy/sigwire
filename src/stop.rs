//! `POST /v1/stops` bodies. The answer is a `PostOrderResponse`: the stop's id is the id of the order it runs as.

use super::eip712::{self, SigError, StopOrderMessage};
use super::{
	address::WireAddress,
	ints::dec,
	rest::{signed_body, AgentAuthWire, SignatureHex, Signed},
};
use serde::{Deserialize, Serialize};

/// The EIP-712 `StopOrder` as `POST /v1/stops` carries it. The enum codes are decimal strings:
/// `orderType` 0 is a stop-limit and 1 a stop-market, whose `priceTicks` is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopOrderMessageWire {
	/// The account the stop is for.
	pub account: WireAddress,
	/// Market id.
	#[serde(with = "dec")]
	pub market: u32,
	/// 0 buy, 1 sell.
	#[serde(with = "dec")]
	pub side: u8,
	/// 0 stop-limit, 1 stop-market.
	#[serde(with = "dec")]
	pub order_type: u8,
	/// Price, in ticks, at which the stop runs.
	#[serde(with = "dec")]
	pub trigger_ticks: u64,
	/// Limit price in ticks; 0 for a stop-market.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Quantity in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Used once per account; it names the stop.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
}

impl StopOrderMessageWire {
	/// The typed-data message, after checking that `side` and `orderType` name a variant
	/// (`BadEnum` otherwise, which the gateway answers as `MalformedRequest`).
	pub fn into_message(self) -> Result<StopOrderMessage, SigError> {
		eip712::side(self.side)?;
		eip712::stop_kind(self.order_type)?;
		Ok(StopOrderMessage {
			account: self.account.0,
			market: self.market,
			side: self.side,
			order_type: self.order_type,
			trigger_ticks: self.trigger_ticks,
			price_ticks: self.price_ticks,
			qty_lots: self.qty_lots,
			nonce: self.nonce,
			expiry: self.expiry,
		})
	}
}

impl From<StopOrderMessage> for StopOrderMessageWire {
	fn from(m: StopOrderMessage) -> Self {
		StopOrderMessageWire {
			account: WireAddress(m.account),
			market: m.market,
			side: m.side,
			order_type: m.order_type,
			trigger_ticks: m.trigger_ticks,
			price_ticks: m.price_ticks,
			qty_lots: m.qty_lots,
			nonce: m.nonce,
			expiry: m.expiry,
		}
	}
}

signed_body!(
	/// `POST /v1/stops`, signed by the wallet or by an agent.
	PostStopBody,
	RawPostStopBody,
	"RawPostStopBody",
	stop,
	"stop",
	StopOrderMessageWire
);

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::{json, Value};

	fn stop_json() -> Value {
		json!({
			"account": WireAddress([0xab; 20]).to_checksum(),
			"market": "0",
			"side": "0",
			"orderType": "0",
			"triggerTicks": "52",
			"priceTicks": "53",
			"qtyLots": "5",
			"nonce": "9",
			"expiry": "1796000060000",
		})
	}

	#[test]
	fn stop_body_needs_every_field_and_exactly_one_signer() {
		let wallet = json!(format!("0x{}", "cd".repeat(65)));
		let agent = json!({
			"key": format!("0x04{}", "ab".repeat(64)),
			"signature": format!("0x{}", "ef".repeat(64)),
		});
		let by_wallet = json!({ "stop": stop_json(), "signature": wallet });
		let body: PostStopBody = serde_json::from_value(by_wallet.clone()).unwrap();
		let message = body.stop.into_message().unwrap();
		assert_eq!(
			message,
			StopOrderMessage {
				account: [0xab; 20],
				market: 0,
				side: 0,
				order_type: 0,
				trigger_ticks: 52,
				price_ticks: 53,
				qty_lots: 5,
				nonce: 9,
				expiry: 1_796_000_060_000,
			}
		);
		assert!(matches!(body.signed, Signed::Wallet(_)));
		assert_eq!(serde_json::to_value(body).unwrap(), by_wallet);
		assert_eq!(StopOrderMessageWire::from(message), body.stop);

		let by_agent = json!({ "stop": stop_json(), "agent": agent });
		let body: PostStopBody = serde_json::from_value(by_agent.clone()).unwrap();
		assert!(matches!(body.signed, Signed::Agent(_)));
		assert_eq!(serde_json::to_value(body).unwrap(), by_agent);

		let both = json!({ "stop": stop_json(), "signature": wallet, "agent": agent });
		assert!(serde_json::from_value::<PostStopBody>(both).is_err());
		let neither = json!({ "stop": stop_json() });
		assert!(serde_json::from_value::<PostStopBody>(neither).is_err());

		for field in [
			"account",
			"market",
			"side",
			"orderType",
			"triggerTicks",
			"priceTicks",
			"qtyLots",
			"nonce",
			"expiry",
		] {
			let mut stop = stop_json();
			stop.as_object_mut().unwrap().remove(field);
			let body = json!({ "stop": stop, "signature": wallet });
			assert!(
				serde_json::from_value::<PostStopBody>(body).is_err(),
				"{field}"
			);
		}
		let mut numeric = stop_json();
		numeric["triggerTicks"] = json!(52);
		let body = json!({ "stop": numeric, "signature": wallet });
		assert!(serde_json::from_value::<PostStopBody>(body).is_err());
	}

	#[test]
	fn enum_codes_out_of_range_are_bad_enum() {
		for (field, code) in [("side", "2"), ("orderType", "2")] {
			let mut stop = stop_json();
			stop[field] = json!(code);
			let wire: StopOrderMessageWire = serde_json::from_value(stop).unwrap();
			assert_eq!(wire.into_message(), Err(SigError::BadEnum), "{field}");
		}
		let mut market = stop_json();
		market["orderType"] = json!("1");
		market["priceTicks"] = json!("0");
		let wire: StopOrderMessageWire = serde_json::from_value(market).unwrap();
		assert_eq!(wire.into_message().map(|m| m.order_type), Ok(1));
	}
}
