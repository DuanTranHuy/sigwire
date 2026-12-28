//! REST bodies.

use super::eip712::{
	self, ApproveAgentMessage, Auth, CancelAllMessage, CancelMessage, OrderMessage,
	RevokeAgentMessage, SigError,
};
use super::{
	address::WireAddress,
	ints::{dec, opt_dec},
	objects::{AssetInfo, Candle, Market, Order, Trade, Withdrawal},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// `GET /v1/assets`.
pub type AssetsResponse = Vec<AssetInfo>;
/// `GET /v1/markets`.
pub type MarketsResponse = Vec<Market>;
/// `GET /v1/markets/{id}/trades`, newest first.
pub type TradesResponse = Vec<Trade>;
/// `GET /v1/markets/{id}/candles`, ascending by `t`.
pub type CandlesResponse = Vec<Candle>;

/// One book level, `[priceTicks, qtyLots]`, which travels as `["p", "q"]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookLevel(
	#[serde(with = "dec")] pub u64,
	#[serde(with = "dec")] pub u64,
);

/// `GET /v1/markets/{id}/book`: levels best first. `seq` is the `book` key's counter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookResponse {
	/// The `book` key's counter at this view.
	#[serde(with = "dec")]
	pub seq: u64,
	/// Buy levels, highest price first.
	pub bids: Vec<BookLevel>,
	/// Sell levels, lowest price first.
	pub asks: Vec<BookLevel>,
}

/// `GET /v1/accounts/{addr}/orders`: closed orders, newest first. `next` is the cursor of the
/// next page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrdersPage {
	/// Closed orders, newest first.
	pub items: Vec<Order>,
	/// Cursor of the next page; left out when there is none.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub next: Option<u64>,
}

/// `GET /v1/accounts/{addr}/withdrawals`: every epoch, newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalsPage {
	/// Withdraw requests, newest first.
	pub items: Vec<Withdrawal>,
	/// Cursor of the next page; left out when there is none.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub next: Option<u64>,
}

/// The EIP-712 `Order` as `POST /v1/orders` carries it. The enum codes are decimal strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderMessageWire {
	/// The account the order is for.
	pub account: WireAddress,
	/// Market id.
	#[serde(with = "dec")]
	pub market: u32,
	/// 0 buy, 1 sell.
	#[serde(with = "dec")]
	pub side: u8,
	/// 0 limit, 1 market.
	#[serde(with = "dec")]
	pub order_type: u8,
	/// 0 GTC, 1 IOC, 2 post-only, 3 fill-or-kill.
	#[serde(with = "dec")]
	pub tif: u8,
	/// Limit price in ticks; 0 for a market order.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Quantity in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Used once per account; it later names the order in a cancel or amend.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
}

impl OrderMessageWire {
	/// The typed-data message, after checking that `side`, `orderType`, and `tif` name a
	/// variant (`BadEnum` otherwise, which the gateway answers as `MalformedRequest`).
	pub fn into_message(self) -> Result<OrderMessage, SigError> {
		eip712::side(self.side)?;
		eip712::order_kind(self.order_type)?;
		eip712::time_in_force(self.tif)?;
		Ok(OrderMessage {
			account: self.account.0,
			market: self.market,
			side: self.side,
			order_type: self.order_type,
			tif: self.tif,
			price_ticks: self.price_ticks,
			qty_lots: self.qty_lots,
			nonce: self.nonce,
			expiry: self.expiry,
		})
	}
}

impl From<OrderMessage> for OrderMessageWire {
	fn from(m: OrderMessage) -> Self {
		OrderMessageWire {
			account: WireAddress(m.account),
			market: m.market,
			side: m.side,
			order_type: m.order_type,
			tif: m.tif,
			price_ticks: m.price_ticks,
			qty_lots: m.qty_lots,
			nonce: m.nonce,
			expiry: m.expiry,
		}
	}
}

/// The EIP-712 `Cancel` as `POST /v1/cancels` carries it; `nonce` names the order to cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelMessageWire {
	/// The account that owns the order.
	pub account: WireAddress,
	/// Market id of the order.
	#[serde(with = "dec")]
	pub market: u32,
	/// Nonce the order to cancel was placed with.
	#[serde(with = "dec")]
	pub nonce: u64,
}

impl CancelMessageWire {
	/// The typed-data message.
	pub fn into_message(self) -> CancelMessage {
		CancelMessage {
			account: self.account.0,
			market: self.market,
			nonce: self.nonce,
		}
	}
}

impl From<CancelMessage> for CancelMessageWire {
	fn from(m: CancelMessage) -> Self {
		CancelMessageWire {
			account: WireAddress(m.account),
			market: m.market,
			nonce: m.nonce,
		}
	}
}

/// The EIP-712 `CancelAll` as `POST /v1/cancels/all` carries it; `market` is a market id or
/// 4294967295 for every market.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelAllMessageWire {
	/// The account whose orders are cancelled.
	pub account: WireAddress,
	/// Market id, or 4294967295 for every market.
	#[serde(with = "dec")]
	pub market: u32,
	/// The cancel-all's own nonce, for replay protection.
	#[serde(with = "dec")]
	pub nonce: u64,
}

impl CancelAllMessageWire {
	/// The typed-data message.
	pub fn into_message(self) -> CancelAllMessage {
		CancelAllMessage {
			account: self.account.0,
			market: self.market,
			nonce: self.nonce,
		}
	}
}

impl From<CancelAllMessage> for CancelAllMessageWire {
	fn from(m: CancelAllMessage) -> Self {
		CancelAllMessageWire {
			account: WireAddress(m.account),
			market: m.market,
			nonce: m.nonce,
		}
	}
}

/// Fixed-length `0x` hex: `N` bytes, optionally starting with `lead`. Encoded lowercase.
fn decode_hex<E: serde::de::Error, const N: usize>(
	v: &str,
	lead: Option<u8>,
	expecting: &str,
) -> Result<[u8; N], E> {
	let digits = v
		.strip_prefix("0x")
		.filter(|d| d.len() == 2 * N)
		.ok_or_else(|| E::custom(expecting))?;
	let mut out = [0u8; N];
	hex::decode_to_slice(digits, &mut out).map_err(|_| E::custom(expecting))?;
	if lead.is_some_and(|lead| out.first() != Some(&lead)) {
		return Err(E::custom(expecting));
	}
	Ok(out)
}

macro_rules! hex_newtype {
	($(#[$doc:meta])* $name:ident, $len:literal, $lead:expr, $expecting:literal) => {
		$(#[$doc])*
		#[derive(Clone, Copy, Debug, PartialEq, Eq)]
		pub struct $name(pub [u8; $len]);

		impl Serialize for $name {
			fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
				s.serialize_str(&format!("0x{}", hex::encode(self.0)))
			}
		}

		impl<'de> Deserialize<'de> for $name {
			fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
				struct Visitor;
				impl serde::de::Visitor<'_> for Visitor {
					type Value = $name;

					fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
						f.write_str($expecting)
					}

					fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<$name, E> {
						decode_hex(v, $lead, $expecting).map($name)
					}
				}
				d.deserialize_str(Visitor)
			}
		}
	};
}

hex_newtype!(
	/// A 65-byte `r ++ s ++ v` signature, `^0x[0-9a-fA-F]{130}$` on the wire.
	SignatureHex,
	65,
	None,
	"0x followed by 130 hex digits"
);
hex_newtype!(
	/// A 65-byte uncompressed SEC1 P-256 key, `^0x04[0-9a-fA-F]{128}$` on the wire. Whether it
	/// is a point on the curve is the signature check's question.
	AgentKeyHex,
	65,
	Some(0x04),
	"0x04 followed by 128 hex digits"
);
hex_newtype!(
	/// A 64-byte `r ++ s` P-256 signature, `^0x[0-9a-fA-F]{128}$` on the wire.
	AgentSignatureHex,
	64,
	None,
	"0x followed by 128 hex digits"
);
hex_newtype!(
	/// An agent id, `keccak256(agentKey)`, `^0x[0-9a-fA-F]{64}$` on the wire.
	AgentIdHex,
	32,
	None,
	"0x followed by 64 hex digits"
);

/// An agent signature as a signed body carries it: `{ key, signature }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthWire {
	/// The agent's public key.
	pub key: AgentKeyHex,
	/// The agent's P-256 signature over `SHA-256(digest)`.
	pub signature: AgentSignatureHex,
}

/// Who signed a body: the wallet (`signature`) or an agent (`agent`). On the wire exactly one
/// of the two fields is present; both or neither does not decode (`MalformedRequest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signed {
	/// Signed by the account's wallet.
	Wallet(SignatureHex),
	/// Signed by an agent key.
	Agent(AgentAuthWire),
}

impl Signed {
	/// The signature-pool form.
	pub fn auth(&self) -> Auth {
		match self {
			Signed::Wallet(sig) => Auth::Wallet(sig.0),
			Signed::Agent(agent) => Auth::Agent {
				key: agent.key.0,
				sig: agent.signature.0,
			},
		}
	}

	/// The wallet signature, if the wallet signed.
	pub fn wallet(&self) -> Option<[u8; 65]> {
		match self {
			Signed::Wallet(sig) => Some(sig.0),
			Signed::Agent(_) => None,
		}
	}

	pub(super) fn from_fields(
		signature: Option<SignatureHex>,
		agent: Option<AgentAuthWire>,
	) -> Result<Signed, &'static str> {
		match (signature, agent) {
			(Some(sig), None) => Ok(Signed::Wallet(sig)),
			(None, Some(agent)) => Ok(Signed::Agent(agent)),
			_ => Err("exactly one of signature and agent is required"),
		}
	}

	pub(super) fn into_fields(self) -> (Option<SignatureHex>, Option<AgentAuthWire>) {
		match self {
			Signed::Wallet(sig) => (Some(sig), None),
			Signed::Agent(agent) => (None, Some(agent)),
		}
	}
}

impl From<SignatureHex> for Signed {
	fn from(sig: SignatureHex) -> Self {
		Signed::Wallet(sig)
	}
}

impl From<AgentAuthWire> for Signed {
	fn from(agent: AgentAuthWire) -> Self {
		Signed::Agent(agent)
	}
}

/// A signed body `{ <field>: message, signature? , agent? }`: `$raw` is its wire form, which
/// `$name` decodes from and encodes to, enforcing exactly one signer.
macro_rules! signed_body {
	(
		$(#[$doc:meta])*
		$name:ident, $raw:ident, $raw_str:literal, $field:ident, $wire_field:literal, $message:ty
	) => {
		$(#[$doc])*
		#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
		#[serde(try_from = $raw_str, into = $raw_str)]
		pub struct $name {
			/// The signed message.
			pub $field: $message,
			/// Who signed it, and the signature.
			pub signed: Signed,
		}

		#[derive(Clone, Copy, Serialize, Deserialize)]
		struct $raw {
			#[serde(rename = $wire_field)]
			$field: $message,
			#[serde(default, skip_serializing_if = "Option::is_none")]
			signature: Option<SignatureHex>,
			#[serde(default, skip_serializing_if = "Option::is_none")]
			agent: Option<AgentAuthWire>,
		}

		impl TryFrom<$raw> for $name {
			type Error = &'static str;

			fn try_from(raw: $raw) -> Result<Self, Self::Error> {
				Ok($name {
					$field: raw.$field,
					signed: Signed::from_fields(raw.signature, raw.agent)?,
				})
			}
		}

		impl From<$name> for $raw {
			fn from(body: $name) -> Self {
				let (signature, agent) = body.signed.into_fields();
				$raw {
					$field: body.$field,
					signature,
					agent,
				}
			}
		}
	};
}

pub(super) use signed_body;

signed_body!(
	/// `POST /v1/orders`.
	PostOrderBody,
	RawPostOrderBody,
	"RawPostOrderBody",
	order,
	"order",
	OrderMessageWire
);
signed_body!(
	/// `POST /v1/cancels`.
	PostCancelBody,
	RawPostCancelBody,
	"RawPostCancelBody",
	cancel,
	"cancel",
	CancelMessageWire
);
signed_body!(
	/// `POST /v1/cancels/all`. The answer is a `PostCancelResponse`.
	PostCancelAllBody,
	RawPostCancelAllBody,
	"RawPostCancelAllBody",
	cancel_all,
	"cancelAll",
	CancelAllMessageWire
);
signed_body!(
	/// `POST /v1/agents/revoke`, signed by the wallet or by the agent being revoked. The answer
	/// is a `PostCancelResponse`.
	PostRevokeAgentBody,
	RawPostRevokeAgentBody,
	"RawPostRevokeAgentBody",
	revoke_agent,
	"revokeAgent",
	RevokeAgentMessageWire
);

/// The EIP-712 `ApproveAgent` as `POST /v1/agents/approve` carries it. `keyType` is a decimal
/// string; only `"1"` (P-256) is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAgentMessageWire {
	/// The account granting the agent.
	pub account: WireAddress,
	/// 1 is P-256, the only value accepted.
	#[serde(with = "dec")]
	pub key_type: u8,
	/// Public key of the agent being approved.
	pub agent_key: AgentKeyHex,
	/// Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
	/// Replay-protection nonce, used up like an order's.
	#[serde(with = "dec")]
	pub nonce: u64,
}

impl ApproveAgentMessageWire {
	/// The typed-data message. `keyType` is checked when the signature is.
	pub fn into_message(self) -> ApproveAgentMessage {
		ApproveAgentMessage {
			account: self.account.0,
			key_type: self.key_type,
			agent_key: self.agent_key.0,
			expiry: self.expiry,
			nonce: self.nonce,
		}
	}
}

impl From<ApproveAgentMessage> for ApproveAgentMessageWire {
	fn from(m: ApproveAgentMessage) -> Self {
		ApproveAgentMessageWire {
			account: WireAddress(m.account),
			key_type: m.key_type,
			agent_key: AgentKeyHex(m.agent_key),
			expiry: m.expiry,
			nonce: m.nonce,
		}
	}
}

/// The EIP-712 `RevokeAgent` as `POST /v1/agents/revoke` carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeAgentMessageWire {
	/// The account whose grant is removed.
	pub account: WireAddress,
	/// Public key of the agent to revoke.
	pub agent_key: AgentKeyHex,
	/// Replay-protection nonce, used up like an order's.
	#[serde(with = "dec")]
	pub nonce: u64,
}

impl RevokeAgentMessageWire {
	/// The typed-data message.
	pub fn into_message(self) -> RevokeAgentMessage {
		RevokeAgentMessage {
			account: self.account.0,
			agent_key: self.agent_key.0,
			nonce: self.nonce,
		}
	}
}

impl From<RevokeAgentMessage> for RevokeAgentMessageWire {
	fn from(m: RevokeAgentMessage) -> Self {
		RevokeAgentMessageWire {
			account: WireAddress(m.account),
			agent_key: AgentKeyHex(m.agent_key),
			nonce: m.nonce,
		}
	}
}

/// `POST /v1/agents/approve`: only the wallet may sign, so `agent` (or any other key) does not
/// decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PostApproveAgentBody {
	/// The approval message.
	pub approve_agent: ApproveAgentMessageWire,
	/// The wallet's signature.
	pub signature: SignatureHex,
}

/// One live grant: the key, its id, and when it expires (Unix milliseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentGrantView {
	/// The agent's public key.
	pub agent_key: AgentKeyHex,
	/// `keccak256` of the key.
	pub agent_id: AgentIdHex,
	/// When the grant expires, Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
}

/// The answer to an approval the core applied: the grant, and `accepted: true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostApproveAgentResponse {
	/// Public key of the approved agent.
	pub agent_key: AgentKeyHex,
	/// `keccak256` of the key.
	pub agent_id: AgentIdHex,
	/// When the grant expires, Unix milliseconds.
	#[serde(with = "dec")]
	pub expiry: u64,
	/// Always `true`.
	pub accepted: True,
}

/// `GET /v1/accounts/{addr}/agents`: the account's live grants, by agent id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsResponse {
	/// The live grants.
	pub agents: Vec<AgentGrantView>,
}

/// The literal `true`; `false` does not decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct True;

impl Serialize for True {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_bool(true)
	}
}

impl<'de> Deserialize<'de> for True {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		if bool::deserialize(d)? {
			Ok(True)
		} else {
			Err(serde::de::Error::custom("expected true"))
		}
	}
}

/// The answer to an accepted order: the record is durable and the core applied it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostOrderResponse {
	/// Always `true`.
	pub accepted: True,
	/// Nonce of the accepted order.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Id of the order, or of the order a stop runs as.
	#[serde(with = "dec")]
	pub order_id: u64,
}

/// The answer to an accepted cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostCancelResponse {
	/// Always `true`.
	pub accepted: True,
}

/// Every 4xx and 5xx body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
	/// An error code, one of the `ErrorCode` names.
	pub code: String,
	/// Human-readable explanation.
	pub message: String,
}

/// One journal segment in `GET /v1/journal/segments`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SegmentInfo {
	/// Journal `seq` of the segment's first record.
	#[serde(with = "dec")]
	pub first_seq: u64,
	/// Size of the segment in bytes.
	#[serde(with = "dec")]
	pub bytes: u64,
	/// Whether the segment is sealed.
	pub sealed: bool,
}

#[cfg(test)]
mod tests;
