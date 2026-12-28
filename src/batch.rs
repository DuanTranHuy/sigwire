//! `POST /v1/batch` bodies: 1 to 20 signed actions, and one result per action.

use super::{
	amend::{AmendMessageWire, PostAmendBody, PostAmendResponse},
	rest::{
		AgentAuthWire, ApproveAgentMessageWire, CancelAllMessageWire, CancelMessageWire, ErrorBody,
		OrderMessageWire, PostApproveAgentBody, PostApproveAgentResponse, PostCancelAllBody,
		PostCancelBody, PostCancelResponse, PostOrderBody, PostOrderResponse, PostRevokeAgentBody,
		RevokeAgentMessageWire, SignatureHex, Signed, True,
	},
	stop::{PostStopBody, StopOrderMessageWire},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A batch holds 1 to this many actions.
pub const MAX_BATCH_ACTIONS: usize = 20;

/// One action of a batch: `{ kind, body, signature? , agent? }`, where `body` is the message
/// the kind's single route carries. Decoded, it is that route's body, so both take one path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAction", into = "RawAction")]
pub enum BatchAction {
	/// `order`: place an order.
	Order(PostOrderBody),
	/// `stop`: place a stop order.
	Stop(PostStopBody),
	/// `cancel`: cancel one order by nonce.
	Cancel(PostCancelBody),
	/// `cancelAll`: cancel in one market or in all.
	CancelAll(PostCancelAllBody),
	/// `amend`: change a resting order's price and quantity.
	Amend(PostAmendBody),
	/// `approveAgent`: grant an agent key; wallet signature only.
	ApproveAgent(PostApproveAgentBody),
	/// `revokeAgent`: remove an agent's grant.
	RevokeAgent(PostRevokeAgentBody),
}

impl BatchAction {
	/// The wire `kind`.
	pub fn kind(&self) -> &'static str {
		match self {
			BatchAction::Order(_) => "order",
			BatchAction::Stop(_) => "stop",
			BatchAction::Cancel(_) => "cancel",
			BatchAction::CancelAll(_) => "cancelAll",
			BatchAction::Amend(_) => "amend",
			BatchAction::ApproveAgent(_) => "approveAgent",
			BatchAction::RevokeAgent(_) => "revokeAgent",
		}
	}
}

/// The wire form: `kind` picks the message type of `body`.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum RawAction {
	Order(RawSigned<OrderMessageWire>),
	Stop(RawSigned<StopOrderMessageWire>),
	Cancel(RawSigned<CancelMessageWire>),
	CancelAll(RawSigned<CancelAllMessageWire>),
	Amend(RawSigned<AmendMessageWire>),
	ApproveAgent(RawApproval),
	RevokeAgent(RawSigned<RevokeAgentMessageWire>),
}

/// A message with its one signer: the wallet's `signature` or an `agent`.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct RawSigned<M> {
	body: M,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	signature: Option<SignatureHex>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	agent: Option<AgentAuthWire>,
}

impl<M> RawSigned<M> {
	fn new(body: M, signed: Signed) -> Self {
		let (signature, agent) = signed.into_fields();
		RawSigned {
			body,
			signature,
			agent,
		}
	}

	fn signed(self) -> Result<(M, Signed), &'static str> {
		let signed = Signed::from_fields(self.signature, self.agent)?;
		Ok((self.body, signed))
	}
}

/// Only the wallet may approve, so `agent` (or any other key) does not decode.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
	body: ApproveAgentMessageWire,
	signature: SignatureHex,
}

impl TryFrom<RawAction> for BatchAction {
	type Error = &'static str;

	fn try_from(raw: RawAction) -> Result<Self, Self::Error> {
		Ok(match raw {
			RawAction::Order(raw) => {
				let (order, signed) = raw.signed()?;
				BatchAction::Order(PostOrderBody { order, signed })
			}
			RawAction::Stop(raw) => {
				let (stop, signed) = raw.signed()?;
				BatchAction::Stop(PostStopBody { stop, signed })
			}
			RawAction::Cancel(raw) => {
				let (cancel, signed) = raw.signed()?;
				BatchAction::Cancel(PostCancelBody { cancel, signed })
			}
			RawAction::CancelAll(raw) => {
				let (cancel_all, signed) = raw.signed()?;
				BatchAction::CancelAll(PostCancelAllBody { cancel_all, signed })
			}
			RawAction::Amend(raw) => {
				let (amend, signed) = raw.signed()?;
				BatchAction::Amend(PostAmendBody { amend, signed })
			}
			RawAction::ApproveAgent(raw) => BatchAction::ApproveAgent(PostApproveAgentBody {
				approve_agent: raw.body,
				signature: raw.signature,
			}),
			RawAction::RevokeAgent(raw) => {
				let (revoke_agent, signed) = raw.signed()?;
				BatchAction::RevokeAgent(PostRevokeAgentBody {
					revoke_agent,
					signed,
				})
			}
		})
	}
}

impl From<BatchAction> for RawAction {
	fn from(action: BatchAction) -> Self {
		match action {
			BatchAction::Order(b) => RawAction::Order(RawSigned::new(b.order, b.signed)),
			BatchAction::Stop(b) => RawAction::Stop(RawSigned::new(b.stop, b.signed)),
			BatchAction::Cancel(b) => RawAction::Cancel(RawSigned::new(b.cancel, b.signed)),
			BatchAction::CancelAll(b) => {
				RawAction::CancelAll(RawSigned::new(b.cancel_all, b.signed))
			}
			BatchAction::Amend(b) => RawAction::Amend(RawSigned::new(b.amend, b.signed)),
			BatchAction::ApproveAgent(b) => RawAction::ApproveAgent(RawApproval {
				body: b.approve_agent,
				signature: b.signature,
			}),
			BatchAction::RevokeAgent(b) => {
				RawAction::RevokeAgent(RawSigned::new(b.revoke_agent, b.signed))
			}
		}
	}
}

/// `POST /v1/batch` as the contract types it. The gateway decodes the list first and each
/// action by itself (a malformed action fails alone), and enforces the count there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostBatchBody {
	/// The signed actions, in the order their results come back.
	pub actions: Vec<BatchAction>,
}

/// What an action's single route answers. Untagged: the fields say which, and the widest come
/// first so that decoding never takes a narrower answer for a wider one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ActionResponse {
	/// `order` and `stop`.
	Order(PostOrderResponse),
	/// `approveAgent`.
	Approve(PostApproveAgentResponse),
	/// `amend`.
	Amend(PostAmendResponse),
	/// `cancel`, `cancelAll`, and `revokeAgent`.
	Cancel(PostCancelResponse),
}

/// One action's result: `{ ok: true, ...the route's answer }` or `{ ok: false, error }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BatchResult {
	/// The action was accepted.
	Ok {
		/// Always `true`.
		ok: True,
		/// The answer of the action's single route.
		#[serde(flatten)]
		response: ActionResponse,
	},
	/// The action was refused.
	Err {
		/// Always `false`.
		ok: False,
		/// Why it was refused.
		error: ErrorBody,
	},
}

impl From<ActionResponse> for BatchResult {
	fn from(response: ActionResponse) -> Self {
		BatchResult::Ok { ok: True, response }
	}
}

impl From<ErrorBody> for BatchResult {
	fn from(error: ErrorBody) -> Self {
		BatchResult::Err { ok: False, error }
	}
}

/// The answer to a batch: one result per action, in action order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostBatchResponse {
	/// One result per action, in action order.
	pub results: Vec<BatchResult>,
}

/// The literal `false`; `true` does not decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct False;

impl Serialize for False {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_bool(false)
	}
}

impl<'de> Deserialize<'de> for False {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		if bool::deserialize(d)? {
			Err(serde::de::Error::custom("expected false"))
		} else {
			Ok(False)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::WireAddress;
	use serde_json::{json, Value};

	fn order_json() -> Value {
		json!({
			"account": WireAddress([0xab; 20]).to_checksum(),
			"market": "0",
			"side": "0",
			"orderType": "0",
			"tif": "0",
			"priceTicks": "50",
			"qtyLots": "3",
			"nonce": "8",
			"expiry": "1796000060000",
		})
	}

	fn approval_json() -> Value {
		json!({
			"account": WireAddress([0xab; 20]).to_checksum(),
			"keyType": "1",
			"agentKey": format!("0x04{}", "ab".repeat(64)),
			"expiry": "1796000060000",
			"nonce": "9",
		})
	}

	fn wallet() -> Value {
		json!(format!("0x{}", "cd".repeat(65)))
	}

	fn agent() -> Value {
		json!({
			"key": format!("0x04{}", "ab".repeat(64)),
			"signature": format!("0x{}", "ef".repeat(64)),
		})
	}

	fn decode(v: Value) -> Result<BatchAction, serde_json::Error> {
		serde_json::from_value(v)
	}

	#[test]
	fn action_decodes_to_its_route_body_and_back() {
		let wire = json!({ "kind": "order", "body": order_json(), "signature": wallet() });
		let action = decode(wire.clone()).unwrap();
		let route: PostOrderBody =
			serde_json::from_value(json!({ "order": order_json(), "signature": wallet() }))
				.unwrap();
		assert_eq!(action, BatchAction::Order(route));
		assert_eq!(action.kind(), "order");
		assert_eq!(serde_json::to_value(action).unwrap(), wire);

		let by_agent = json!({ "kind": "order", "body": order_json(), "agent": agent() });
		let action = decode(by_agent.clone()).unwrap();
		assert!(matches!(action, BatchAction::Order(b) if matches!(b.signed, Signed::Agent(_))));
		assert_eq!(serde_json::to_value(action).unwrap(), by_agent);
	}

	#[test]
	fn action_needs_a_known_kind_its_own_body_and_exactly_one_signer() {
		let good = json!({ "kind": "order", "body": order_json(), "signature": wallet() });
		assert!(decode(good.clone()).is_ok());
		for (field, value) in [
			("kind", json!("withdraw")),
			("kind", json!("amend")),
			("kind", json!("Order")),
			("body", approval_json()),
			("agent", agent()),
			("signature", json!("0x00")),
		] {
			let mut bad = good.clone();
			bad[field] = value.clone();
			assert!(decode(bad).is_err(), "{field} = {value}");
		}
		for field in ["kind", "body", "signature"] {
			let mut bad = good.clone();
			bad.as_object_mut().unwrap().remove(field);
			assert!(decode(bad).is_err(), "without {field}");
		}
		assert!(decode(json!(42)).is_err());
		assert!(decode(json!([good])).is_err());
	}

	#[test]
	fn approval_takes_only_the_wallet_signature() {
		let good =
			json!({ "kind": "approveAgent", "body": approval_json(), "signature": wallet() });
		assert_eq!(decode(good.clone()).unwrap().kind(), "approveAgent");
		let mut with_agent = good.clone();
		with_agent["agent"] = agent();
		assert!(decode(with_agent.clone()).is_err());
		with_agent.as_object_mut().unwrap().remove("signature");
		assert!(decode(with_agent).is_err());
	}

	#[test]
	fn result_is_the_route_answer_beside_ok_or_an_error() {
		let order = BatchResult::from(ActionResponse::Order(PostOrderResponse {
			accepted: True,
			nonce: 8,
			order_id: 301,
		}));
		let wire = json!({ "ok": true, "accepted": true, "nonce": "8", "orderId": "301" });
		assert_eq!(serde_json::to_value(&order).unwrap(), wire);
		assert_eq!(serde_json::from_value::<BatchResult>(wire).unwrap(), order);

		let cancel = BatchResult::from(ActionResponse::Cancel(PostCancelResponse {
			accepted: True,
		}));
		let wire = json!({ "ok": true, "accepted": true });
		assert_eq!(serde_json::to_value(&cancel).unwrap(), wire);
		assert_eq!(serde_json::from_value::<BatchResult>(wire).unwrap(), cancel);

		let error = BatchResult::from(ErrorBody {
			code: "InvalidSignature".into(),
			message: "no".into(),
		});
		let wire = json!({ "ok": false, "error": { "code": "InvalidSignature", "message": "no" } });
		assert_eq!(serde_json::to_value(&error).unwrap(), wire);
		assert_eq!(serde_json::from_value::<BatchResult>(wire).unwrap(), error);
		for bad in [
			json!({ "ok": true }),
			json!({ "ok": false }),
			json!({ "ok": true, "error": { "code": "x", "message": "y" } }),
			json!({ "ok": false, "accepted": true }),
		] {
			assert!(
				serde_json::from_value::<BatchResult>(bad.clone()).is_err(),
				"{bad}"
			);
		}
	}
}
