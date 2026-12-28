//! The decoder table: one Rust type per JSON Schema of the contract.

use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use sigwire::{
	objects::{
		Asset, AssetInfo, Balance, Candle, Domain, Fill, Market, Order, Status, Trade, Withdrawal,
	},
	rest::{
		AgentGrantView, AgentsResponse, AssetsResponse, BookResponse, CandlesResponse, ErrorBody,
		MarketsResponse, OrdersPage, PostApproveAgentBody, PostApproveAgentResponse,
		PostCancelAllBody, PostCancelBody, PostCancelResponse, PostOrderBody, PostOrderResponse,
		PostRevokeAgentBody, TradesResponse, WithdrawalsPage,
	},
	ws::{ClientMessage, ServerMessage},
	BatchResult, PostAmendBody, PostAmendResponse, PostBatchBody, PostBatchResponse, PostStopBody,
};
use std::collections::BTreeMap;

/// Decodes a JSON value as one schema's Rust type and encodes it back.
pub type Codec = fn(&Value) -> Result<Value, String>;

pub fn codec<T: DeserializeOwned + Serialize>(v: &Value) -> Result<Value, String> {
	let decoded: T = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
	serde_json::to_value(&decoded).map_err(|e| e.to_string())
}

pub fn server_message(v: &Value) -> Result<Value, String> {
	let parsed = ServerMessage::parse(v).map_err(|e| e.to_string())?;
	serde_json::to_value(&parsed).map_err(|e| e.to_string())
}

/// The decoder table: one Rust type per schema file.
pub fn decoders() -> BTreeMap<&'static str, Codec> {
	BTreeMap::from([
		("AgentGrantView", codec::<AgentGrantView> as Codec),
		("AgentsResponse", codec::<AgentsResponse>),
		("Asset", codec::<Asset>),
		("AssetInfo", codec::<AssetInfo>),
		("AssetsResponse", codec::<AssetsResponse>),
		("Balance", codec::<Balance>),
		("BatchResult", codec::<BatchResult>),
		("BookResponse", codec::<BookResponse>),
		("Candle", codec::<Candle>),
		("CandlesResponse", codec::<CandlesResponse>),
		("ClientMessage", codec::<ClientMessage>),
		("Domain", codec::<Domain>),
		("ErrorBody", codec::<ErrorBody>),
		("Fill", codec::<Fill>),
		("Market", codec::<Market>),
		("MarketsResponse", codec::<MarketsResponse>),
		("Order", codec::<Order>),
		("OrdersPage", codec::<OrdersPage>),
		("PostAmendBody", codec::<PostAmendBody>),
		("PostAmendResponse", codec::<PostAmendResponse>),
		("PostApproveAgentBody", codec::<PostApproveAgentBody>),
		(
			"PostApproveAgentResponse",
			codec::<PostApproveAgentResponse>,
		),
		("PostBatchBody", codec::<PostBatchBody>),
		("PostBatchResponse", codec::<PostBatchResponse>),
		("PostCancelAllBody", codec::<PostCancelAllBody>),
		("PostCancelBody", codec::<PostCancelBody>),
		("PostCancelResponse", codec::<PostCancelResponse>),
		("PostOrderBody", codec::<PostOrderBody>),
		("PostOrderResponse", codec::<PostOrderResponse>),
		("PostRevokeAgentBody", codec::<PostRevokeAgentBody>),
		("PostStopBody", codec::<PostStopBody>),
		("ServerMessage", server_message),
		("Status", codec::<Status>),
		("Trade", codec::<Trade>),
		("TradesResponse", codec::<TradesResponse>),
		("Withdrawal", codec::<Withdrawal>),
		("WithdrawalsPage", codec::<WithdrawalsPage>),
	])
}

pub const SCHEMA_NAMES: [&str; 37] = [
	"AgentGrantView",
	"AgentsResponse",
	"Asset",
	"AssetInfo",
	"AssetsResponse",
	"Balance",
	"BatchResult",
	"BookResponse",
	"Candle",
	"CandlesResponse",
	"ClientMessage",
	"Domain",
	"ErrorBody",
	"Fill",
	"Market",
	"MarketsResponse",
	"Order",
	"OrdersPage",
	"PostAmendBody",
	"PostAmendResponse",
	"PostApproveAgentBody",
	"PostApproveAgentResponse",
	"PostBatchBody",
	"PostBatchResponse",
	"PostCancelAllBody",
	"PostCancelBody",
	"PostCancelResponse",
	"PostOrderBody",
	"PostOrderResponse",
	"PostRevokeAgentBody",
	"PostStopBody",
	"ServerMessage",
	"Status",
	"Trade",
	"TradesResponse",
	"Withdrawal",
	"WithdrawalsPage",
];

/// Request types: decoded by the gateway, never answered verbatim. Requests may carry
/// lowercase addresses, so they are not compared for equality after re-encoding.
pub const REQUESTS: [&str; 9] = [
	"ClientMessage",
	"PostAmendBody",
	"PostApproveAgentBody",
	"PostBatchBody",
	"PostCancelAllBody",
	"PostCancelBody",
	"PostOrderBody",
	"PostRevokeAgentBody",
	"PostStopBody",
];
