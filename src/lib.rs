#![doc = include_str!("../README.md")]

pub mod address;
pub mod amend;
pub mod batch;
pub mod codes;
pub mod eip712;
pub mod ints;
pub mod objects;
pub mod request;
pub mod rest;
pub mod stop;
pub mod ws;

pub use address::{lower_hex, AddressError, WireAddress};
pub use amend::{AmendMessageWire, PostAmendBody, PostAmendResponse};
pub use batch::{
	ActionResponse, BatchAction, BatchResult, False, PostBatchBody, PostBatchResponse,
	MAX_BATCH_ACTIONS,
};
/// The chain types in this crate's public API, from the chain boundary crate.
pub use chainport::{ClobDomain, Timeout};
pub use codes::{cancel_reason_name, ErrorCode, EPOCH_RESET_REASON};
pub use ints::{dec, opt_dec, DecInt, DecIntError};
pub use objects::{
	Asset, AssetInfo, AssetKindName, Balance, Candle, DeadlineUnit, Domain, Fill, Interval,
	Liquidity, Market, ModeName, Order, OrderStatus, OrderTypeName, SideName, Status, TifName,
	Trade, Withdrawal, WithdrawalStatus,
};
pub use request::{RequestId, RequestOutcome, RequestResult, ResultMessage};
pub use rest::{
	AgentAuthWire, AgentGrantView, AgentIdHex, AgentKeyHex, AgentSignatureHex, AgentsResponse,
	ApproveAgentMessageWire, AssetsResponse, BookLevel, BookResponse, CancelAllMessageWire,
	CancelMessageWire, CandlesResponse, ErrorBody, MarketsResponse, OrderMessageWire, OrdersPage,
	PostApproveAgentBody, PostApproveAgentResponse, PostCancelAllBody, PostCancelBody,
	PostCancelResponse, PostOrderBody, PostOrderResponse, PostRevokeAgentBody,
	RevokeAgentMessageWire, SegmentInfo, SignatureHex, Signed, TradesResponse, True,
	WithdrawalsPage,
};
pub use stop::{PostStopBody, StopOrderMessageWire};
pub use ws::{
	AccountSnapshot, AccountUpdate, ChannelData, ChannelName, ClientMessage, Key, ServerMessage,
	Subscription, WireError,
};
