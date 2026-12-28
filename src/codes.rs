//! Error codes and order `reason` names.
//! Engine codes are the core `RejectReason` names verbatim; `CancelRejected` maps to
//! `OrderNotCancellable`. `EngineUnavailable` (503) is the gateway's own: the engine is not
//! taking orders (the intake gate is closed), while `NotActive` stays the core's answer for a
//! chain that is Draining or Frozen. `Internal` is not in the contract: it marks a server fault
//! (5xx). A client should treat it as a lost response: the action may or may not have been taken.

use clob_engine_core::{CancelReason, RejectReason};
use std::fmt;

/// Every `code` the gateway answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
	/// The nonce was used before or is below the account's nonce window.
	NonceReused,
	/// The nonce is too far ahead of the current time: over a day for a wallet, an hour for an agent.
	NonceTooFar,
	/// The expiry time has been reached.
	Expired,
	/// The exchange is draining or frozen.
	NotActive,
	/// No market has the given id.
	UnknownMarket,
	/// The market is disabled and takes no new orders or stops.
	MarketDisabled,
	/// No fee account is set, so fees have nowhere to go.
	FeeAccountUnset,
	/// Zero quantity, a limit order at price 0, a market order with a price, or a post-only market order.
	InvalidOrder,
	/// The order's amounts do not fit in `u128`.
	Overflow,
	/// The available balance does not cover what the order locks.
	InsufficientBalance,
	/// A post-only order would have traded on arrival.
	WouldCross,
	/// The limit price is outside the market's price band.
	PriceOutOfBand,
	/// The account already holds the market's maximum number of open orders.
	TooManyOpenOrders,
	/// A fill-or-kill order could not be filled completely.
	FokNotFilled,
	/// The account has no grant for the signing agent, or an agent tried to revoke another key.
	UnknownAgent,
	/// The agent's grant has expired.
	AgentExpired,
	/// The account already holds the maximum number of live agent grants.
	TooManyAgents,
	/// An approval's expiry is in the past or too far ahead.
	InvalidAgentExpiry,
	/// An amend names no resting order of the account in that market.
	UnknownOrder,
	/// The market's reference price already meets the stop's trigger.
	StopWouldTrigger,
	/// The order cannot be cancelled: the engine's `CancelRejected`.
	OrderNotCancellable,
	/// The gateway refused the signature.
	InvalidSignature,
	/// The gateway refused the nonce as too high.
	NonceTooHigh,
	/// The gateway refused the expiry as too far ahead.
	ExpiryTooFar,
	/// The request could not be decoded, or a value in it is not allowed.
	MalformedRequest,
	/// Too many requests; HTTP 429.
	RateLimited,
	/// A subscription limit was reached.
	TooManySubscriptions,
	/// The gateway is not passing orders to the engine; HTTP 503.
	EngineUnavailable,
	/// A server fault; the action may or may not have been taken.
	Internal,
}

impl ErrorCode {
	/// Every code, in declaration order.
	pub const ALL: [ErrorCode; 29] = [
		ErrorCode::NonceReused,
		ErrorCode::NonceTooFar,
		ErrorCode::Expired,
		ErrorCode::NotActive,
		ErrorCode::UnknownMarket,
		ErrorCode::MarketDisabled,
		ErrorCode::FeeAccountUnset,
		ErrorCode::InvalidOrder,
		ErrorCode::Overflow,
		ErrorCode::InsufficientBalance,
		ErrorCode::WouldCross,
		ErrorCode::PriceOutOfBand,
		ErrorCode::TooManyOpenOrders,
		ErrorCode::FokNotFilled,
		ErrorCode::UnknownAgent,
		ErrorCode::AgentExpired,
		ErrorCode::TooManyAgents,
		ErrorCode::InvalidAgentExpiry,
		ErrorCode::UnknownOrder,
		ErrorCode::StopWouldTrigger,
		ErrorCode::OrderNotCancellable,
		ErrorCode::InvalidSignature,
		ErrorCode::NonceTooHigh,
		ErrorCode::ExpiryTooFar,
		ErrorCode::MalformedRequest,
		ErrorCode::RateLimited,
		ErrorCode::TooManySubscriptions,
		ErrorCode::EngineUnavailable,
		ErrorCode::Internal,
	];

	/// The wire `code` string.
	pub fn as_str(self) -> &'static str {
		match self {
			ErrorCode::NonceReused => "NonceReused",
			ErrorCode::NonceTooFar => "NonceTooFar",
			ErrorCode::Expired => "Expired",
			ErrorCode::NotActive => "NotActive",
			ErrorCode::UnknownMarket => "UnknownMarket",
			ErrorCode::MarketDisabled => "MarketDisabled",
			ErrorCode::FeeAccountUnset => "FeeAccountUnset",
			ErrorCode::InvalidOrder => "InvalidOrder",
			ErrorCode::Overflow => "Overflow",
			ErrorCode::InsufficientBalance => "InsufficientBalance",
			ErrorCode::WouldCross => "WouldCross",
			ErrorCode::PriceOutOfBand => "PriceOutOfBand",
			ErrorCode::TooManyOpenOrders => "TooManyOpenOrders",
			ErrorCode::FokNotFilled => "FokNotFilled",
			ErrorCode::UnknownAgent => "UnknownAgent",
			ErrorCode::AgentExpired => "AgentExpired",
			ErrorCode::TooManyAgents => "TooManyAgents",
			ErrorCode::InvalidAgentExpiry => "InvalidAgentExpiry",
			ErrorCode::UnknownOrder => "UnknownOrder",
			ErrorCode::StopWouldTrigger => "StopWouldTrigger",
			ErrorCode::OrderNotCancellable => "OrderNotCancellable",
			ErrorCode::InvalidSignature => "InvalidSignature",
			ErrorCode::NonceTooHigh => "NonceTooHigh",
			ErrorCode::ExpiryTooFar => "ExpiryTooFar",
			ErrorCode::MalformedRequest => "MalformedRequest",
			ErrorCode::RateLimited => "RateLimited",
			ErrorCode::TooManySubscriptions => "TooManySubscriptions",
			ErrorCode::EngineUnavailable => "EngineUnavailable",
			ErrorCode::Internal => "Internal",
		}
	}

	/// The default HTTP status: 429 for `RateLimited`, 503 for `EngineUnavailable`, 500 for
	/// `Internal`, and 400 for every other code. Route-specific statuses (404 for an unknown
	/// market on a market GET or an unknown route, 413 for an oversized body, 503 while the
	/// core is gone) are set by the gateway handler that knows the route.
	pub fn http_status(self) -> u16 {
		match self {
			ErrorCode::RateLimited => 429,
			ErrorCode::EngineUnavailable => 503,
			ErrorCode::Internal => 500,
			_ => 400,
		}
	}
}

impl fmt::Display for ErrorCode {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str(self.as_str())
	}
}

impl serde::Serialize for ErrorCode {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(self.as_str())
	}
}

impl From<RejectReason> for ErrorCode {
	fn from(reason: RejectReason) -> Self {
		match reason {
			RejectReason::NonceReused => ErrorCode::NonceReused,
			RejectReason::NonceTooFar => ErrorCode::NonceTooFar,
			RejectReason::Expired => ErrorCode::Expired,
			RejectReason::NotActive => ErrorCode::NotActive,
			RejectReason::UnknownMarket => ErrorCode::UnknownMarket,
			RejectReason::MarketDisabled => ErrorCode::MarketDisabled,
			RejectReason::FeeAccountUnset => ErrorCode::FeeAccountUnset,
			RejectReason::InvalidOrder => ErrorCode::InvalidOrder,
			RejectReason::Overflow => ErrorCode::Overflow,
			RejectReason::InsufficientBalance => ErrorCode::InsufficientBalance,
			RejectReason::WouldCross => ErrorCode::WouldCross,
			RejectReason::PriceOutOfBand => ErrorCode::PriceOutOfBand,
			RejectReason::TooManyOpenOrders => ErrorCode::TooManyOpenOrders,
			RejectReason::FokNotFilled => ErrorCode::FokNotFilled,
			RejectReason::UnknownAgent => ErrorCode::UnknownAgent,
			RejectReason::AgentExpired => ErrorCode::AgentExpired,
			RejectReason::TooManyAgents => ErrorCode::TooManyAgents,
			RejectReason::InvalidAgentExpiry => ErrorCode::InvalidAgentExpiry,
			RejectReason::UnknownOrder => ErrorCode::UnknownOrder,
			RejectReason::StopWouldTrigger => ErrorCode::StopWouldTrigger,
		}
	}
}

/// The order `reason` for a cancellation: the `CancelReason` name in camelCase.
pub fn cancel_reason_name(r: CancelReason) -> &'static str {
	match r {
		CancelReason::User => "user",
		CancelReason::Unfilled => "unfilled",
		CancelReason::FillLimit => "fillLimit",
		CancelReason::Withdraw => "withdraw",
		CancelReason::Emergency => "emergency",
		CancelReason::SelfTrade => "selfTrade",
		CancelReason::StopRejected => "stopRejected",
	}
}

/// The order `reason` when an unfreeze (epoch reset) discarded the order.
pub const EPOCH_RESET_REASON: &str = "epochReset";

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn every_reject_reason_maps_to_its_own_name() {
		let table = [
			(RejectReason::NonceReused, "NonceReused"),
			(RejectReason::NonceTooFar, "NonceTooFar"),
			(RejectReason::Expired, "Expired"),
			(RejectReason::NotActive, "NotActive"),
			(RejectReason::UnknownMarket, "UnknownMarket"),
			(RejectReason::MarketDisabled, "MarketDisabled"),
			(RejectReason::FeeAccountUnset, "FeeAccountUnset"),
			(RejectReason::InvalidOrder, "InvalidOrder"),
			(RejectReason::Overflow, "Overflow"),
			(RejectReason::InsufficientBalance, "InsufficientBalance"),
			(RejectReason::WouldCross, "WouldCross"),
			(RejectReason::PriceOutOfBand, "PriceOutOfBand"),
			(RejectReason::TooManyOpenOrders, "TooManyOpenOrders"),
			(RejectReason::FokNotFilled, "FokNotFilled"),
			(RejectReason::UnknownAgent, "UnknownAgent"),
			(RejectReason::AgentExpired, "AgentExpired"),
			(RejectReason::TooManyAgents, "TooManyAgents"),
			(RejectReason::InvalidAgentExpiry, "InvalidAgentExpiry"),
			(RejectReason::UnknownOrder, "UnknownOrder"),
			(RejectReason::StopWouldTrigger, "StopWouldTrigger"),
		];
		for (reason, name) in table {
			let code = ErrorCode::from(reason);
			assert_eq!(code.as_str(), name);
			assert_eq!(format!("{reason:?}"), name);
			assert_eq!(code.to_string(), name);
			assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{name}\""));
		}
	}

	#[test]
	fn every_code_string_is_its_variant_name() {
		for code in ErrorCode::ALL {
			assert_eq!(code.as_str(), format!("{code:?}"));
		}
		let mut sorted = ErrorCode::ALL;
		sorted.sort();
		assert_eq!(sorted, ErrorCode::ALL, "ALL is in declaration order");
	}

	#[test]
	fn no_reject_reason_is_engine_unavailable() {
		// A closed gate has its own code: `NotActive` means only that the chain is Draining or
		// Frozen, and only the core answers it.
		assert!(ErrorCode::ALL.contains(&ErrorCode::EngineUnavailable));
		assert_eq!(ErrorCode::EngineUnavailable.as_str(), "EngineUnavailable");
		for reason in [
			RejectReason::NonceReused,
			RejectReason::NonceTooFar,
			RejectReason::Expired,
			RejectReason::NotActive,
			RejectReason::UnknownMarket,
			RejectReason::MarketDisabled,
			RejectReason::FeeAccountUnset,
			RejectReason::InvalidOrder,
			RejectReason::Overflow,
			RejectReason::InsufficientBalance,
			RejectReason::WouldCross,
			RejectReason::PriceOutOfBand,
			RejectReason::TooManyOpenOrders,
			RejectReason::FokNotFilled,
		] {
			assert_ne!(ErrorCode::from(reason), ErrorCode::EngineUnavailable);
		}
	}

	#[test]
	fn cancel_reasons_are_camel_case() {
		let table = [
			(CancelReason::User, "user"),
			(CancelReason::Unfilled, "unfilled"),
			(CancelReason::FillLimit, "fillLimit"),
			(CancelReason::Withdraw, "withdraw"),
			(CancelReason::Emergency, "emergency"),
			(CancelReason::SelfTrade, "selfTrade"),
			(CancelReason::StopRejected, "stopRejected"),
		];
		for (reason, name) in table {
			assert_eq!(cancel_reason_name(reason), name);
			let debug = format!("{reason:?}");
			let mut camel = debug[..1].to_lowercase();
			camel.push_str(&debug[1..]);
			assert_eq!(camel, name);
		}
		assert_eq!(EPOCH_RESET_REASON, "epochReset");
	}

	#[test]
	fn only_rate_limited_is_429() {
		for code in ErrorCode::ALL {
			let expected = match code {
				ErrorCode::RateLimited => 429,
				ErrorCode::EngineUnavailable => 503,
				ErrorCode::Internal => 500,
				_ => 400,
			};
			assert_eq!(code.http_status(), expected, "{code:?}");
			assert_eq!(code.http_status() == 429, code == ErrorCode::RateLimited);
		}
	}
}
