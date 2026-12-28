//! WebSocket messages on `/v1/ws`.
//!
//! - Client: `{ op: "subscribe" | "unsubscribe", channel, market?, interval?, account?, auth? }`,
//!   `{ op: "pong", serverTimeMs }`, and the requests `{ op: "post", id, action }` and
//!   `{ op: "batch", id, actions }`.
//! - Server: `{ type: "snapshot" | "update", channel, key, seq, data }`,
//!   `{ type: "error", code, op, key? }`, `{ type: "ping", serverTimeMs }`, and the answer to a
//!   request, `{ op: "result", id, result }` or `{ op: "result", id, error }`, which carries an
//!   `op` and no `type`.
//!
//! The shape of `data` depends on the channel and type (and on `kind` for account updates),
//! so `ServerMessage::parse` reads those first and then decodes `data` as that one shape.

use super::{
	address::{lower_hex, WireAddress},
	codes::ErrorCode,
	ints::{dec, opt_dec, DecInt},
	objects::{present, Asset, Balance, Candle, Fill, Interval, Order, Status, Trade, Withdrawal},
	request::{RequestId, ResultMessage},
	rest::{AgentGrantView, AgentIdHex, BookLevel},
};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::fmt;

/// The longest subscription `auth`, in characters (`z.string().max(4096)`).
pub const MAX_AUTH_CHARS: usize = 4_096;
/// The longest server message `key`.
pub const MAX_KEY_CHARS: usize = 80;
/// The longest server error `code`.
pub const MAX_CODE_CHARS: usize = 64;
/// The longest server error `op`.
pub const MAX_OP_CHARS: usize = 32;
/// The `op` of the answer to a request.
pub const OP_RESULT: &str = "result";

/// A channel a client can subscribe to.
#[derive(
	Clone,
	Copy,
	Debug,
	PartialEq,
	Eq,
	PartialOrd,
	Ord,
	Hash,
	Serialize,
	Deserialize
)]
#[serde(rename_all = "camelCase")]
pub enum ChannelName {
	/// Order book levels of one market.
	Book,
	/// Public trades of one market.
	Trades,
	/// Candles of one market and interval.
	Candles,
	/// One account's balances, orders, fills, and other events.
	Account,
	/// Exchange status.
	Status,
}

impl ChannelName {
	/// Every channel.
	pub const ALL: [ChannelName; 5] = [
		ChannelName::Book,
		ChannelName::Trades,
		ChannelName::Candles,
		ChannelName::Account,
		ChannelName::Status,
	];

	/// The wire name.
	pub fn as_str(self) -> &'static str {
		match self {
			ChannelName::Book => "book",
			ChannelName::Trades => "trades",
			ChannelName::Candles => "candles",
			ChannelName::Account => "account",
			ChannelName::Status => "status",
		}
	}

	fn from_wire(name: &str) -> Option<ChannelName> {
		Self::ALL.into_iter().find(|c| c.as_str() == name)
	}
}

/// `subscribe` and `unsubscribe` bodies. Which fields a channel needs is checked by
/// `Key::from_subscription`; fields another channel would use are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
	/// The channel.
	pub channel: ChannelName,
	/// Market id, for `book`, `trades`, and `candles`.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub market: Option<u32>,
	/// Candle interval, for `candles`.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub interval: Option<Interval>,
	/// Account address, for `account`.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub account: Option<WireAddress>,
	/// Reserved for sign-in; ignored in v1. A string of at most `MAX_AUTH_CHARS` characters.
	#[serde(
		default,
		deserialize_with = "bounded_auth",
		skip_serializing_if = "Option::is_none"
	)]
	pub auth: Option<String>,
}

fn bounded_auth<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
	let auth = String::deserialize(d)?;
	if auth.chars().count() > MAX_AUTH_CHARS {
		return Err(serde::de::Error::custom(format_args!(
			"auth is longer than {MAX_AUTH_CHARS} characters"
		)));
	}
	Ok(Some(auth))
}

/// A client message, tagged by `op`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum ClientMessage {
	/// Start receiving a key's snapshot and updates.
	Subscribe(Subscription),
	/// Stop receiving a key.
	Unsubscribe(Subscription),
	/// Reply to a server ping.
	Pong {
		/// Server time in Unix milliseconds, as in the ping.
		#[serde(rename = "serverTimeMs", with = "dec")]
		server_time_ms: u64,
	},
	/// One signed action: what its single REST route takes, as a `BatchAction`. It stays
	/// undecoded here, so that a malformed action is answered under the request's `id`.
	Post {
		/// The client's id for this request.
		id: RequestId,
		/// The action as raw JSON, shaped like a `BatchAction`.
		action: Value,
	},
	/// `POST /v1/batch` over the socket. Each action is decoded by itself, as there, so a
	/// malformed one fails alone.
	Batch {
		/// The client's id for this request.
		id: RequestId,
		/// The actions as raw JSON, each shaped like a `BatchAction`.
		actions: Vec<Value>,
	},
}

/// A subscription key. Its `Display` is the wire `key`: `book:{m}`, `trades:{m}`,
/// `candles:{m}:{interval}`, `account:0x{40 lowercase hex}`, or `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
	/// `book:{market}`.
	Book(u32),
	/// `trades:{market}`.
	Trades(u32),
	/// `candles:{market}:{interval}`.
	Candles(u32, Interval),
	/// `account:0x{address}`.
	Account([u8; 20]),
	/// `status`.
	Status,
}

impl Key {
	/// The key a subscription names. A channel without the fields it needs (`market` for
	/// book and trades, `market` and `interval` for candles, `account` for account) is
	/// `MalformedRequest`.
	pub fn from_subscription(s: &Subscription) -> Result<Key, ErrorCode> {
		let malformed = ErrorCode::MalformedRequest;
		match s.channel {
			ChannelName::Book => s.market.map(Key::Book).ok_or(malformed),
			ChannelName::Trades => s.market.map(Key::Trades).ok_or(malformed),
			ChannelName::Candles => match (s.market, s.interval) {
				(Some(market), Some(interval)) => Ok(Key::Candles(market, interval)),
				_ => Err(malformed),
			},
			ChannelName::Account => s.account.map(|a| Key::Account(a.0)).ok_or(malformed),
			ChannelName::Status => Ok(Key::Status),
		}
	}

	/// The market of a market-data key (book, trades, candles).
	pub fn market(&self) -> Option<u32> {
		match self {
			Key::Book(market) | Key::Trades(market) | Key::Candles(market, _) => Some(*market),
			Key::Account(_) | Key::Status => None,
		}
	}

	/// The channel the key belongs to.
	pub fn channel(&self) -> ChannelName {
		match self {
			Key::Book(_) => ChannelName::Book,
			Key::Trades(_) => ChannelName::Trades,
			Key::Candles(..) => ChannelName::Candles,
			Key::Account(_) => ChannelName::Account,
			Key::Status => ChannelName::Status,
		}
	}
}

impl fmt::Display for Key {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Key::Book(market) => write!(f, "book:{market}"),
			Key::Trades(market) => write!(f, "trades:{market}"),
			Key::Candles(market, interval) => write!(f, "candles:{market}:{}", interval.as_str()),
			Key::Account(account) => write!(f, "account:{}", lower_hex(account)),
			Key::Status => f.write_str("status"),
		}
	}
}

/// The `data` of a snapshot or update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ChannelData {
	/// Book snapshot (the best levels of each side, at most the configured depth) or update
	/// (levels of that window that changed or entered it; quantity `"0"` removes one that
	/// emptied or left it).
	Book {
		/// Buy levels.
		bids: Vec<BookLevel>,
		/// Sell levels.
		asks: Vec<BookLevel>,
	},
	/// Trades snapshot (the last 50) or update, newest first.
	Trades {
		/// The trades.
		trades: Vec<Trade>,
	},
	/// Candles snapshot (up to 500), ascending.
	CandlesSnapshot {
		/// The candles.
		candles: Vec<Candle>,
	},
	/// Candle update: upserts the bucket at `t`.
	Candle {
		/// The candle's current values.
		candle: Candle,
	},
	/// Account channel snapshot.
	AccountSnapshot(AccountSnapshot),
	/// Account channel update.
	Account(AccountUpdate),
	/// Status snapshot or update.
	Status(Status),
}

/// The account channel's snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSnapshot {
	/// Balances of the account.
	pub balances: Vec<Balance>,
	/// Open orders, including stops waiting for their trigger.
	pub open_orders: Vec<Order>,
	/// Unanswered requests plus those answered in the last 24 h.
	pub withdrawals: Vec<Withdrawal>,
}

/// An account channel update, tagged by `kind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AccountUpdate {
	/// One of the account's orders, as it now is.
	Order {
		/// The order.
		order: Order,
	},
	/// One of the account's orders traded.
	Fill {
		/// The fill.
		fill: Fill,
	},
	/// One of the account's balances.
	Balance {
		/// The balance.
		balance: Balance,
	},
	/// One of the account's withdraw requests.
	Withdrawal {
		/// The withdrawal.
		withdrawal: Withdrawal,
	},
	/// A deposit to the account.
	Deposit {
		/// The asset deposited.
		asset: Asset,
		/// Amount in raw units.
		#[serde(with = "dec")]
		amount: u128,
		/// Block of the deposit.
		#[serde(with = "dec")]
		block: u32,
	},
	/// The account approved an agent (or renewed its expiry).
	AgentApproved {
		/// The grant.
		agent: AgentGrantView,
	},
	/// The account holds no grant for this agent any more.
	#[serde(rename_all = "camelCase")]
	AgentRevoked {
		/// Id of the revoked agent.
		agent_id: AgentIdHex,
	},
}

/// A server message, tagged by `type`; the answer to a request has an `op` instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ServerMessage {
	/// The state of a key, as `type: "snapshot"`.
	Snapshot {
		/// Channel of the key.
		channel: ChannelName,
		/// The subscription key, in the form `Key` displays.
		key: String,
		/// The key's sequence counter.
		#[serde(with = "dec")]
		seq: u64,
		/// The snapshot's contents.
		data: ChannelData,
	},
	/// A change to a key, as `type: "update"`.
	Update {
		/// Channel of the key.
		channel: ChannelName,
		/// The subscription key, in the form `Key` displays.
		key: String,
		/// The key's sequence counter.
		#[serde(with = "dec")]
		seq: u64,
		/// The change.
		data: ChannelData,
	},
	/// A client message was refused.
	Error {
		/// Why.
		code: ErrorCode,
		/// The `op` of the refused message.
		op: String,
		/// The subscription key concerned; left out when there is none.
		#[serde(skip_serializing_if = "Option::is_none")]
		key: Option<String>,
	},
	/// Keepalive; a client answers with `ClientMessage::Pong`.
	Ping {
		/// Server time in Unix milliseconds.
		#[serde(rename = "serverTimeMs", with = "dec")]
		server_time_ms: u64,
	},
	/// `{ op: "result", id, result | error }`: no `type`.
	#[serde(untagged)]
	Result(ResultMessage),
}

/// Why a JSON value is not a server message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
	/// The `type` is none this crate knows; holds it.
	#[error("unknown message type {0:?}")]
	UnknownType(String),
	/// The `channel` is none this crate knows; holds it.
	#[error("unknown channel {0:?}")]
	UnknownChannel(String),
	/// The account update `kind` is none this crate knows; holds it.
	#[error("unknown account update kind {0:?}")]
	UnknownKind(String),
	/// `path` is the JSON pointer of the first bad field (`""` for the message itself).
	#[error("{path}: {message}")]
	Field {
		/// JSON pointer of the bad field.
		path: String,
		/// What is wrong with it.
		message: String,
	},
}

fn field_error(path: impl Into<String>, message: impl fmt::Display) -> WireError {
	WireError::Field {
		path: path.into(),
		message: message.to_string(),
	}
}

fn pointer_token(key: &str) -> String {
	key.replace('~', "~0").replace('/', "~1")
}

/// Decodes `v`, found at pointer `at`, as a `T`, naming the first bad field on failure.
fn decode<T: DeserializeOwned>(v: &Value, at: &str) -> Result<T, WireError> {
	serde_path_to_error::deserialize(v).map_err(|e| {
		let mut path = at.to_owned();
		for segment in e.path().iter() {
			match segment {
				serde_path_to_error::Segment::Seq { index } => {
					path.push('/');
					path.push_str(&index.to_string());
				}
				serde_path_to_error::Segment::Map { key } => {
					path.push('/');
					path.push_str(&pointer_token(key));
				}
				serde_path_to_error::Segment::Enum { .. }
				| serde_path_to_error::Segment::Unknown => {}
			}
		}
		field_error(path, e.into_inner())
	})
}

fn object<'a>(v: &'a Value, at: &str) -> Result<&'a Map<String, Value>, WireError> {
	v.as_object()
		.ok_or_else(|| field_error(at, "expected an object"))
}

fn field<'a>(obj: &'a Map<String, Value>, at: &str, name: &str) -> Result<&'a Value, WireError> {
	obj.get(name)
		.ok_or_else(|| field_error(format!("{at}/{name}"), "missing field"))
}

fn string<'a>(obj: &'a Map<String, Value>, at: &str, name: &str) -> Result<&'a str, WireError> {
	field(obj, at, name)?
		.as_str()
		.ok_or_else(|| field_error(format!("{at}/{name}"), "expected a string"))
}

fn bounded_string(
	obj: &Map<String, Value>,
	at: &str,
	name: &str,
	max_chars: usize,
) -> Result<String, WireError> {
	let s = string(obj, at, name)?;
	if s.chars().count() > max_chars {
		return Err(field_error(
			format!("{at}/{name}"),
			format_args!("longer than {max_chars} characters"),
		));
	}
	Ok(s.to_owned())
}

fn dec_field<T: DecInt>(obj: &Map<String, Value>, at: &str, name: &str) -> Result<T, WireError> {
	let s = string(obj, at, name)?;
	T::from_dec(s)
		.map_err(|e| field_error(format!("{at}/{name}"), format_args!("{e} for {}", T::NAME)))
}

#[derive(Deserialize)]
struct BookData {
	bids: Vec<BookLevel>,
	asks: Vec<BookLevel>,
}

#[derive(Deserialize)]
struct TradesData {
	trades: Vec<Trade>,
}

#[derive(Deserialize)]
struct CandlesData {
	candles: Vec<Candle>,
}

#[derive(Deserialize)]
struct CandleData {
	candle: Candle,
}

#[derive(Deserialize)]
struct DepositData {
	asset: Asset,
	#[serde(with = "dec")]
	amount: u128,
	#[serde(with = "dec")]
	block: u32,
}

const DATA: &str = "/data";

fn parse_data(
	channel: ChannelName,
	snapshot: bool,
	data: &Value,
) -> Result<ChannelData, WireError> {
	Ok(match (channel, snapshot) {
		(ChannelName::Book, _) => {
			let BookData { bids, asks } = decode(data, DATA)?;
			ChannelData::Book { bids, asks }
		}
		(ChannelName::Trades, _) => {
			let TradesData { trades } = decode(data, DATA)?;
			ChannelData::Trades { trades }
		}
		(ChannelName::Candles, true) => {
			let CandlesData { candles } = decode(data, DATA)?;
			ChannelData::CandlesSnapshot { candles }
		}
		(ChannelName::Candles, false) => {
			let CandleData { candle } = decode(data, DATA)?;
			ChannelData::Candle { candle }
		}
		(ChannelName::Account, true) => ChannelData::AccountSnapshot(decode(data, DATA)?),
		(ChannelName::Account, false) => ChannelData::Account(parse_account_update(data)?),
		(ChannelName::Status, _) => ChannelData::Status(decode(data, DATA)?),
	})
}

fn parse_account_update(data: &Value) -> Result<AccountUpdate, WireError> {
	let obj = object(data, DATA)?;
	let payload = |name: &str| field(obj, DATA, name).map(|v| (v, format!("{DATA}/{name}")));
	Ok(match string(obj, DATA, "kind")? {
		"order" => {
			let (v, at) = payload("order")?;
			AccountUpdate::Order {
				order: decode(v, &at)?,
			}
		}
		"fill" => {
			let (v, at) = payload("fill")?;
			AccountUpdate::Fill {
				fill: decode(v, &at)?,
			}
		}
		"balance" => {
			let (v, at) = payload("balance")?;
			AccountUpdate::Balance {
				balance: decode(v, &at)?,
			}
		}
		"withdrawal" => {
			let (v, at) = payload("withdrawal")?;
			AccountUpdate::Withdrawal {
				withdrawal: decode(v, &at)?,
			}
		}
		"deposit" => {
			let DepositData {
				asset,
				amount,
				block,
			} = decode(data, DATA)?;
			AccountUpdate::Deposit {
				asset,
				amount,
				block,
			}
		}
		"agentApproved" => {
			let (v, at) = payload("agent")?;
			AccountUpdate::AgentApproved {
				agent: decode(v, &at)?,
			}
		}
		"agentRevoked" => {
			let (v, at) = payload("agentId")?;
			AccountUpdate::AgentRevoked {
				agent_id: decode(v, &at)?,
			}
		}
		other => return Err(WireError::UnknownKind(other.to_owned())),
	})
}

impl ServerMessage {
	/// Parses a server message: `type` picks the shape, then `channel` (and `kind` for account
	/// updates) picks the `data` variant. A message with no `type` and the `op` `"result"` is
	/// the answer to a request.
	pub fn parse(v: &Value) -> Result<ServerMessage, WireError> {
		let obj = object(v, "")?;
		if !obj.contains_key("type") && obj.get("op").and_then(Value::as_str) == Some(OP_RESULT) {
			return decode(v, "").map(ServerMessage::Result);
		}
		match string(obj, "", "type")? {
			kind @ ("snapshot" | "update") => {
				let name = string(obj, "", "channel")?;
				let channel = ChannelName::from_wire(name)
					.ok_or_else(|| WireError::UnknownChannel(name.to_owned()))?;
				let key = bounded_string(obj, "", "key", MAX_KEY_CHARS)?;
				let seq = dec_field(obj, "", "seq")?;
				let snapshot = kind == "snapshot";
				let data = parse_data(channel, snapshot, field(obj, "", "data")?)?;
				Ok(if snapshot {
					ServerMessage::Snapshot {
						channel,
						key,
						seq,
						data,
					}
				} else {
					ServerMessage::Update {
						channel,
						key,
						seq,
						data,
					}
				})
			}
			"error" => {
				let code = bounded_string(obj, "", "code", MAX_CODE_CHARS)?;
				let code = ErrorCode::ALL
					.into_iter()
					.find(|c| c.as_str() == code)
					.ok_or_else(|| field_error("/code", format_args!("unknown code {code:?}")))?;
				let op = bounded_string(obj, "", "op", MAX_OP_CHARS)?;
				let key = match obj.get("key") {
					Some(_) => Some(bounded_string(obj, "", "key", MAX_KEY_CHARS)?),
					None => None,
				};
				Ok(ServerMessage::Error { code, op, key })
			}
			"ping" => Ok(ServerMessage::Ping {
				server_time_ms: dec_field(obj, "", "serverTimeMs")?,
			}),
			other => Err(WireError::UnknownType(other.to_owned())),
		}
	}
}

#[cfg(test)]
mod tests;
