//! Wire objects and enums. Integers travel as decimal strings, addresses as EIP-55, and optional fields are absent, never `null`.

use super::{
	address::WireAddress,
	ints::{dec, opt_dec},
};
use chainport::Timeout;
use clob_engine_core::{OrderKind, Side, StopKind, TimeInForce};
use serde::{Deserialize, Deserializer, Serialize};

/// `#[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]`
/// for an optional field that is not an integer: an absent field is `None`, a present one must
/// hold a value, and `null` is rejected (the contract never sends it).
pub(crate) fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
	D: Deserializer<'de>,
	T: Deserialize<'de>,
{
	T::deserialize(d).map(Some)
}

/// `side` and `takerSide`.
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
pub enum SideName {
	/// Buys base with quote.
	Buy,
	/// Sells base for quote.
	Sell,
}

impl From<Side> for SideName {
	fn from(side: Side) -> Self {
		match side {
			Side::Buy => SideName::Buy,
			Side::Sell => SideName::Sell,
		}
	}
}

/// A fill's `liquidity`.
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
pub enum Liquidity {
	/// The order was resting in the book.
	Maker,
	/// The order was the incoming one.
	Taker,
}

/// An order's `orderType`. `stopLimit` and `stopMarket` are stops that have not run: a stop
/// that runs becomes a `limit` or `market` order under the same id.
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
pub enum OrderTypeName {
	/// A limit order.
	Limit,
	/// A market order.
	Market,
	/// A stop that will become a limit order.
	StopLimit,
	/// A stop that will become a market order.
	StopMarket,
}

impl From<StopKind> for OrderTypeName {
	fn from(kind: StopKind) -> Self {
		match kind {
			StopKind::Limit => OrderTypeName::StopLimit,
			StopKind::Market => OrderTypeName::StopMarket,
		}
	}
}

impl From<OrderKind> for OrderTypeName {
	fn from(kind: OrderKind) -> Self {
		match kind {
			OrderKind::Limit => OrderTypeName::Limit,
			OrderKind::Market => OrderTypeName::Market,
		}
	}
}

/// An order's `tif`: `"gtc"`, `"ioc"`, `"postOnly"`, or `"fok"`.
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
pub enum TifName {
	/// Good till cancelled: the unfilled rest goes on the book.
	Gtc,
	/// Immediate or cancel: the unfilled rest is cancelled.
	Ioc,
	/// Rests without taking: rejected if it would cross the book.
	PostOnly,
	/// Fill or kill: fills completely on arrival or is rejected.
	Fok,
}

impl From<TimeInForce> for TifName {
	fn from(tif: TimeInForce) -> Self {
		match tif {
			TimeInForce::Gtc => TifName::Gtc,
			TimeInForce::Ioc => TifName::Ioc,
			TimeInForce::PostOnly => TifName::PostOnly,
			TimeInForce::Fok => TifName::Fok,
		}
	}
}

/// The chain's `mode`.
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
pub enum ModeName {
	/// The exchange is running.
	Active,
	/// The exchange is draining and refuses new orders.
	Draining,
	/// The exchange is frozen.
	Frozen,
}

/// An order's `status`. `pending` is a stop waiting for its trigger: it is among the account's
/// open orders and never in the book.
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
pub enum OrderStatus {
	/// Open with nothing filled.
	Open,
	/// Open with part of the quantity filled.
	PartiallyFilled,
	/// Filled completely.
	Filled,
	/// Cancelled; `Order::reason` may say why.
	Cancelled,
	/// Refused; `Order::reason` may say why.
	Rejected,
	/// A stop waiting for its trigger.
	Pending,
}

/// A withdrawal's `status`.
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
pub enum WithdrawalStatus {
	/// Unanswered.
	Pending,
	/// Answered with a payout (`paid` below `amount` is a partial answer).
	Paid,
	/// A zero answer settled (`WithdrawRejected`).
	Rejected,
	/// The transfer failed and the ledger was credited back (`WithdrawFailed`).
	Failed,
	/// Unanswered from an older epoch, reapable.
	Dead,
}

/// An asset's `kind`.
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
pub enum AssetKindName {
	/// The chain's native coin.
	Native,
	/// A token other than the native coin, named by an asset id.
	Asset,
}

/// A candle interval. Buckets are aligned to the Unix epoch, so `1d` buckets are UTC days.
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
pub enum Interval {
	/// One minute.
	#[serde(rename = "1m")]
	M1,
	/// Five minutes.
	#[serde(rename = "5m")]
	M5,
	/// One hour.
	#[serde(rename = "1h")]
	H1,
	/// One day.
	#[serde(rename = "1d")]
	D1,
}

impl Interval {
	/// Every interval, shortest first.
	pub const ALL: [Interval; 4] = [Interval::M1, Interval::M5, Interval::H1, Interval::D1];

	/// The bucket length in seconds.
	pub fn seconds(self) -> u64 {
		match self {
			Interval::M1 => 60,
			Interval::M5 => 300,
			Interval::H1 => 3_600,
			Interval::D1 => 86_400,
		}
	}

	/// The wire name: `1m`, `5m`, `1h`, or `1d`.
	pub fn as_str(self) -> &'static str {
		match self {
			Interval::M1 => "1m",
			Interval::M5 => "5m",
			Interval::H1 => "1h",
			Interval::D1 => "1d",
		}
	}
}

/// `{ kind, assetId?, symbol, decimals, token }`; `token` is the ERC-20 precompile address,
/// zero for native.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
	/// Native coin or token.
	pub kind: AssetKindName,
	/// Id of the asset; left out for the native coin.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub asset_id: Option<u32>,
	/// Ticker symbol.
	pub symbol: String,
	/// Decimal places between raw units and one whole coin.
	#[serde(with = "dec")]
	pub decimals: u8,
	/// Token contract address; zero for the native coin.
	pub token: WireAddress,
}

/// An `Asset` with its chain metadata, as `GET /v1/assets` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetInfo {
	/// The asset itself; its fields are written inline.
	#[serde(flatten)]
	pub asset: Asset,
	/// Smallest balance the chain keeps, in raw units.
	#[serde(with = "dec")]
	pub min_balance: u128,
	/// The custody reserve of this asset.
	#[serde(with = "dec")]
	pub reserve: u128,
	/// Whether the asset is listed.
	pub listed: bool,
}

/// A market and its trading rules, as `GET /v1/markets` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Market {
	/// Market id.
	#[serde(with = "dec")]
	pub id: u32,
	/// The asset that is bought and sold.
	pub base: Asset,
	/// The asset prices are paid in.
	pub quote: Asset,
	/// Raw quote units one lot costs per price tick.
	#[serde(with = "dec")]
	pub tick_size: u128,
	/// Raw base units in one lot.
	#[serde(with = "dec")]
	pub lot_size: u128,
	/// Fee of the resting side, in basis points of what it receives.
	#[serde(with = "dec")]
	pub maker_fee_bps: u16,
	/// Fee of the incoming side, in basis points of what it receives.
	#[serde(with = "dec")]
	pub taker_fee_bps: u16,
	/// Whether the market takes new orders.
	pub enabled: bool,
	/// Price set when the market was listed, in ticks.
	#[serde(with = "dec")]
	pub initial_price_ticks: u64,
	/// The price band around the reference price, in basis points; 0 disables that side.
	#[serde(with = "dec")]
	pub band_up_bps: u16,
	/// How far below the reference price a sell may go, in basis points; 0 disables the check.
	#[serde(with = "dec")]
	pub band_down_bps: u16,
	/// Resting orders allowed per account in this market.
	#[serde(with = "dec")]
	pub max_open_orders: u32,
	/// Last price in ticks; left out when there is none.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub last_price_ticks: Option<u64>,
	/// Price change over 24 hours in basis points; left out when there is none.
	#[serde(
		rename = "change24hBps",
		default,
		with = "opt_dec",
		skip_serializing_if = "Option::is_none"
	)]
	pub change24h_bps: Option<i32>,
}

/// One order of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Order {
	/// Order id.
	#[serde(with = "dec")]
	pub order_id: u64,
	/// Nonce the order was signed with.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Market id.
	#[serde(with = "dec")]
	pub market: u32,
	/// Buy or sell.
	pub side: SideName,
	/// Limit, market, or a stop that has not run.
	pub order_type: OrderTypeName,
	/// Time in force.
	pub tif: TifName,
	/// A stop's trigger price; absent for any other order, and once the stop has run.
	#[serde(with = "opt_dec", default, skip_serializing_if = "Option::is_none")]
	pub trigger_ticks: Option<u64>,
	/// Limit price in ticks; 0 for a market order.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Quantity in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Quantity filled so far, in lots.
	#[serde(with = "dec")]
	pub filled_lots: u64,
	/// Where the order is in its life.
	pub status: OrderStatus,
	/// A `CancelReason` in camelCase, `epochReset`, or a reject code.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub reason: Option<String>,
	/// Unix seconds.
	#[serde(with = "dec")]
	pub created_at: u64,
}

/// One fill of one of the account's orders; `fee` is in the asset the side receives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fill {
	/// Id of the filled order.
	#[serde(with = "dec")]
	pub order_id: u64,
	/// Nonce of the filled order.
	#[serde(with = "dec")]
	pub nonce: u64,
	/// Market id.
	#[serde(with = "dec")]
	pub market: u32,
	/// Side of the filled order.
	pub side: SideName,
	/// Whether the order was maker or taker.
	pub liquidity: Liquidity,
	/// Trade price in ticks.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Filled quantity in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Fee in raw units of the asset received.
	#[serde(with = "dec")]
	pub fee: u128,
	/// Unix seconds.
	#[serde(with = "dec")]
	pub time: u64,
}

/// One public trade of a market.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trade {
	/// Trade id.
	#[serde(with = "dec")]
	pub id: u64,
	/// Trade price in ticks.
	#[serde(with = "dec")]
	pub price_ticks: u64,
	/// Traded quantity in lots.
	#[serde(with = "dec")]
	pub qty_lots: u64,
	/// Side of the incoming order.
	pub taker_side: SideName,
	/// Unix seconds.
	#[serde(with = "dec")]
	pub time: u64,
}

/// `t` is the bucket start in Unix seconds, `o` to `c` are ticks, and `v` is lots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candle {
	/// Bucket start, Unix seconds.
	#[serde(with = "dec")]
	pub t: u64,
	/// Open price in ticks.
	#[serde(with = "dec")]
	pub o: u64,
	/// High price in ticks.
	#[serde(with = "dec")]
	pub h: u64,
	/// Low price in ticks.
	#[serde(with = "dec")]
	pub l: u64,
	/// Close price in ticks.
	#[serde(with = "dec")]
	pub c: u64,
	/// Volume in lots.
	#[serde(with = "dec")]
	pub v: u128,
}

/// Raw units as the engine sees them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
	/// The asset held.
	pub asset: Asset,
	/// Free amount, in raw units.
	#[serde(with = "dec")]
	pub available: u128,
	/// Amount locked, in raw units.
	#[serde(with = "dec")]
	pub locked: u128,
}

/// One withdraw request of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Withdrawal {
	/// Withdraw request id, assigned on chain.
	#[serde(with = "dec")]
	pub id: u64,
	/// The asset withdrawn.
	pub asset: Asset,
	/// Requested amount, in raw units.
	#[serde(with = "dec")]
	pub amount: u128,
	/// Amount paid, in raw units; left out when none is reported.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub paid: Option<u128>,
	/// Where the request stands.
	pub status: WithdrawalStatus,
	/// Unix seconds.
	#[serde(with = "dec")]
	pub requested_at: u64,
	/// Block of the request.
	#[serde(with = "dec")]
	pub requested_at_block: u32,
	/// Settlement epoch of the request.
	#[serde(with = "dec")]
	pub epoch: u32,
	/// `requestedAtBlock + withdrawTimeout`.
	#[serde(with = "dec")]
	pub force_withdrawable_at_block: u32,
}

/// What `drainingUntil`, `withdrawTimeout`, and a withdrawal's `forceWithdrawableAtBlock` count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeadlineUnit {
	/// Unix seconds, and seconds for a length.
	Seconds,
}

impl DeadlineUnit {
	/// The unit of `timeout`, or `None` for blocks, which the wire does not name.
	pub fn of(timeout: Timeout) -> Option<DeadlineUnit> {
		match timeout {
			Timeout::Blocks(_) => None,
			Timeout::Seconds(_) => Some(DeadlineUnit::Seconds),
		}
	}
}

/// `GET /v1/status` and the `status` channel. Deadlines are blocks unless `deadlineUnit` says
/// otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
	/// Whether the exchange is active, draining, or frozen.
	pub mode: ModeName,
	/// Draining deadline, in the unit `deadline_unit` gives; left out when there is none.
	#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
	pub draining_until: Option<u32>,
	/// Settlement epoch; an unfreeze starts the next one.
	#[serde(with = "dec")]
	pub epoch: u32,
	/// The operator account; left out when none is set.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub operator: Option<WireAddress>,
	/// The treasury account; left out when none is set.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub treasury: Option<WireAddress>,
	/// The account fees are paid to; left out when none is set.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub fee_account: Option<WireAddress>,
	/// Id of the last settlement batch.
	#[serde(with = "dec")]
	pub last_batch_id: u64,
	/// Block of the last settlement batch.
	#[serde(with = "dec")]
	pub last_batch_block: u32,
	/// Number of live withdraw requests.
	#[serde(with = "dec")]
	pub live_withdrawals: u32,
	/// How long the chain lets a withdraw request wait, in the unit `deadline_unit` gives.
	#[serde(with = "dec")]
	pub withdraw_timeout: u32,
	/// Unit of the deadlines; left out when they count blocks.
	#[serde(
		default,
		deserialize_with = "present",
		skip_serializing_if = "Option::is_none"
	)]
	pub deadline_unit: Option<DeadlineUnit>,
	/// Whether the engine is healthy.
	pub engine_healthy: bool,
	/// The server's clock, Unix milliseconds.
	#[serde(with = "dec")]
	pub server_time_ms: u64,
}

/// The EIP-712 domain, as `GET /v1/domain` serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Domain {
	/// Domain name.
	pub name: String,
	/// Domain version.
	pub version: String,
	/// EVM chain id.
	#[serde(with = "dec")]
	pub chain_id: u64,
	/// The account that holds custody.
	pub verifying_contract: WireAddress,
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde::de::DeserializeOwned;
	use serde_json::{json, Value};

	fn names<T: Serialize>(values: &[T]) -> Vec<String> {
		values
			.iter()
			.map(|v| match serde_json::to_value(v).unwrap() {
				Value::String(s) => s,
				other => panic!("not a string: {other}"),
			})
			.collect()
	}

	fn decode<T: DeserializeOwned>(v: Value) -> Result<T, serde_json::Error> {
		serde_json::from_value(v)
	}

	#[test]
	fn enum_names_follow_the_contract() {
		assert_eq!(names(&[SideName::Buy, SideName::Sell]), ["buy", "sell"]);
		assert_eq!(
			names(&[Liquidity::Maker, Liquidity::Taker]),
			["maker", "taker"]
		);
		assert_eq!(
			names(&[
				OrderTypeName::Limit,
				OrderTypeName::Market,
				OrderTypeName::StopLimit,
				OrderTypeName::StopMarket,
			]),
			["limit", "market", "stopLimit", "stopMarket"]
		);
		assert_eq!(
			names(&[TifName::Gtc, TifName::Ioc, TifName::PostOnly]),
			["gtc", "ioc", "postOnly"]
		);
		assert_eq!(
			names(&[ModeName::Active, ModeName::Draining, ModeName::Frozen]),
			["active", "draining", "frozen"]
		);
		assert_eq!(
			names(&[
				OrderStatus::Open,
				OrderStatus::PartiallyFilled,
				OrderStatus::Filled,
				OrderStatus::Cancelled,
				OrderStatus::Rejected,
				OrderStatus::Pending,
			]),
			[
				"open",
				"partiallyFilled",
				"filled",
				"cancelled",
				"rejected",
				"pending"
			]
		);
		assert_eq!(
			names(&[
				WithdrawalStatus::Pending,
				WithdrawalStatus::Paid,
				WithdrawalStatus::Rejected,
				WithdrawalStatus::Failed,
				WithdrawalStatus::Dead,
			]),
			["pending", "paid", "rejected", "failed", "dead"]
		);
		assert_eq!(
			names(&[AssetKindName::Native, AssetKindName::Asset]),
			["native", "asset"]
		);
		assert!(decode::<TifName>(json!("post_only")).is_err());
		assert!(decode::<SideName>(json!("Buy")).is_err());
	}

	#[test]
	fn intervals_have_names_and_lengths() {
		assert_eq!(names(&Interval::ALL), ["1m", "5m", "1h", "1d"]);
		assert_eq!(
			Interval::ALL.map(Interval::seconds),
			[60, 300, 3_600, 86_400]
		);
		for i in Interval::ALL {
			assert_eq!(decode::<Interval>(json!(i.as_str())).unwrap(), i);
			assert_eq!(names(&[i]), [i.as_str()]);
		}
		let mut sorted = Interval::ALL;
		sorted.sort();
		assert_eq!(sorted, Interval::ALL, "ALL is shortest first");
		for bad in ["2m", "1M", "m1", ""] {
			assert!(decode::<Interval>(json!(bad)).is_err(), "{bad}");
		}
	}

	#[test]
	fn core_enums_map_to_wire_names() {
		assert_eq!(SideName::from(Side::Buy), SideName::Buy);
		assert_eq!(SideName::from(Side::Sell), SideName::Sell);
		assert_eq!(OrderTypeName::from(OrderKind::Limit), OrderTypeName::Limit);
		assert_eq!(
			OrderTypeName::from(OrderKind::Market),
			OrderTypeName::Market
		);
		assert_eq!(
			OrderTypeName::from(StopKind::Limit),
			OrderTypeName::StopLimit
		);
		assert_eq!(
			OrderTypeName::from(StopKind::Market),
			OrderTypeName::StopMarket
		);
		assert_eq!(TifName::from(TimeInForce::Gtc), TifName::Gtc);
		assert_eq!(TifName::from(TimeInForce::Ioc), TifName::Ioc);
		assert_eq!(TifName::from(TimeInForce::PostOnly), TifName::PostOnly);
	}

	fn native() -> Asset {
		Asset {
			kind: AssetKindName::Native,
			asset_id: None,
			symbol: "UNIT".into(),
			decimals: 18,
			token: WireAddress([0; 20]),
		}
	}

	fn market() -> Market {
		Market {
			id: u32::MAX,
			base: Asset {
				kind: AssetKindName::Asset,
				asset_id: Some(7),
				..native()
			},
			quote: native(),
			tick_size: u128::MAX,
			lot_size: 1,
			maker_fee_bps: 2,
			taker_fee_bps: 5,
			enabled: true,
			initial_price_ticks: 1_250,
			band_up_bps: 1_000,
			band_down_bps: 1_000,
			max_open_orders: 200,
			last_price_ticks: None,
			change24h_bps: None,
		}
	}

	#[test]
	fn optional_fields_are_absent_never_null() {
		let quiet = serde_json::to_value(market()).unwrap();
		assert!(quiet.get("lastPriceTicks").is_none());
		assert!(quiet.get("change24hBps").is_none());
		assert!(quiet["quote"].get("assetId").is_none());
		assert_eq!(quiet["base"]["assetId"], "7");
		assert_eq!(decode::<Market>(quiet.clone()).unwrap(), market());

		let traded = Market {
			last_price_ticks: Some(1_251),
			change24h_bps: Some(i32::MIN),
			..market()
		};
		let loud = serde_json::to_value(&traded).unwrap();
		assert_eq!(loud["change24hBps"], "-2147483648");
		assert_eq!(loud["lastPriceTicks"], "1251");
		assert_eq!(loud["tickSize"], u128::MAX.to_string());
		assert_eq!(decode::<Market>(loud.clone()).unwrap(), traded);

		for field in ["lastPriceTicks", "change24hBps"] {
			let mut v = loud.clone();
			v[field] = Value::Null;
			assert!(decode::<Market>(v).is_err(), "{field}");
		}
		let mut snake = loud.clone();
		let object = snake.as_object_mut().unwrap();
		let change = object.remove("change24hBps").unwrap();
		object.insert("change24HBps".into(), change);
		assert_eq!(decode::<Market>(snake).unwrap().change24h_bps, None);

		let status = json!({
			"mode": "frozen", "epoch": "1", "operator": null, "lastBatchId": "0",
			"lastBatchBlock": "0", "liveWithdrawals": "0", "withdrawTimeout": "600",
			"engineHealthy": false, "serverTimeMs": "0"
		});
		assert!(decode::<Status>(status.clone()).is_err());
		let mut without = status;
		without.as_object_mut().unwrap().remove("operator");
		let parsed = decode::<Status>(without).unwrap();
		assert_eq!(
			(parsed.operator, parsed.treasury, parsed.fee_account),
			(None, None, None)
		);

		let order = json!({
			"orderId": "1", "nonce": "2", "market": "0", "side": "buy", "orderType": "limit",
			"tif": "gtc", "priceTicks": "1", "qtyLots": "1", "filledLots": "0",
			"status": "open", "reason": null, "createdAt": "0"
		});
		assert!(decode::<Order>(order).is_err());
	}

	#[test]
	fn asset_info_flattens_its_asset() {
		let info = AssetInfo {
			asset: Asset {
				kind: AssetKindName::Asset,
				asset_id: Some(u32::MAX),
				symbol: "NEW".into(),
				decimals: 6,
				token: WireAddress([0xFF; 20]),
			},
			min_balance: 1_000,
			reserve: u128::MAX,
			listed: false,
		};
		let v = serde_json::to_value(&info).unwrap();
		assert_eq!(
			v,
			json!({
				"kind": "asset", "assetId": "4294967295", "symbol": "NEW", "decimals": "6",
				"token": WireAddress([0xFF; 20]).to_checksum(), "minBalance": "1000",
				"reserve": u128::MAX.to_string(), "listed": false
			})
		);
		assert_eq!(decode::<AssetInfo>(v).unwrap(), info);
	}

	#[test]
	fn integers_are_strings_on_the_wire() {
		let candle = Candle {
			t: 1,
			o: 2,
			h: 3,
			l: 4,
			c: 5,
			v: u128::MAX,
		};
		let v = serde_json::to_value(candle).unwrap();
		assert_eq!(
			v,
			json!({ "t": "1", "o": "2", "h": "3", "l": "4", "c": "5", "v": u128::MAX.to_string() })
		);
		let mut number = v.clone();
		number["t"] = json!(1);
		assert!(decode::<Candle>(number).is_err());
		let mut padded = v;
		padded["o"] = json!("02");
		assert!(decode::<Candle>(padded).is_err());
	}
}
