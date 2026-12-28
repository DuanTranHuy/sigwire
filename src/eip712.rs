//! EIP-712 typed data for signed orders, stop orders, cancels, cancel-alls, amends, and agent
//! approvals and revocations.
//!
//! - Domain: `{ name: "Clob", version: "1", chainId: EVMChainId, verifyingContract: custody }`,
//!   with no salt. The chain's adapter reads both (`ClobDomain`).
//! - The `sol!` structs generate the type strings, so none is written by hand. The `*_TYPE`
//!   constants pin them, and golden vectors pin the digests.
//! - The signature is `r ++ s ++ v` with `v` in {0, 1, 27, 28}; any other `v` is malformed.
//!   High-s signatures are accepted and recover the same signer: an order is identified by
//!   `(account, nonce)`, so a second encoding of one signature hits `NonceReused`, and a
//!   cancel only ever cancels once.
//! - An agent signature is P-256 ECDSA over `SHA-256(digest)`, `r ++ s`, by the 65-byte
//!   uncompressed SEC1 key it names. High and low `s` are both accepted: the consumed nonce,
//!   not the signature, prevents replay. It yields `Signer::Agent(keccak256(key))`; the core
//!   decides whether that agent holds a live grant for the account.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{Eip712Domain, SolStruct};
use andvari::{ApproveAgent, RevokeAgent};
use chainport::ClobDomain;
use clob_engine_core::{
	AccountId, AgentId, AgentKey, Amend, CancelAll, CancelOrder, CancelTarget, OrderKind,
	PlaceOrder, PlaceStop, Side, Signer, StopKind, TimeInForce,
};
use clob_primitives::MarketId;
use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// Private so the generated `Order` never clashes with the core's types.
mod typed {
	alloy_sol_types::sol! {
		struct Order { address account; uint32 market; uint8 side; uint8 orderType; uint8 tif; uint64 priceTicks; uint64 qtyLots; uint64 nonce; uint64 expiry; }
		struct Cancel { address account; uint32 market; uint64 nonce; }
		struct CancelAll { address account; uint32 market; uint64 nonce; }
		struct ApproveAgent { address account; uint8 keyType; bytes agentKey; uint64 expiry; uint64 nonce; }
		struct RevokeAgent { address account; bytes agentKey; uint64 nonce; }
		struct Amend { address account; uint32 market; uint64 orderNonce; uint64 priceTicks; uint64 qtyLots; uint64 nonce; uint64 expiry; }
		struct StopOrder { address account; uint32 market; uint8 side; uint8 orderType; uint64 triggerTicks; uint64 priceTicks; uint64 qtyLots; uint64 nonce; uint64 expiry; }
	}
}

/// EIP-712 type string of `Order`.
pub const ORDER_TYPE: &str = "Order(address account,uint32 market,uint8 side,uint8 orderType,uint8 tif,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)";
/// EIP-712 type string of `Cancel`.
pub const CANCEL_TYPE: &str = "Cancel(address account,uint32 market,uint64 nonce)";
/// EIP-712 type string of `CancelAll`.
pub const CANCEL_ALL_TYPE: &str = "CancelAll(address account,uint32 market,uint64 nonce)";
/// EIP-712 type string of `ApproveAgent`.
pub const APPROVE_AGENT_TYPE: &str =
	"ApproveAgent(address account,uint8 keyType,bytes agentKey,uint64 expiry,uint64 nonce)";
/// EIP-712 type string of `RevokeAgent`.
pub const REVOKE_AGENT_TYPE: &str = "RevokeAgent(address account,bytes agentKey,uint64 nonce)";
/// EIP-712 type string of `Amend`.
pub const AMEND_TYPE: &str = "Amend(address account,uint32 market,uint64 orderNonce,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)";
/// EIP-712 type string of `StopOrder`.
pub const STOP_ORDER_TYPE: &str = "StopOrder(address account,uint32 market,uint8 side,uint8 orderType,uint64 triggerTicks,uint64 priceTicks,uint64 qtyLots,uint64 nonce,uint64 expiry)";

/// The only `keyType`: P-256.
pub const KEY_TYPE_P256: u8 = 1;

/// The `CancelAll.market` that means every market.
pub const ALL_MARKETS: u32 = u32::MAX;

/// The EIP-712 domain `name`.
pub const DOMAIN_NAME: &str = "Clob";
/// The EIP-712 domain `version`.
pub const DOMAIN_VERSION: &str = "1";

/// A signed order's typed-data message, field for field. The enum codes stay raw here:
/// `verify_order` maps them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OrderMessage {
	/// The account the order is for.
	pub account: [u8; 20],
	/// Market id.
	pub market: u32,
	/// 0 buy, 1 sell.
	pub side: u8,
	/// 0 limit, 1 market.
	pub order_type: u8,
	/// 0 GTC, 1 IOC, 2 post-only, 3 fill-or-kill.
	pub tif: u8,
	/// Limit price in ticks; 0 for a market order.
	pub price_ticks: u64,
	/// Quantity in lots.
	pub qty_lots: u64,
	/// Used once per account; it later names the order in a cancel or amend.
	pub nonce: u64,
	/// Unix milliseconds.
	pub expiry: u64,
}

/// A signed cancel's typed-data message. `nonce` names the order to cancel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CancelMessage {
	/// The account that owns the order.
	pub account: [u8; 20],
	/// Market id of the order.
	pub market: u32,
	/// Nonce the order to cancel was placed with.
	pub nonce: u64,
}

/// A signed cancel-all's typed-data message. `market` is a market id, or `ALL_MARKETS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CancelAllMessage {
	/// The account whose orders are cancelled.
	pub account: [u8; 20],
	/// Market id, or `ALL_MARKETS`.
	pub market: u32,
	/// The cancel-all's own nonce, for replay protection.
	pub nonce: u64,
}

/// A signed agent approval's typed-data message. Only the account's wallet may sign it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ApproveAgentMessage {
	/// The account granting the agent.
	pub account: [u8; 20],
	/// 1 is P-256; any other value is malformed.
	pub key_type: u8,
	/// 65-byte uncompressed SEC1 P-256 key.
	pub agent_key: AgentKey,
	/// Unix milliseconds.
	pub expiry: u64,
	/// Replay-protection nonce, used up like an order's.
	pub nonce: u64,
}

impl ApproveAgentMessage {
	/// The EIP-712 signing hash.
	pub fn digest(&self, d: &ClobDomain) -> [u8; 32] {
		typed::ApproveAgent {
			account: Address::from(self.account),
			keyType: self.key_type,
			agentKey: Bytes::copy_from_slice(&self.agent_key),
			expiry: self.expiry,
			nonce: self.nonce,
		}
		.eip712_signing_hash(&eip712(d))
		.0
	}
}

/// A signed agent revocation's typed-data message, signed by the wallet or by that agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RevokeAgentMessage {
	/// The account whose grant is removed.
	pub account: [u8; 20],
	/// Public key of the agent to revoke: 65-byte uncompressed SEC1 P-256.
	pub agent_key: AgentKey,
	/// Replay-protection nonce, used up like an order's.
	pub nonce: u64,
}

impl RevokeAgentMessage {
	/// The EIP-712 signing hash.
	pub fn digest(&self, d: &ClobDomain) -> [u8; 32] {
		typed::RevokeAgent {
			account: Address::from(self.account),
			agentKey: Bytes::copy_from_slice(&self.agent_key),
			nonce: self.nonce,
		}
		.eip712_signing_hash(&eip712(d))
		.0
	}
}

/// A signed amend's typed-data message. `order_nonce` names the resting order by the nonce it
/// was placed with, `qty_lots` is its new remaining quantity, and `nonce` is the amend's own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AmendMessage {
	/// The account that owns the order.
	pub account: [u8; 20],
	/// Market id of the resting order.
	pub market: u32,
	/// Nonce the resting order was placed with.
	pub order_nonce: u64,
	/// New limit price, in ticks.
	pub price_ticks: u64,
	/// New remaining quantity, in lots.
	pub qty_lots: u64,
	/// The amend's own nonce, for replay protection.
	pub nonce: u64,
	/// Unix milliseconds.
	pub expiry: u64,
}

impl AmendMessage {
	/// The EIP-712 signing hash.
	pub fn digest(&self, d: &ClobDomain) -> [u8; 32] {
		typed::Amend {
			account: Address::from(self.account),
			market: self.market,
			orderNonce: self.order_nonce,
			priceTicks: self.price_ticks,
			qtyLots: self.qty_lots,
			nonce: self.nonce,
			expiry: self.expiry,
		}
		.eip712_signing_hash(&eip712(d))
		.0
	}
}

/// A signed stop order's typed-data message, field for field. The enum codes stay raw here:
/// `verify_stop` maps them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StopOrderMessage {
	/// The account the stop is for.
	pub account: [u8; 20],
	/// Market id.
	pub market: u32,
	/// 0 buy, 1 sell.
	pub side: u8,
	/// 0 stop-limit, 1 stop-market.
	pub order_type: u8,
	/// Price, in ticks, at which the stop runs.
	pub trigger_ticks: u64,
	/// The limit price of a stop-limit; 0 for a stop-market.
	pub price_ticks: u64,
	/// Quantity in lots.
	pub qty_lots: u64,
	/// Used once per account; it names the stop.
	pub nonce: u64,
	/// Unix milliseconds.
	pub expiry: u64,
}

impl StopOrderMessage {
	/// The EIP-712 signing hash.
	pub fn digest(&self, d: &ClobDomain) -> [u8; 32] {
		typed::StopOrder {
			account: Address::from(self.account),
			market: self.market,
			side: self.side,
			orderType: self.order_type,
			triggerTicks: self.trigger_ticks,
			priceTicks: self.price_ticks,
			qtyLots: self.qty_lots,
			nonce: self.nonce,
			expiry: self.expiry,
		}
		.eip712_signing_hash(&eip712(d))
		.0
	}
}

/// How a message is signed: by the account's wallet (`r ++ s ++ v`), or by an agent key
/// (`r ++ s` over `SHA-256(digest)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Auth {
	/// The wallet's 65-byte `r ++ s ++ v` signature.
	Wallet([u8; 65]),
	/// An agent key's signature over `SHA-256(digest)`.
	Agent {
		/// The agent's 65-byte uncompressed SEC1 public key.
		key: AgentKey,
		/// 64-byte `r ++ s` P-256 signature.
		sig: [u8; 64],
	},
}

/// The full EIP-712 domain of a chain's half.
fn eip712(domain: &ClobDomain) -> Eip712Domain {
	Eip712Domain::new(
		Some(Cow::Borrowed(DOMAIN_NAME)),
		Some(Cow::Borrowed(DOMAIN_VERSION)),
		Some(U256::from(domain.chain_id)),
		Some(Address::from(domain.verifying_contract)),
		None,
	)
}

/// The domain separator, `hashStruct(EIP712Domain)`.
pub fn domain_separator(domain: &ClobDomain) -> [u8; 32] {
	eip712(domain).separator().0
}

/// Why a signed message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
	/// Not a recoverable secp256k1 signature: wrong length, a `v` outside {0, 1, 27, 28}, or
	/// an `r` or `s` out of range.
	#[error("malformed signature")]
	Malformed,
	/// `side`, `orderType`, or `tif` is outside its enum.
	#[error("enum code out of range")]
	BadEnum,
	/// The signature is valid but was made by another account.
	#[error("signer does not match the account")]
	Mismatch {
		/// The address the signature recovers to.
		recovered: [u8; 20],
	},
	/// The agent key is not an uncompressed SEC1 point on P-256 (or is the identity).
	#[error("malformed agent key")]
	BadAgentKey,
	/// The agent signature is not a valid P-256 signature by that key over this message.
	#[error("agent signature does not verify")]
	BadAgentSignature,
}

fn typed_order(m: &OrderMessage) -> typed::Order {
	typed::Order {
		account: Address::from(m.account),
		market: m.market,
		side: m.side,
		orderType: m.order_type,
		tif: m.tif,
		priceTicks: m.price_ticks,
		qtyLots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
	}
}

fn typed_cancel(m: &CancelMessage) -> typed::Cancel {
	typed::Cancel {
		account: Address::from(m.account),
		market: m.market,
		nonce: m.nonce,
	}
}

fn typed_cancel_all(m: &CancelAllMessage) -> typed::CancelAll {
	typed::CancelAll {
		account: Address::from(m.account),
		market: m.market,
		nonce: m.nonce,
	}
}

/// The EIP-712 signing hash of an order, `keccak256(0x1901 ++ separator ++ hashStruct)`.
pub fn order_digest(d: &ClobDomain, m: &OrderMessage) -> [u8; 32] {
	typed_order(m).eip712_signing_hash(&eip712(d)).0
}

/// The EIP-712 signing hash of a cancel.
pub fn cancel_digest(d: &ClobDomain, m: &CancelMessage) -> [u8; 32] {
	typed_cancel(m).eip712_signing_hash(&eip712(d)).0
}

/// The EIP-712 signing hash of a cancel-all.
pub fn cancel_all_digest(d: &ClobDomain, m: &CancelAllMessage) -> [u8; 32] {
	typed_cancel_all(m).eip712_signing_hash(&eip712(d)).0
}

/// A signature of exactly 65 bytes; any other length is malformed.
pub fn parse_signature(bytes: &[u8]) -> Result<[u8; 65], SigError> {
	bytes.try_into().map_err(|_| SigError::Malformed)
}

/// Recovers the address that signed `digest`.
pub fn recover_signer(digest: &[u8; 32], sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
	if !matches!(sig[64], 0 | 1 | 27 | 28) {
		return Err(SigError::Malformed);
	}
	let signature =
		alloy_primitives::Signature::from_raw_array(sig).map_err(|_| SigError::Malformed)?;
	let signer = signature
		.recover_address_from_prehash(&B256::from(*digest))
		.map_err(|_| SigError::Malformed)?;
	Ok(signer.into_array())
}

/// `keccak256(key)`: how the core names an agent.
pub fn agent_id(key: &AgentKey) -> AgentId {
	keccak256(key).0
}

/// Parses `key` as an uncompressed SEC1 P-256 point; the identity and off-curve points are
/// refused.
fn agent_verifying_key(key: &AgentKey) -> Result<VerifyingKey, SigError> {
	if key[0] != 0x04 {
		return Err(SigError::BadAgentKey);
	}
	let public = p256::PublicKey::from_sec1_bytes(key).map_err(|_| SigError::BadAgentKey)?;
	Ok(VerifyingKey::from(&public))
}

/// Checks that agent `key` signed `digest` (P-256 ECDSA over `SHA-256(digest)`, `r ++ s`) and
/// answers the agent's id. High `s` is accepted.
pub fn verify_agent(key: &AgentKey, digest: [u8; 32], sig: &[u8; 64]) -> Result<AgentId, SigError> {
	let verifying = agent_verifying_key(key)?;
	let signature = Signature::from_slice(sig).map_err(|_| SigError::BadAgentSignature)?;
	let prehash = Sha256::digest(digest);
	verifying
		.verify_prehash(&prehash, &signature)
		.map_err(|_| SigError::BadAgentSignature)?;
	Ok(agent_id(key))
}

/// Who signed `digest` for `account`: the wallet must recover to `account`; an agent need
/// only have signed (the core checks its grant).
pub fn authorize(account: [u8; 20], digest: &[u8; 32], auth: &Auth) -> Result<Signer, SigError> {
	match auth {
		Auth::Wallet(sig) => signed_by(account, digest, sig).map(|()| Signer::Account),
		Auth::Agent { key, sig } => verify_agent(key, *digest, sig).map(Signer::Agent),
	}
}

fn signed_by(account: [u8; 20], digest: &[u8; 32], sig: &[u8; 65]) -> Result<(), SigError> {
	let recovered = recover_signer(digest, sig)?;
	if recovered == account {
		Ok(())
	} else {
		Err(SigError::Mismatch { recovered })
	}
}

pub(crate) fn side(code: u8) -> Result<Side, SigError> {
	match code {
		0 => Ok(Side::Buy),
		1 => Ok(Side::Sell),
		_ => Err(SigError::BadEnum),
	}
}

pub(crate) fn order_kind(code: u8) -> Result<OrderKind, SigError> {
	match code {
		0 => Ok(OrderKind::Limit),
		1 => Ok(OrderKind::Market),
		_ => Err(SigError::BadEnum),
	}
}

pub(crate) fn stop_kind(code: u8) -> Result<StopKind, SigError> {
	match code {
		0 => Ok(StopKind::Limit),
		1 => Ok(StopKind::Market),
		_ => Err(SigError::BadEnum),
	}
}

pub(crate) fn time_in_force(code: u8) -> Result<TimeInForce, SigError> {
	match code {
		0 => Ok(TimeInForce::Gtc),
		1 => Ok(TimeInForce::Ioc),
		2 => Ok(TimeInForce::PostOnly),
		3 => Ok(TimeInForce::Fok),
		_ => Err(SigError::BadEnum),
	}
}

/// Checks that `account` signed `m` under `d` with its wallet and maps it to the core input.
/// The enum codes are checked first, so a bad code is `BadEnum` whatever the signature.
pub fn verify_order(
	d: &ClobDomain,
	m: &OrderMessage,
	sig: &[u8; 65],
) -> Result<PlaceOrder, SigError> {
	verify_order_by(d, m, &Auth::Wallet(*sig))
}

/// `verify_order` for either kind of signature; the input's `signer` says which.
pub fn verify_order_by(
	d: &ClobDomain,
	m: &OrderMessage,
	auth: &Auth,
) -> Result<PlaceOrder, SigError> {
	let placed = PlaceOrder {
		account: AccountId(m.account),
		market: m.market,
		side: side(m.side)?,
		kind: order_kind(m.order_type)?,
		tif: time_in_force(m.tif)?,
		price_ticks: m.price_ticks,
		qty_lots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
		signer: Signer::Account,
	};
	let signer = authorize(m.account, &order_digest(d, m), auth)?;
	Ok(PlaceOrder { signer, ..placed })
}

/// Checks that `account` signed `m` under `d` with its wallet and maps it to a cancel by
/// nonce.
pub fn verify_cancel(
	d: &ClobDomain,
	m: &CancelMessage,
	sig: &[u8; 65],
) -> Result<CancelOrder, SigError> {
	verify_cancel_by(d, m, &Auth::Wallet(*sig))
}

/// `verify_cancel` for either kind of signature.
pub fn verify_cancel_by(
	d: &ClobDomain,
	m: &CancelMessage,
	auth: &Auth,
) -> Result<CancelOrder, SigError> {
	let signer = authorize(m.account, &cancel_digest(d, m), auth)?;
	Ok(CancelOrder {
		account: AccountId(m.account),
		market: m.market,
		target: CancelTarget::Nonce(m.nonce),
		signer,
	})
}

/// Checks that `account` signed `m` under `d` with its wallet and maps it to the core input:
/// `ALL_MARKETS` is every market (`None`).
pub fn verify_cancel_all(
	d: &ClobDomain,
	m: &CancelAllMessage,
	sig: &[u8; 65],
) -> Result<CancelAll, SigError> {
	verify_cancel_all_by(d, m, &Auth::Wallet(*sig))
}

/// `verify_cancel_all` for either kind of signature.
pub fn verify_cancel_all_by(
	d: &ClobDomain,
	m: &CancelAllMessage,
	auth: &Auth,
) -> Result<CancelAll, SigError> {
	let signer = authorize(m.account, &cancel_all_digest(d, m), auth)?;
	let market: Option<MarketId> = (m.market != ALL_MARKETS).then_some(m.market);
	Ok(CancelAll {
		account: AccountId(m.account),
		market,
		nonce: m.nonce,
		signer,
	})
}

/// Checks that `account`'s wallet signed the approval. `keyType` must be 1 (`BadEnum`) and the
/// key a valid P-256 point (`BadAgentKey`); both are checked before the signature.
pub fn verify_approve_agent(
	d: &ClobDomain,
	m: &ApproveAgentMessage,
	sig: &[u8; 65],
) -> Result<ApproveAgent, SigError> {
	if m.key_type != KEY_TYPE_P256 {
		return Err(SigError::BadEnum);
	}
	agent_verifying_key(&m.agent_key)?;
	signed_by(m.account, &m.digest(d), sig)?;
	Ok(ApproveAgent {
		account: AccountId(m.account),
		key_type: m.key_type,
		agent_id: agent_id(&m.agent_key),
		expiry: m.expiry,
		nonce: m.nonce,
		agent_key: m.agent_key,
	})
}

/// Checks a revocation signed by the wallet or by an agent. The key it revokes must be a valid
/// P-256 point (`BadAgentKey`). Whether an agent signer may revoke that key is the core's call.
pub fn verify_revoke_agent(
	d: &ClobDomain,
	m: &RevokeAgentMessage,
	auth: &Auth,
) -> Result<RevokeAgent, SigError> {
	agent_verifying_key(&m.agent_key)?;
	let signer = authorize(m.account, &m.digest(d), auth)?;
	Ok(RevokeAgent {
		account: AccountId(m.account),
		agent_id: agent_id(&m.agent_key),
		nonce: m.nonce,
		signer,
	})
}

/// Checks an amend signed by the wallet or by an agent and maps it to the core input. Whether
/// the order exists and the agent holds a grant is the core's call.
pub fn verify_amend(d: &ClobDomain, m: &AmendMessage, auth: &Auth) -> Result<Amend, SigError> {
	let signer = authorize(m.account, &m.digest(d), auth)?;
	Ok(Amend {
		account: AccountId(m.account),
		market: m.market,
		order_nonce: m.order_nonce,
		price_ticks: m.price_ticks,
		qty_lots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
		signer,
	})
}

/// Checks a stop order signed by the wallet or by an agent and maps it to the core input. The
/// enum codes are checked first, so a bad code is `BadEnum` whatever the signature. Whether
/// the trigger, the shape, and the agent's grant hold is the core's call.
pub fn verify_stop(
	d: &ClobDomain,
	m: &StopOrderMessage,
	auth: &Auth,
) -> Result<PlaceStop, SigError> {
	let placed = PlaceStop {
		account: AccountId(m.account),
		market: m.market,
		side: side(m.side)?,
		kind: stop_kind(m.order_type)?,
		trigger_ticks: m.trigger_ticks,
		price_ticks: m.price_ticks,
		qty_lots: m.qty_lots,
		nonce: m.nonce,
		expiry: m.expiry,
		signer: Signer::Account,
	};
	let signer = authorize(m.account, &m.digest(d), auth)?;
	Ok(PlaceStop { signer, ..placed })
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sol_encode_types_equal_the_constants() {
		assert_eq!(typed::Order::eip712_encode_type(), ORDER_TYPE);
		assert_eq!(typed::Cancel::eip712_encode_type(), CANCEL_TYPE);
		assert_eq!(typed::CancelAll::eip712_encode_type(), CANCEL_ALL_TYPE);
		assert_eq!(
			typed::ApproveAgent::eip712_encode_type(),
			APPROVE_AGENT_TYPE
		);
		assert_eq!(typed::RevokeAgent::eip712_encode_type(), REVOKE_AGENT_TYPE);
		assert_eq!(typed::Amend::eip712_encode_type(), AMEND_TYPE);
		assert_eq!(typed::StopOrder::eip712_encode_type(), STOP_ORDER_TYPE);
	}

	#[test]
	fn enum_codes_follow_the_core_scale_order() {
		use scale_codec::Encode;
		for code in 0..=255u8 {
			if let Ok(s) = side(code) {
				assert_eq!(s.encode(), [code]);
			}
			if let Ok(k) = order_kind(code) {
				assert_eq!(k.encode(), [code]);
			}
			if let Ok(t) = time_in_force(code) {
				assert_eq!(t.encode(), [code]);
			}
		}
		assert_eq!((0..=255u8).filter(|c| side(*c).is_ok()).count(), 2);
		assert_eq!((0..=255u8).filter(|c| order_kind(*c).is_ok()).count(), 2);
		assert_eq!((0..=255u8).filter(|c| time_in_force(*c).is_ok()).count(), 4);
		assert_eq!(time_in_force(3), Ok(TimeInForce::Fok));
	}
}
