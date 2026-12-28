# sigwire

The wire contract of a spot order book gateway, and the EIP-712 typed data its clients sign.

The gateway takes signed JSON messages over REST and one WebSocket (`/v1/ws`). This crate holds
the types of those bodies with their exact encodings, the messages behind them with their
digests, and the signature checks the gateway runs. The gateway uses the same types, so a client
built on them sends exactly what it reads.

## What a client does with it

1. Read the signing domain once, from `GET /v1/domain`.
2. Build a message, for example an `OrderMessage`.
3. Get its EIP-712 digest and sign that with any signer. The crate never sees the private key.
4. Put the message and the signature in a body, and send it with any HTTP or WebSocket client.
5. Read the answer, and the messages the WebSocket pushes.

```rust
use k256::ecdsa::SigningKey;
use sigwire::{
	eip712::{order_digest, verify_order, OrderMessage},
	ClobDomain, Domain, ErrorBody, PostOrderBody, PostOrderResponse, SignatureHex,
};

// What `GET /v1/domain` answers.
let domain: Domain = serde_json::from_str(
	r#"{
		"name": "Clob",
		"version": "1",
		"chainId": "42",
		"verifyingContract": "0x6D6f646c70792F636c6F625f0000000000000000"
	}"#,
)?;
let domain = ClobDomain {
	chain_id: domain.chain_id,
	verifying_contract: domain.verifying_contract.0,
};

// The wallet. Any secp256k1 signer will do; this one is a key made up for the example.
let wallet = SigningKey::from_slice(&[7; 32])?;
let point = wallet.verifying_key().to_encoded_point(false);
let hash = alloy_primitives::keccak256(&point.as_bytes()[1..]);
let account: [u8; 20] = hash[12..].try_into()?;

let order = OrderMessage {
	account,
	market: 0,
	side: 0,       // buy
	order_type: 0, // limit
	tif: 0,        // good till cancelled
	price_ticks: 50,
	qty_lots: 10,
	nonce: 1_796_000_000_000_123,
	expiry: 1_796_000_060_000, // Unix milliseconds
};

// Sign the digest itself, with no further prefix or hash: `r ++ s ++ v`.
let (signature, recovery) = wallet.sign_prehash_recoverable(&order_digest(&domain, &order))?;
let mut bytes = [0; 65];
bytes[..64].copy_from_slice(&signature.to_bytes());
bytes[64] = 27 + recovery.to_byte();
assert!(verify_order(&domain, &order, &bytes).is_ok());

// The body of `POST /v1/orders`.
let body = PostOrderBody {
	order: order.into(),
	signed: SignatureHex(bytes).into(),
};
let json = serde_json::to_value(body)?;
assert_eq!(json["order"]["priceTicks"], "50");

// A 200 answer, and any other.
let accepted: PostOrderResponse =
	serde_json::from_str(r#"{ "accepted": true, "nonce": "1796000000000123", "orderId": "301" }"#)?;
assert_eq!(accepted.order_id, 301);
let refused: ErrorBody =
	serde_json::from_str(r#"{ "code": "InsufficientBalance", "message": "not enough" }"#)?;
assert_eq!(refused.code, sigwire::ErrorCode::InsufficientBalance.as_str());
# Ok::<(), Box<dyn std::error::Error>>(())
```

On the WebSocket, a client sends `ClientMessage` values and reads each message with
`ServerMessage::parse`:

```rust
use sigwire::{ChannelData, ChannelName, ClientMessage, ServerMessage, Subscription};

let subscribe = ClientMessage::Subscribe(Subscription {
	channel: ChannelName::Book,
	market: Some(0),
	interval: None,
	account: None,
	auth: None,
});
assert_eq!(
	serde_json::to_string(&subscribe)?,
	r#"{"op":"subscribe","channel":"book","market":"0"}"#
);

let pushed = serde_json::from_str(
	r#"{
		"type": "update", "channel": "book", "key": "book:0", "seq": "18",
		"data": { "bids": [["1249", "40"]], "asks": [] }
	}"#,
)?;
match ServerMessage::parse(&pushed)? {
	ServerMessage::Update { seq, data: ChannelData::Book { bids, .. }, .. } => {
		assert_eq!((seq, bids[0].0, bids[0].1), (18, 1249, 40));
	}
	other => panic!("not a book update: {other:?}"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

`ClientMessage::Post` and `ClientMessage::Batch` carry the same signed actions as the REST
routes, as `BatchAction` values. Their answer is a `ServerMessage::Result` with the request's id.

## Two kinds of signer

| | Wallet | Agent key |
|---|---|---|
| Curve | secp256k1 | P-256 |
| Signs | the digest | `SHA-256(digest)` |
| Signature | 65 bytes, `r ++ s ++ v`, `v` in {0, 1, 27, 28} | 64 bytes, `r ++ s` |
| In the body | `signature` | `agent: { key, signature }` |
| Named by | the account's address, recovered from the signature | its 65-byte uncompressed public key |

A body has exactly one of the two. An agent key trades for an account without the wallet: the
wallet approves it once with an `ApproveAgentMessage`, which names the key and when it expires.
WebCrypto's `ECDSA` with `P-256` and `SHA-256`, given the digest as its data, makes this
signature.

```rust
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sigwire::{
	eip712::{verify_cancel_by, CancelMessage},
	AgentAuthWire, AgentKeyHex, AgentSignatureHex, ClobDomain, PostCancelBody,
};

let domain = ClobDomain { chain_id: 42, verifying_contract: [0x11; 20] };
let agent = SigningKey::from_slice(&[9; 32])?;
let key: [u8; 65] = agent.verifying_key().to_encoded_point(false).as_bytes().try_into()?;

let cancel = CancelMessage { account: [0x22; 20], market: 0, nonce: 1_796_000_000_000_123 };
// `sign` hashes its input with SHA-256.
let signature: Signature = agent.sign(&sigwire::eip712::cancel_digest(&domain, &cancel));
let body = PostCancelBody {
	cancel: cancel.into(),
	signed: AgentAuthWire {
		key: AgentKeyHex(key),
		signature: AgentSignatureHex(signature.to_bytes().into()),
	}
	.into(),
};
assert!(verify_cancel_by(&domain, &cancel, &body.signed.auth()).is_ok());
# Ok::<(), Box<dyn std::error::Error>>(())
```

An agent key may sign orders, stop orders, amends, cancels, cancel-alls, and its own revocation.
It may not:

- approve an agent, itself included: `PostApproveAgentBody` has no field for an agent signature;
- revoke another agent: the gateway refuses it;
- withdraw: no message in this crate moves funds out of an account.

`verify_agent` and the `verify_*` functions that take an `Auth` prove only that the key signed.
Whether the account approved that key, and whether the approval still holds, is the gateway's
to know.

## Encodings

- An integer is a decimal string (`"50"`), because 64-bit and 128-bit values do not fit a
  JavaScript number. `"050"`, `"+50"`, and `50` do not decode.
- An address field is written in EIP-55 form. It is read with hex digits in any case, and its
  checksum is not checked.
- The WebSocket `key` of an account is the exception: `account:0x` and 40 lowercase digits. Make it
  with `Key`, and compare it with a pushed `key` as it is.
- A signature, key, or agent id is written as `0x` and lowercase hex, and read with hex digits in any
  case. The `0x` itself is always lowercase, for an address too.
- An optional field is left out, never written as `null`. A `null` does not decode either, except in
  the `signature` or `agent` of a body that either signer may sign, where it counts as left out.
- `ErrorCode` lists every error code; `ErrorCode::http_status` is its default HTTP status. A route may
  answer another one, for example 404 for an unknown market.

```rust
use sigwire::{Key, WireAddress};

let account = WireAddress::parse("0x6D6f646c70792F636c6F625f0000000000000000")?;
assert_eq!(account.to_string(), "0x6D6f646c70792F636c6F625f0000000000000000");
assert_eq!(
	Key::Account(account.0).to_string(),
	"account:0x6d6f646c70792f636c6f625f0000000000000000"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## What it does not do

- It has no HTTP or WebSocket client: it makes and reads bodies, and you send them.
- It does not make, store, or load keys, and it does not sign.
- It does not pick nonces or expiry times, and it does not know the state of the book or of an
  account.
