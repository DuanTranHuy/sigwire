<p align="center">
  <img src="https://raw.githubusercontent.com/DuanTranHuy/sigwire/main/docs/assets/logo.svg" alt="sigwire" width="300">
</p>

# sigwire

[![Build Status](https://github.com/DuanTranHuy/sigwire/actions/workflows/ci.yml/badge.svg)](https://github.com/DuanTranHuy/sigwire/actions)
[![crates.io](https://img.shields.io/crates/v/sigwire.svg)](https://crates.io/crates/sigwire)
[![Documentation](https://docs.rs/sigwire/badge.svg)](https://docs.rs/sigwire)

This crate is the language between an exchange and its clients. It has the JSON messages of a spot
order book gateway, and the EIP-712 messages that clients sign.

The gateway uses the same types, so what a client sends is exactly what the gateway reads.

## [Change log](https://github.com/DuanTranHuy/sigwire/blob/main/CHANGELOG.md)

## Features

- **Every message:** the bodies and answers of the REST routes and of the WebSocket.
- **Signing:** the EIP-712 digest of orders, stop orders, amends, cancels, and trading key approvals.
- **Checking:** the signature checks that the gateway runs.
- **Two kinds of signer:** a wallet, or a trading key that the wallet approved. A trading key cannot
  approve another key, and no message here moves funds out of an account.
- **Exact encodings:** numbers are strings, so JavaScript loses no digits. Anything not in the one
  right form is refused.
- **Error codes:** every code the gateway answers with, and its HTTP status.
- **Your own keys:** the crate never sees a private key. Sign the digest with any signer.
- No `unsafe` code, no HTTP client, and no async.

It needs Rust 1.91 or later.

## Usage

Add it to your project:

```sh
cargo add sigwire
```

Then make an order, sign its digest, and put both in a body:

```rust
use sigwire::{
    eip712::{order_digest, OrderMessage},
    ClobDomain, PostOrderBody, SignatureHex,
};

/// The JSON body of `POST /v1/orders`. `sign` is your wallet: it signs the digest as it is, and
/// answers `r ++ s ++ v`.
fn buy(
    domain: &ClobDomain,
    account: [u8; 20],
    now_ms: u64,
    sign: impl Fn([u8; 32]) -> [u8; 65],
) -> serde_json::Result<String> {
    let order = OrderMessage {
        account,
        market: 0,
        side: 0,       // buy
        order_type: 0, // limit
        tif: 0,        // good till cancelled
        price_ticks: 50,
        qty_lots: 10,
        nonce: now_ms,
        expiry: now_ms + 60_000,
    };
    let signature = sign(order_digest(domain, &order));
    serde_json::to_string(&PostOrderBody {
        order: order.into(),
        signed: SignatureHex(signature).into(),
    })
}
```

Send the body with any HTTP client. To see it with a real key, run the example:

```sh
git clone https://github.com/DuanTranHuy/sigwire
cd sigwire
cargo run --example first_order
```

## Before you use it for real money

- **Read the domain from the gateway.** `GET /v1/domain` names the chain and the contract. A
  signature for another domain is refused.
- **Use the time in milliseconds as the nonce.** Each one works once per account. Random numbers do
  not work.
- **No answer is not a refusal.** After a lost answer or `Internal`, the order may have been taken.
  Look before you send another one.
- **On the gateway, a good signature is not enough.** The checks prove who signed. Whether a trading
  key is approved, and still valid, is for you to look up.

The [documentation](https://docs.rs/sigwire) covers the WebSocket, trading keys, and every encoding.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/DuanTranHuy/sigwire/blob/main/LICENSE).
