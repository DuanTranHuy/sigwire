use super::*;
use serde_json::json;

const ACCOUNT: [u8; 20] = hex_literal::hex!("044e2634de2bf5fea2a70441893e53d033679161");

fn subscription(channel: ChannelName) -> Subscription {
	Subscription {
		channel,
		market: None,
		interval: None,
		account: None,
		auth: None,
	}
}

#[test]
fn keys_display_as_the_contract_spells_them() {
	let cases = [
		(Key::Book(0), "book:0"),
		(Key::Trades(u32::MAX), "trades:4294967295"),
		(Key::Candles(0, Interval::M1), "candles:0:1m"),
		(Key::Candles(1, Interval::M5), "candles:1:5m"),
		(Key::Candles(1, Interval::H1), "candles:1:1h"),
		(
			Key::Candles(u32::MAX, Interval::D1),
			"candles:4294967295:1d",
		),
		(
			Key::Account(ACCOUNT),
			"account:0x044e2634de2bf5fea2a70441893e53d033679161",
		),
		(Key::Status, "status"),
	];
	for (key, text) in cases {
		assert_eq!(key.to_string(), text);
		assert!(text.len() <= MAX_KEY_CHARS);
		assert_eq!(key.channel().as_str(), text.split(':').next().unwrap());
	}
}

#[test]
fn subscriptions_need_their_channel_fields() {
	let full = Subscription {
		market: Some(3),
		interval: Some(Interval::H1),
		account: Some(WireAddress(ACCOUNT)),
		..subscription(ChannelName::Book)
	};
	let key = |channel| {
		Key::from_subscription(&Subscription {
			channel,
			..full.clone()
		})
	};
	assert_eq!(key(ChannelName::Book), Ok(Key::Book(3)));
	assert_eq!(key(ChannelName::Trades), Ok(Key::Trades(3)));
	assert_eq!(key(ChannelName::Candles), Ok(Key::Candles(3, Interval::H1)));
	assert_eq!(key(ChannelName::Account), Ok(Key::Account(ACCOUNT)));
	assert_eq!(key(ChannelName::Status), Ok(Key::Status));

	let malformed = Err(ErrorCode::MalformedRequest);
	for channel in [ChannelName::Book, ChannelName::Trades, ChannelName::Candles] {
		let no_market = Subscription {
			market: None,
			..full.clone()
		};
		assert_eq!(
			Key::from_subscription(&Subscription {
				channel,
				..no_market
			}),
			malformed
		);
	}
	let no_interval = Subscription {
		channel: ChannelName::Candles,
		interval: None,
		..full.clone()
	};
	assert_eq!(Key::from_subscription(&no_interval), malformed);
	let no_account = Subscription {
		channel: ChannelName::Account,
		account: None,
		..full
	};
	assert_eq!(Key::from_subscription(&no_account), malformed);
	assert_eq!(
		Key::from_subscription(&subscription(ChannelName::Status)),
		Ok(Key::Status)
	);
}

#[test]
fn client_messages_are_tagged_by_op() {
	let decode = |v: Value| serde_json::from_value::<ClientMessage>(v);
	assert_eq!(
		decode(json!({ "op": "pong", "serverTimeMs": "1796000000000" })).unwrap(),
		ClientMessage::Pong {
			server_time_ms: 1_796_000_000_000
		}
	);
	let subscribe = decode(json!({
		"op": "subscribe", "channel": "candles", "market": "4294967295", "interval": "1d"
	}))
	.unwrap();
	assert_eq!(
		subscribe,
		ClientMessage::Subscribe(Subscription {
			market: Some(u32::MAX),
			interval: Some(Interval::D1),
			..subscription(ChannelName::Candles)
		})
	);
	assert_eq!(
		serde_json::to_value(&subscribe).unwrap(),
		json!({ "op": "subscribe", "channel": "candles", "market": "4294967295", "interval": "1d" })
	);
	for bad in [
		json!({ "op": "ping", "serverTimeMs": "1" }),
		json!({ "op": "subscribe" }),
		json!({ "op": "subscribe", "channel": "orders" }),
		json!({ "op": "subscribe", "channel": "book", "market": 0 }),
		json!({ "op": "subscribe", "channel": "book", "market": "4294967296" }),
		json!({ "op": "subscribe", "channel": "candles", "interval": "2m" }),
		json!({ "op": "subscribe", "channel": "account", "account": "0x1234" }),
		json!({ "op": "subscribe", "channel": "account", "account": null }),
		json!({ "op": "pong", "serverTimeMs": 1 }),
		json!({ "channel": "book", "market": "0" }),
		json!(["subscribe"]),
	] {
		assert!(decode(bad.clone()).is_err(), "{bad}");
	}
}

fn order_update() -> Value {
	json!({
		"type": "update", "channel": "account",
		"key": "account:0x044e2634de2bf5fea2a70441893e53d033679161", "seq": "9",
		"data": {
			"kind": "order",
			"order": {
				"orderId": "312", "nonce": "1796000000000132", "market": "0", "side": "buy",
				"orderType": "limit", "tif": "gtc", "priceTicks": "1200", "qtyLots": "2",
				"filledLots": "0", "status": "cancelled", "reason": "user",
				"createdAt": "1796000012"
			}
		}
	})
}

fn field_path(v: &Value) -> String {
	match ServerMessage::parse(v) {
		Err(WireError::Field { path, .. }) => path,
		other => panic!("not a field error: {other:?}"),
	}
}

#[test]
fn parse_names_the_unknown_tag() {
	assert_eq!(
		ServerMessage::parse(&json!({ "type": "hello" })),
		Err(WireError::UnknownType("hello".into()))
	);
	let mut channel = order_update();
	channel["channel"] = json!("orders");
	assert_eq!(
		ServerMessage::parse(&channel),
		Err(WireError::UnknownChannel("orders".into()))
	);
	let mut kind = order_update();
	kind["data"]["kind"] = json!("trade");
	assert_eq!(
		ServerMessage::parse(&kind),
		Err(WireError::UnknownKind("trade".into()))
	);
}

#[test]
fn parse_points_at_the_first_bad_field() {
	assert!(ServerMessage::parse(&order_update()).is_ok());
	assert_eq!(field_path(&json!("ping")), "");
	assert_eq!(field_path(&json!({ "serverTimeMs": "1" })), "/type");
	assert_eq!(field_path(&json!({ "type": 1 })), "/type");
	assert_eq!(field_path(&json!({ "type": "ping" })), "/serverTimeMs");
	assert_eq!(
		field_path(&json!({ "type": "ping", "serverTimeMs": "-1" })),
		"/serverTimeMs"
	);

	let edit = |pointer: &str, value: Value| {
		let mut v = order_update();
		*v.pointer_mut(pointer).unwrap() = value;
		field_path(&v)
	};
	assert_eq!(edit("/seq", json!("09")), "/seq");
	assert_eq!(edit("/key", json!("k".repeat(81))), "/key");
	assert_eq!(edit("/data", json!([])), "/data");
	assert_eq!(edit("/data/kind", json!(3)), "/data/kind");
	assert_eq!(edit("/data/order/side", json!("left")), "/data/order/side");
	assert_eq!(edit("/data/order/nonce", json!(7)), "/data/order/nonce");
	assert_eq!(
		edit("/data/order/reason", Value::Null),
		"/data/order/reason"
	);
	let mut missing = order_update();
	missing["data"].as_object_mut().unwrap().remove("order");
	assert_eq!(field_path(&missing), "/data/order");
	let mut no_seq = order_update();
	no_seq.as_object_mut().unwrap().remove("seq");
	assert_eq!(field_path(&no_seq), "/seq");

	let book = json!({
		"type": "snapshot", "channel": "book", "key": "book:0", "seq": "1",
		"data": { "bids": [["1", "2"], ["3", "x"]], "asks": [] }
	});
	assert_eq!(field_path(&book), "/data/bids/1/1");
	let deposit = json!({
		"type": "update", "channel": "account", "key": "account:0x00", "seq": "1",
		"data": {
			"kind": "deposit",
			"asset": { "kind": "native", "symbol": "UNIT", "decimals": "18",
				"token": "0x0000000000000000000000000000000000000000" },
			"amount": "1", "block": "4294967296"
		}
	});
	assert_eq!(field_path(&deposit), "/data/block");
	let error = json!({ "type": "error", "code": "Teapot", "op": "subscribe" });
	assert_eq!(field_path(&error), "/code");
	let error = json!({ "type": "error", "code": "RateLimited", "op": "subscribe", "key": null });
	assert_eq!(field_path(&error), "/key");
}

#[test]
fn server_messages_encode_by_type() {
	let ping = ServerMessage::Ping {
		server_time_ms: u64::MAX,
	};
	assert_eq!(
		serde_json::to_value(&ping).unwrap(),
		json!({ "type": "ping", "serverTimeMs": u64::MAX.to_string() })
	);
	let error = ServerMessage::Error {
		code: ErrorCode::TooManySubscriptions,
		op: "subscribe".into(),
		key: None,
	};
	let v = serde_json::to_value(&error).unwrap();
	assert_eq!(
		v,
		json!({ "type": "error", "code": "TooManySubscriptions", "op": "subscribe" })
	);
	assert_eq!(ServerMessage::parse(&v).unwrap(), error);

	let snapshot = ServerMessage::Snapshot {
		channel: ChannelName::Book,
		key: Key::Book(0).to_string(),
		seq: 0,
		data: ChannelData::Book {
			bids: vec![BookLevel(1, 2)],
			asks: vec![],
		},
	};
	let v = serde_json::to_value(&snapshot).unwrap();
	assert_eq!(
		v,
		json!({
			"type": "snapshot", "channel": "book", "key": "book:0", "seq": "0",
			"data": { "bids": [["1", "2"]], "asks": [] }
		})
	);
	assert_eq!(ServerMessage::parse(&v).unwrap(), snapshot);

	let update = ServerMessage::parse(&order_update()).unwrap();
	assert_eq!(serde_json::to_value(&update).unwrap(), order_update());
}

#[test]
fn requests_are_client_messages_with_an_id() {
	let action = json!({ "kind": "order", "body": {}, "signature": "0x00" });
	let post = json!({ "op": "post", "id": "r-1", "action": action });
	let parsed: ClientMessage = serde_json::from_value(post.clone()).unwrap();
	assert_eq!(
		parsed,
		ClientMessage::Post {
			id: RequestId::new("r-1").unwrap(),
			action: action.clone(),
		}
	);
	assert_eq!(serde_json::to_value(&parsed).unwrap(), post);

	let batch = json!({ "op": "batch", "id": "r-2", "actions": [action, 7] });
	let parsed: ClientMessage = serde_json::from_value(batch.clone()).unwrap();
	assert!(matches!(&parsed, ClientMessage::Batch { actions, .. } if actions.len() == 2));
	assert_eq!(serde_json::to_value(&parsed).unwrap(), batch);

	for bad in [
		json!({ "op": "post", "action": {} }),
		json!({ "op": "post", "id": "", "action": {} }),
		json!({ "op": "post", "id": "r" }),
		json!({ "op": "batch", "id": "r" }),
		json!({ "op": "batch", "id": "r", "actions": {} }),
		json!({ "op": "batch", "id": 5, "actions": [] }),
	] {
		assert!(
			serde_json::from_value::<ClientMessage>(bad.clone()).is_err(),
			"{bad}"
		);
	}
}

#[test]
fn results_carry_op_and_id_and_the_rest_body_or_an_error() {
	use crate::{
		ActionResponse, BatchResult, ErrorBody, PostBatchResponse, PostCancelResponse,
		PostOrderResponse, RequestResult, True,
	};
	let id = || RequestId::new("r-1").unwrap();
	let order = ActionResponse::Order(PostOrderResponse {
		accepted: True,
		nonce: 8,
		order_id: 301,
	});

	let posted = ServerMessage::Result(ResultMessage::new(id(), Ok(RequestResult::Action(order))));
	let wire = json!({
		"op": "result", "id": "r-1",
		"result": { "accepted": true, "nonce": "8", "orderId": "301" }
	});
	assert_eq!(serde_json::to_value(&posted).unwrap(), wire);
	assert_eq!(ServerMessage::parse(&wire).unwrap(), posted);

	let cancelled = ActionResponse::Cancel(PostCancelResponse { accepted: True });
	let batched = ServerMessage::Result(ResultMessage::new(
		id(),
		Ok(RequestResult::Batch(PostBatchResponse {
			results: vec![
				BatchResult::from(order),
				BatchResult::from(cancelled),
				BatchResult::from(ErrorBody {
					code: "InvalidSignature".into(),
					message: "no".into(),
				}),
			],
		})),
	));
	let wire = json!({
		"op": "result", "id": "r-1",
		"result": { "results": [
			{ "ok": true, "accepted": true, "nonce": "8", "orderId": "301" },
			{ "ok": true, "accepted": true },
			{ "ok": false, "error": { "code": "InvalidSignature", "message": "no" } },
		] }
	});
	assert_eq!(serde_json::to_value(&batched).unwrap(), wire);
	assert_eq!(ServerMessage::parse(&wire).unwrap(), batched);

	let refused = ServerMessage::Result(ResultMessage::new(
		id(),
		Err(ErrorBody {
			code: "RateLimited".into(),
			message: "slow down".into(),
		}),
	));
	let wire = json!({
		"op": "result", "id": "r-1",
		"error": { "code": "RateLimited", "message": "slow down" }
	});
	assert_eq!(serde_json::to_value(&refused).unwrap(), wire);
	assert_eq!(ServerMessage::parse(&wire).unwrap(), refused);

	for bad in [
		json!({ "op": "result", "id": "r-1" }),
		json!({ "op": "result", "id": "", "result": { "accepted": true } }),
		json!({ "op": "result", "result": { "accepted": true } }),
		json!({ "op": "result", "id": "r-1", "result": {} }),
		json!({ "op": "result", "id": "r-1", "error": { "code": "x" } }),
		json!({ "op": "answer", "id": "r-1", "result": { "accepted": true } }),
	] {
		assert!(ServerMessage::parse(&bad).is_err(), "{bad}");
	}
}
