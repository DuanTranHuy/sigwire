//! The wire types against the contract fixtures (`tests/fixtures`): every JSON
//! Schema has a Rust type, every manifest fixture decodes, responses re-encode to exactly the
//! fixture, and every re-encoded value passes its schema with no key the schema leaves out.

mod common;

use clob_engine_core::{AccountId, Amend, CancelAll, RejectReason, Signer, StopKind};
use common::{
	codecs::{codec, decoders, REQUESTS, SCHEMA_NAMES},
	schema::{
		assert_eip55, assert_no_extra_keys, assert_valid, entry_values, extra_keys, fixture,
		manifest, non_eip55, schema_json, schema_names, wire_fixture, ManifestEntry,
	},
};
use serde_json::{json, Value};
use sigwire::{
	eip712::{
		agent_id, verify_amend, verify_approve_agent, verify_cancel, verify_cancel_all,
		verify_order, verify_order_by, verify_revoke_agent, verify_stop, AmendMessage,
		CancelAllMessage, CancelMessage, OrderMessage, SigError,
	},
	objects::{Domain, Interval, Order},
	request::{RequestOutcome, RequestResult},
	rest::{
		OrdersPage, PostApproveAgentBody, PostApproveAgentResponse, PostCancelAllBody,
		PostCancelBody, PostOrderBody, PostRevokeAgentBody, Signed,
	},
	ws::{AccountUpdate, ChannelData, ClientMessage, Key, ServerMessage, Subscription},
	BatchAction, BatchResult, ClobDomain, DecInt, ErrorCode, OrderStatus, OrderTypeName,
	PostAmendBody, PostAmendResponse, PostBatchBody, PostBatchResponse, PostStopBody,
};

fn is_request(entry: &ManifestEntry) -> bool {
	REQUESTS.contains(&entry.schema.as_str())
}

/// Every manifest value with its re-encoding, per entry.
fn reencoded() -> Vec<(ManifestEntry, Vec<(Value, Value)>)> {
	let decoders = decoders();
	manifest()
		.into_iter()
		.map(|entry| {
			let codec = decoders
				.get(entry.schema.as_str())
				.unwrap_or_else(|| panic!("no Rust type for schema {}", entry.schema));
			let values = entry_values(&entry);
			assert!(!values.is_empty(), "{entry:?} names no value");
			let pairs = values
				.into_iter()
				.map(|value| {
					let out = codec(&value).unwrap_or_else(|e| {
						panic!("{} as {} does not decode: {e}", entry.file, entry.schema)
					});
					(value, out)
				})
				.collect();
			(entry, pairs)
		})
		.collect()
}

fn fixture_domain() -> ClobDomain {
	let domain: Domain =
		serde_json::from_value(wire_fixture("domain.json")).expect("domain.json decodes");
	assert_eq!(
		(domain.name.as_str(), domain.version.as_str()),
		("Clob", "1")
	);
	ClobDomain {
		chain_id: domain.chain_id,
		verifying_contract: domain.verifying_contract.0,
	}
}

const FIXTURE_ACCOUNT: [u8; 20] = hex_literal::hex!("044e2634de2bf5fea2a70441893e53d033679161");

#[test]
fn every_schema_file_has_a_rust_type() {
	let table: Vec<String> = decoders().keys().map(|k| (*k).to_owned()).collect();
	assert_eq!(schema_names(), table);
	assert_eq!(table, SCHEMA_NAMES.map(String::from).to_vec());
	let decoders = decoders();
	for entry in manifest() {
		assert!(
			decoders.contains_key(entry.schema.as_str()),
			"{entry:?} names an unknown schema"
		);
	}
	for request in REQUESTS {
		assert!(manifest().iter().any(|e| e.schema == request), "{request}");
	}
}

#[test]
fn response_fixtures_round_trip_exactly() {
	let mut checked = 0;
	for (entry, pairs) in reencoded().into_iter().filter(|(e, _)| !is_request(e)) {
		for (value, out) in pairs {
			assert_eq!(out, value, "{} as {}", entry.file, entry.schema);
			checked += 1;
		}
	}
	assert!(checked >= 54, "only {checked} response values");
}

#[test]
fn request_fixtures_decode_and_reencode_valid() {
	let mut checked = 0;
	for (entry, pairs) in reencoded().into_iter().filter(|(e, _)| is_request(e)) {
		for (_, out) in pairs {
			assert_valid(&entry.schema, &out);
			checked += 1;
		}
	}
	// At least one order, one cancel, and ten client messages.
	assert!(checked >= 12, "only {checked} request values");
}

#[test]
fn reencoded_values_pass_their_schema_and_have_no_extra_keys() {
	for (entry, pairs) in reencoded() {
		let schema = schema_json(&entry.schema);
		for (value, out) in pairs {
			assert_valid(&entry.schema, &value);
			assert_valid(&entry.schema, &out);
			assert_no_extra_keys(&schema, &out);
		}
	}

	// The check finds a key the schema leaves out, at the top and inside an `anyOf` branch.
	let book = json!({ "seq": "1", "bids": [], "asks": [], "depth": "5" });
	assert_eq!(extra_keys(&schema_json("BookResponse"), &book), ["/depth"]);
	let mut order = wire_fixture("ws-account-order.json");
	order["data"]["order"]["account"] = json!("0x0000000000000000000000000000000000000000");
	assert_eq!(
		extra_keys(&schema_json("ServerMessage"), &order),
		["/data/order/account"]
	);
	let mut trades = wire_fixture("trades.json");
	trades[1]["maker"] = json!(true);
	assert_eq!(
		extra_keys(&schema_json("TradesResponse"), &trades),
		["/1/maker"]
	);
}

#[test]
fn addresses_out_are_eip55() {
	for (_, pairs) in reencoded() {
		for (_, out) in pairs {
			assert_eip55(&out);
		}
	}

	// A lowercase request address comes back checksummed, and the check finds a lowercase one.
	let lower = "0x044e2634de2bf5fea2a70441893e53d033679161";
	let subscribe = json!({ "op": "subscribe", "channel": "account", "account": lower });
	let out = codec::<ClientMessage>(&subscribe).expect("subscribe decodes");
	assert_eq!(out["account"], "0x044e2634De2Bf5FEA2a70441893e53d033679161");
	assert_eq!(
		non_eip55(&json!({ "a": [lower] })),
		[format!("/a/0: {lower}")]
	);
	assert!(non_eip55(&wire_fixture("ws-account-order.json")).is_empty());
}

#[test]
fn fee_fixture_matches_core() {
	let fees = fixture("fees.json");
	let cases = fees["fee"].as_array().expect("fee cases");
	assert!(!cases.is_empty());
	let dec = |v: &Value| v.as_str().expect("decimal string").to_owned();
	let mut saw_max = false;
	for case in cases {
		let amount = u128::from_dec(&dec(&case["amount"])).expect("amount");
		let bps = u16::from_dec(&dec(&case["bps"])).expect("bps");
		let fee = u128::from_dec(&dec(&case["fee"])).expect("fee");
		assert_eq!(clob_engine_core::fee(amount, bps), Some(fee), "{case}");
		saw_max |= amount == u128::MAX;
	}
	assert!(saw_max, "the u128 max case is in the fixture");
}

#[test]
fn post_order_fixture_signature_verifies() {
	let domain = fixture_domain();
	assert_eq!(domain.chain_id, 42);

	let body: PostOrderBody =
		serde_json::from_value(wire_fixture("post-order.json")).expect("post-order decodes");
	let message = body.order.into_message().expect("enum codes in range");
	assert_eq!(
		message,
		OrderMessage {
			account: FIXTURE_ACCOUNT,
			market: 0,
			side: 0,
			order_type: 0,
			tif: 0,
			price_ticks: 50,
			qty_lots: 10,
			nonce: 1_796_000_000_000_123,
			expiry: 1_796_000_060_000,
		}
	);
	let placed = verify_order(
		&domain,
		&message,
		&body.signed.wallet().expect("wallet-signed"),
	)
	.expect("order verifies");
	assert_eq!(placed.account.0, FIXTURE_ACCOUNT);
	assert_eq!(placed.nonce, message.nonce);
	let tampered = OrderMessage {
		qty_lots: 11,
		..message
	};
	assert!(matches!(
		verify_order(
			&domain,
			&tampered,
			&body.signed.wallet().expect("wallet-signed")
		),
		Err(SigError::Mismatch { .. })
	));

	let body: PostCancelBody =
		serde_json::from_value(wire_fixture("post-cancel.json")).expect("post-cancel decodes");
	let message = body.cancel.into_message();
	assert_eq!(
		message,
		CancelMessage {
			account: FIXTURE_ACCOUNT,
			market: 0,
			nonce: 1_796_000_000_000_123,
		}
	);
	let cancel = verify_cancel(
		&domain,
		&message,
		&body.signed.wallet().expect("wallet-signed"),
	)
	.expect("cancel verifies");
	assert_eq!(cancel.account.0, FIXTURE_ACCOUNT);

	let body: PostCancelAllBody = serde_json::from_value(wire_fixture("post-cancel-all.json"))
		.expect("post-cancel-all decodes");
	let message = body.cancel_all.into_message();
	assert_eq!(
		message,
		CancelAllMessage {
			account: FIXTURE_ACCOUNT,
			market: 0,
			nonce: 1_796_000_000_000_200,
		}
	);
	assert_eq!(
		verify_cancel_all(
			&domain,
			&message,
			&body.signed.wallet().expect("wallet-signed")
		),
		Ok(CancelAll {
			account: AccountId(FIXTURE_ACCOUNT),
			market: Some(0),
			nonce: 1_796_000_000_000_200,
			signer: Signer::Account,
		})
	);
}

#[test]
fn agent_fixtures_verify() {
	let domain = fixture_domain();
	let body: PostApproveAgentBody =
		serde_json::from_value(wire_fixture("post-approve-agent.json"))
			.expect("post-approve-agent decodes");
	let message = body.approve_agent.into_message();
	let approved =
		verify_approve_agent(&domain, &message, &body.signature.0).expect("approval verifies");
	assert_eq!(approved.agent_id, agent_id(&message.agent_key));
	let response: PostApproveAgentResponse =
		serde_json::from_value(wire_fixture("post-approve-agent-response.json"))
			.expect("response decodes");
	assert_eq!(response.agent_id.0, approved.agent_id);
	assert_eq!(response.agent_key.0, message.agent_key);
	assert_eq!(response.expiry, message.expiry);

	let body: PostOrderBody = serde_json::from_value(wire_fixture("post-order-agent.json"))
		.expect("post-order-agent decodes");
	let Signed::Agent(agent) = body.signed else {
		panic!("the fixture is agent-signed");
	};
	let message = body.order.into_message().expect("enum codes in range");
	let placed = verify_order_by(&domain, &message, &body.signed.auth()).expect("verifies");
	assert_eq!(placed.signer, Signer::Agent(agent_id(&agent.key.0)));
	assert_eq!(placed.account.0, message.account);

	let body: PostRevokeAgentBody = serde_json::from_value(wire_fixture("post-revoke-agent.json"))
		.expect("post-revoke-agent decodes");
	let message = body.revoke_agent.into_message();
	let revoked =
		verify_revoke_agent(&domain, &message, &body.signed.auth()).expect("revoke verifies");
	assert_eq!(revoked.signer, Signer::Agent(revoked.agent_id));
}

#[test]
fn amend_fixtures_verify() {
	let domain = fixture_domain();
	let body: PostAmendBody =
		serde_json::from_value(wire_fixture("post-amend.json")).expect("post-amend decodes");
	let message = body.amend.into_message();
	let expected = AmendMessage {
		account: message.account,
		market: 0,
		order_nonce: 1_796_000_000_000_400,
		price_ticks: 51,
		qty_lots: 7,
		nonce: 1_796_000_000_000_500,
		expiry: 1_796_000_060_000,
	};
	assert_eq!(message, expected);
	assert_eq!(
		verify_amend(&domain, &message, &body.signed.auth()),
		Ok(Amend {
			account: AccountId(message.account),
			market: 0,
			order_nonce: 1_796_000_000_000_400,
			price_ticks: 51,
			qty_lots: 7,
			nonce: 1_796_000_000_000_500,
			expiry: 1_796_000_060_000,
			signer: Signer::Account,
		})
	);
	let tampered = AmendMessage {
		qty_lots: 8,
		..message
	};
	assert!(matches!(
		verify_amend(&domain, &tampered, &body.signed.auth()),
		Err(SigError::Mismatch { .. })
	));
	let response: PostAmendResponse =
		serde_json::from_value(wire_fixture("post-amend-response.json")).expect("decodes");
	assert_eq!(
		response,
		PostAmendResponse {
			order_id: 301,
			price_ticks: message.price_ticks,
			qty_lots: message.qty_lots,
			kept_priority: false,
		}
	);
}

#[test]
fn stop_fixtures_verify_and_show_in_the_order_view() {
	let domain = fixture_domain();
	let body: PostStopBody =
		serde_json::from_value(wire_fixture("post-stop.json")).expect("post-stop decodes");
	let message = body.stop.into_message().expect("enum codes in range");
	let placed = verify_stop(&domain, &message, &body.signed.auth()).expect("stop verifies");
	assert_eq!(
		(placed.kind, placed.trigger_ticks, placed.price_ticks),
		(StopKind::Limit, 52, 53)
	);
	assert_eq!(placed.signer, Signer::Account);

	// A pending stop among the open orders, and closed stops in the history page.
	let snapshot = wire_fixture("ws-account-snapshot.json");
	let pending: Order =
		serde_json::from_value(snapshot["data"]["openOrders"][0].clone()).expect("decodes");
	assert_eq!(pending.status, OrderStatus::Pending);
	assert_eq!(pending.order_type, OrderTypeName::StopLimit);
	assert_eq!(pending.trigger_ticks, Some(1180));
	let resting: Order =
		serde_json::from_value(snapshot["data"]["openOrders"][1].clone()).expect("decodes");
	assert_eq!(resting.trigger_ticks, None);
	assert!(serde_json::to_value(&resting)
		.unwrap()
		.get("triggerTicks")
		.is_none());
	let page: OrdersPage =
		serde_json::from_value(wire_fixture("orders-page.json")).expect("decodes");
	let failed = &page.items[1];
	assert_eq!(failed.order_type, OrderTypeName::StopMarket);
	assert_eq!(failed.reason.as_deref(), Some("stopRejected"));
	assert_eq!(page.items[0].reason.as_deref(), Some("StopWouldTrigger"));
}

/// Each action of the batch fixture is one of the single-route fixtures (whose signatures the
/// tests above verify) under the batch's keys, and each result is a route answer beside `ok`.
#[test]
fn batch_fixture_actions_are_the_route_fixtures() {
	let body: PostBatchBody =
		serde_json::from_value(wire_fixture("post-batch.json")).expect("post-batch decodes");
	let route = |file: &str| wire_fixture(file);
	let expected = [
		BatchAction::Order(serde_json::from_value(route("post-order.json")).expect("order")),
		BatchAction::Order(serde_json::from_value(route("post-order-agent.json")).expect("order")),
		BatchAction::Stop(serde_json::from_value(route("post-stop.json")).expect("stop")),
		BatchAction::Amend(serde_json::from_value(route("post-amend.json")).expect("amend")),
		BatchAction::Cancel(serde_json::from_value(route("post-cancel.json")).expect("cancel")),
		BatchAction::CancelAll(
			serde_json::from_value(route("post-cancel-all.json")).expect("cancel-all"),
		),
		BatchAction::ApproveAgent(
			serde_json::from_value(route("post-approve-agent.json")).expect("approval"),
		),
		BatchAction::RevokeAgent(
			serde_json::from_value(route("post-revoke-agent.json")).expect("revocation"),
		),
	];
	assert_eq!(body.actions, expected);
	let kinds: Vec<&str> = body.actions.iter().map(BatchAction::kind).collect();
	for kind in [
		"order",
		"stop",
		"cancel",
		"cancelAll",
		"amend",
		"approveAgent",
		"revokeAgent",
	] {
		assert!(kinds.contains(&kind), "{kind}");
	}

	let answer: PostBatchResponse =
		serde_json::from_value(wire_fixture("post-batch-response.json"))
			.expect("post-batch-response decodes");
	assert_eq!(answer.results.len(), body.actions.len());
	let order: BatchResult = serde_json::from_value(json!({
		"ok": true, "accepted": true, "nonce": "1796000000000123", "orderId": "301",
	}))
	.expect("an order result");
	assert_eq!(answer.results[0], order);
	assert!(matches!(answer.results[1], BatchResult::Err { .. }));
}

fn describe(m: &ServerMessage) -> String {
	let data = |d: &ChannelData| match d {
		ChannelData::Book { .. } => "book",
		ChannelData::Trades { .. } => "trades",
		ChannelData::CandlesSnapshot { .. } => "candlesSnapshot",
		ChannelData::Candle { .. } => "candle",
		ChannelData::AccountSnapshot(_) => "accountSnapshot",
		ChannelData::Account(AccountUpdate::Order { .. }) => "account/order",
		ChannelData::Account(AccountUpdate::Fill { .. }) => "account/fill",
		ChannelData::Account(AccountUpdate::Balance { .. }) => "account/balance",
		ChannelData::Account(AccountUpdate::Withdrawal { .. }) => "account/withdrawal",
		ChannelData::Account(AccountUpdate::Deposit { .. }) => "account/deposit",
		ChannelData::Account(AccountUpdate::AgentApproved { .. }) => "account/agentApproved",
		ChannelData::Account(AccountUpdate::AgentRevoked { .. }) => "account/agentRevoked",
		ChannelData::Status(_) => "status",
	};
	match m {
		ServerMessage::Snapshot {
			channel, data: d, ..
		} => {
			format!("snapshot {} {}", channel.as_str(), data(d))
		}
		ServerMessage::Update {
			channel, data: d, ..
		} => {
			format!("update {} {}", channel.as_str(), data(d))
		}
		ServerMessage::Error { .. } => "error".to_owned(),
		ServerMessage::Ping { .. } => "ping".to_owned(),
		ServerMessage::Result(m) => match &m.outcome {
			RequestOutcome::Result(RequestResult::Action(_)) => "result action".to_owned(),
			RequestOutcome::Result(RequestResult::Batch(_)) => "result batch".to_owned(),
			RequestOutcome::Error(_) => "result error".to_owned(),
		},
	}
}

#[test]
fn server_message_parse_covers_every_kind() {
	let cases = [
		("ws-book-snapshot.json", "snapshot book book"),
		("ws-book-update.json", "update book book"),
		("ws-trades-snapshot.json", "snapshot trades trades"),
		("ws-trades-update.json", "update trades trades"),
		(
			"ws-candles-snapshot.json",
			"snapshot candles candlesSnapshot",
		),
		("ws-candles-update.json", "update candles candle"),
		(
			"ws-account-snapshot.json",
			"snapshot account accountSnapshot",
		),
		("ws-account-order.json", "update account account/order"),
		("ws-account-fill.json", "update account account/fill"),
		("ws-account-fill-maker.json", "update account account/fill"),
		("ws-account-balance.json", "update account account/balance"),
		(
			"ws-account-withdrawal.json",
			"update account account/withdrawal",
		),
		("ws-account-deposit.json", "update account account/deposit"),
		(
			"ws-account-agent-approved.json",
			"update account account/agentApproved",
		),
		(
			"ws-account-agent-revoked.json",
			"update account account/agentRevoked",
		),
		("ws-status-snapshot.json", "snapshot status status"),
		("ws-status-update.json", "update status status"),
		("ws-error.json", "error"),
		("ws-ping.json", "ping"),
		("ws-result-post.json", "result action"),
		("ws-result-batch.json", "result batch"),
		("ws-result-error.json", "result error"),
	];
	for (file, expected) in cases {
		let value = wire_fixture(file);
		let parsed = ServerMessage::parse(&value).unwrap_or_else(|e| panic!("{file}: {e}"));
		assert_eq!(describe(&parsed), expected, "{file}");
		assert_eq!(
			serde_json::to_value(&parsed).expect("encode"),
			value,
			"{file}"
		);
	}
	// The table covers every server-message fixture in the manifest.
	let mut listed: Vec<String> = manifest()
		.into_iter()
		.filter(|e| e.schema == "ServerMessage")
		.map(|e| e.file)
		.collect();
	listed.sort();
	let mut covered: Vec<String> = cases.iter().map(|(f, _)| (*f).to_owned()).collect();
	covered.sort();
	assert_eq!(listed, covered);

	let fill = ServerMessage::parse(&wire_fixture("ws-account-fill.json")).expect("fill");
	let ServerMessage::Update {
		data: ChannelData::Account(AccountUpdate::Fill { fill }),
		seq,
		key,
		..
	} = fill
	else {
		panic!("not a fill update: {fill:?}");
	};
	assert_eq!(seq, 8);
	assert_eq!(key, "account:0x044e2634de2bf5fea2a70441893e53d033679161");
	assert_eq!((fill.order_id, fill.fee), (301, 25));
}

#[test]
fn subscription_auth_is_a_bounded_string() {
	let with_auth = |auth: Value| json!({ "op": "subscribe", "channel": "status", "auth": auth });
	let decode = |v: Value| serde_json::from_value::<ClientMessage>(v);

	let longest = "a".repeat(4096);
	let parsed = decode(with_auth(json!(longest))).expect("4,096 characters parse");
	assert_eq!(
		parsed,
		ClientMessage::Subscribe(Subscription {
			channel: sigwire::ws::ChannelName::Status,
			market: None,
			interval: None,
			account: None,
			auth: Some(longest),
		})
	);
	let out = serde_json::to_value(&parsed).expect("encode");
	assert_valid("ClientMessage", &out);

	// The bound counts characters, as JSON Schema's `maxLength` does.
	assert!(decode(with_auth(json!("é".repeat(4096)))).is_ok());
	assert!(decode(with_auth(json!("a".repeat(4097)))).is_err());
	assert!(decode(with_auth(json!({ "token": "x" }))).is_err());
	assert!(decode(with_auth(json!(7))).is_err());
	assert!(decode(with_auth(Value::Null)).is_err());
	let unsubscribe = json!({ "op": "unsubscribe", "channel": "status", "auth": "a".repeat(4097) });
	assert!(decode(unsubscribe).is_err());
}

#[test]
fn client_fixture_subscriptions_map_to_their_keys() {
	let messages = wire_fixture("ws-client-messages.json");
	let keys: Vec<String> = messages
		.as_array()
		.expect("client messages")
		.iter()
		.filter_map(|m| match decode_client(m) {
			ClientMessage::Subscribe(s) | ClientMessage::Unsubscribe(s) => Some(
				Key::from_subscription(&s)
					.expect("a complete subscription")
					.to_string(),
			),
			ClientMessage::Pong { server_time_ms } => {
				assert_eq!(server_time_ms, 1_796_000_000_000);
				None
			}
			// Requests name no key; their actions are the batch fixture's.
			ClientMessage::Post { id, action } => {
				assert_eq!(id.as_str(), "r-1");
				let action: BatchAction = serde_json::from_value(action).expect("a post action");
				assert_eq!(action.kind(), "order");
				None
			}
			ClientMessage::Batch { id, actions } => {
				assert_eq!(id.as_str(), "r-2");
				let body: PostBatchBody =
					serde_json::from_value(json!({ "actions": actions })).expect("batch actions");
				assert_eq!(json!(body), wire_fixture("post-batch.json"));
				None
			}
		})
		.collect();
	assert_eq!(
		keys,
		[
			"book:0",
			"trades:0",
			"candles:0:1m",
			"candles:0:5m",
			"candles:1:1h",
			"candles:1:1d",
			"account:0x044e2634de2bf5fea2a70441893e53d033679161",
			"status",
			"book:0",
		]
	);
	// The keys the server fixtures carry are the same strings.
	assert_eq!(
		Key::Candles(1, Interval::D1).to_string(),
		wire_fixture("ws-error.json")["key"]
	);
	assert_eq!(
		Key::Account(FIXTURE_ACCOUNT).to_string(),
		wire_fixture("ws-account-order.json")["key"]
	);
}

fn decode_client(v: &Value) -> ClientMessage {
	serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{v}: {e}"))
}

/// `error-codes.json`: every code the contract lists, by who answers it, with its status.
/// `Internal` is not in the contract (a 5xx server fault).
#[test]
fn error_codes_match_the_contract() {
	let contract = fixture("error-codes.json");
	let names = |key: &str| -> Vec<String> {
		serde_json::from_value(contract[key].clone()).unwrap_or_else(|e| panic!("{key}: {e}"))
	};
	let engine: Vec<String> = [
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
		RejectReason::UnknownAgent,
		RejectReason::AgentExpired,
		RejectReason::TooManyAgents,
		RejectReason::InvalidAgentExpiry,
		RejectReason::UnknownOrder,
		RejectReason::StopWouldTrigger,
	]
	.into_iter()
	.map(|reason| ErrorCode::from(reason).as_str().to_string())
	.collect();
	assert_eq!(names("engine"), engine);
	assert_eq!(names("cancel"), vec!["OrderNotCancellable"]);

	let contract_codes: Vec<String> =
		[names("engine"), names("cancel"), names("gatewayOnly")].concat();
	let ours: Vec<ErrorCode> = ErrorCode::ALL
		.into_iter()
		.filter(|code| *code != ErrorCode::Internal)
		.collect();
	assert_eq!(
		contract_codes,
		ours.iter()
			.map(|code| code.as_str().to_string())
			.collect::<Vec<_>>()
	);
	for code in ours {
		let status = contract["status"]
			.get(code.as_str())
			.map_or(Some(400), Value::as_u64);
		assert_eq!(Some(u64::from(code.http_status())), status, "{code}");
	}
	assert!(names("gatewayPrecheck")
		.iter()
		.all(|code| engine.contains(code)));
}
