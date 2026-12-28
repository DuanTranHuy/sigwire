//! Order entry over the WebSocket: the id a `post` or `batch` carries, and its answer `{ op: "result", id, result }` or
//! `{ op: "result", id, error }`, where `result` is the body the request's REST route gives.

use super::{
	batch::{ActionResponse, PostBatchResponse},
	rest::ErrorBody,
};
use serde::{Deserialize, Deserializer, Serialize};

/// The longest request `id`, in characters; the shortest is one.
pub const MAX_ID_CHARS: usize = 64;

/// The client's name for one request, echoed in its answer: a string of 1 to `MAX_ID_CHARS`
/// characters. The server does not compare ids: a client that reuses one while its first
/// request is in flight gets two answers under it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
	/// `None` for an empty id or one longer than `MAX_ID_CHARS` characters.
	pub fn new(id: impl Into<String>) -> Option<RequestId> {
		let id = id.into();
		let in_bounds = !id.is_empty() && id.chars().take(MAX_ID_CHARS + 1).count() <= MAX_ID_CHARS;
		in_bounds.then_some(RequestId(id))
	}

	/// The id as text.
	pub fn as_str(&self) -> &str {
		&self.0
	}
}

impl<'de> Deserialize<'de> for RequestId {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		RequestId::new(String::deserialize(d)?).ok_or_else(|| {
			serde::de::Error::custom(format_args!("id is not 1 to {MAX_ID_CHARS} characters"))
		})
	}
}

/// What a request answers when it is not refused: the body its REST route gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestResult {
	/// A `batch`: the `POST /v1/batch` answer.
	Batch(PostBatchResponse),
	/// A `post`: the action's single route's answer.
	Action(ActionResponse),
}

/// A request's outcome: `result`, or the `error` its REST route would answer as a whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RequestOutcome {
	/// The request was answered.
	Result(RequestResult),
	/// The request was refused as a whole.
	Error(ErrorBody),
}

/// The literal `"result"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResultOp {
	/// Written `"result"`.
	#[default]
	Result,
}

/// The answer to a `post` or `batch`: `{ op: "result", id, result }` or
/// `{ op: "result", id, error }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultMessage {
	/// Always `"result"`.
	pub op: ResultOp,
	/// Id of the request this answers.
	pub id: RequestId,
	/// The `result` or `error` field.
	#[serde(flatten)]
	pub outcome: RequestOutcome,
}

impl ResultMessage {
	/// Builds the answer to request `id` from its outcome.
	pub fn new(id: RequestId, outcome: Result<RequestResult, ErrorBody>) -> ResultMessage {
		ResultMessage {
			op: ResultOp::Result,
			id,
			outcome: match outcome {
				Ok(result) => RequestOutcome::Result(result),
				Err(error) => RequestOutcome::Error(error),
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::{json, Value};

	#[test]
	fn request_ids_are_one_to_sixty_four_characters() {
		let decode = |v: Value| serde_json::from_value::<RequestId>(v);
		assert_eq!(decode(json!("a")).unwrap().as_str(), "a");
		assert!(decode(json!("a".repeat(64))).is_ok());
		// The bound counts characters, as JSON Schema's `maxLength` does.
		assert!(decode(json!("é".repeat(64))).is_ok());
		for bad in [
			json!(""),
			json!("a".repeat(65)),
			json!(1),
			json!(null),
			json!(["a"]),
		] {
			assert!(decode(bad.clone()).is_err(), "{bad}");
		}
		assert_eq!(RequestId::new(""), None);
		assert_eq!(
			serde_json::to_value(RequestId::new("r-1").unwrap()).unwrap(),
			json!("r-1")
		);
	}
}
