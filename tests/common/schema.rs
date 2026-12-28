//! The contract fixtures: JSON Schemas (`fixtures/schema/*.json`), the wire
//! manifest (`fixtures/wire/manifest.json`), and checks that every encoded value keeps to them.
//! The schemas do not set `additionalProperties`, so `assert_no_extra_keys` walks them to catch
//! a key the contract does not define.

use serde_json::Value;
use std::path::PathBuf;

/// `tests/fixtures`.
pub fn fixtures_dir() -> PathBuf {
	PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"))
}

fn read_json(path: PathBuf) -> Value {
	let text =
		std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
	serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// A file under `fixtures/`, for example `"fees.json"`.
pub fn fixture(relative: &str) -> Value {
	read_json(fixtures_dir().join(relative))
}

/// A file under `fixtures/wire/`, by the name the manifest uses.
pub fn wire_fixture(file: &str) -> Value {
	fixture(&format!("wire/{file}"))
}

/// The file stems in `fixtures/schema`, sorted.
pub fn schema_names() -> Vec<String> {
	let dir = fixtures_dir().join("schema");
	let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("list {}: {e}", dir.display()));
	let mut names: Vec<String> = entries
		.map(|entry| {
			let path = entry.expect("schema dir entry").path();
			assert_eq!(
				path.extension().and_then(|e| e.to_str()),
				Some("json"),
				"{}",
				path.display()
			);
			path.file_stem()
				.and_then(|s| s.to_str())
				.expect("utf-8 file stem")
				.to_owned()
		})
		.collect();
	names.sort();
	names
}

/// The JSON Schema document `fixtures/schema/{name}.json`.
pub fn schema_json(name: &str) -> Value {
	fixture(&format!("schema/{name}.json"))
}

/// The compiled JSON Schema `name`.
pub fn schema(name: &str) -> jsonschema::Validator {
	jsonschema::validator_for(&schema_json(name))
		.unwrap_or_else(|e| panic!("compile schema {name}: {e}"))
}

/// Panics, listing every error, unless `v` is valid under schema `name`.
pub fn assert_valid(name: &str, v: &Value) {
	let validator = schema(name);
	let errors: Vec<String> = validator
		.iter_errors(v)
		.map(|e| format!("{}: {e}", e.instance_path()))
		.collect();
	assert!(
		errors.is_empty(),
		"{name} rejects {v}:\n{}",
		errors.join("\n")
	);
}

/// The JSON pointers of every key in `v` that `schema` does not define. Recurses through
/// `properties`, `items`, and `prefixItems`. Under `anyOf` and `oneOf`, at least one branch
/// must validate `v` and define all of its keys; otherwise the keys the first validating
/// branch leaves out are reported.
pub fn extra_keys(schema: &Value, v: &Value) -> Vec<String> {
	let mut out = Vec::new();
	collect_extra_keys(schema, v, "", &mut out);
	out
}

/// Panics unless `schema` defines every key in `v` (see `extra_keys`).
pub fn assert_no_extra_keys(schema: &Value, v: &Value) {
	let extra = extra_keys(schema, v);
	assert!(
		extra.is_empty(),
		"keys the schema does not define: {extra:?} in {v}"
	);
}

fn pointer_token(key: &str) -> String {
	key.replace('~', "~0").replace('/', "~1")
}

fn collect_extra_keys(schema: &Value, v: &Value, path: &str, out: &mut Vec<String>) {
	let mut combined = false;
	for combinator in ["anyOf", "oneOf"] {
		let Some(branches) = schema.get(combinator).and_then(Value::as_array) else {
			continue;
		};
		combined = true;
		let mut first_extra: Option<Vec<String>> = None;
		let mut accepted = false;
		for branch in branches.iter().filter(|b| jsonschema::is_valid(b, v)) {
			let mut inner = Vec::new();
			collect_extra_keys(branch, v, path, &mut inner);
			if inner.is_empty() {
				accepted = true;
				break;
			}
			first_extra.get_or_insert(inner);
		}
		if !accepted {
			match first_extra {
				Some(extra) => out.extend(extra),
				None => out.push(format!("{path} (no {combinator} branch validates it)")),
			}
		}
	}
	match v {
		Value::Object(map) => match schema.get("properties").and_then(Value::as_object) {
			Some(properties) => {
				for (key, child) in map {
					let child_path = format!("{path}/{}", pointer_token(key));
					match properties.get(key) {
						Some(sub) => collect_extra_keys(sub, child, &child_path, out),
						None => out.push(child_path),
					}
				}
			}
			None if !combined => {
				out.extend(
					map.keys()
						.map(|key| format!("{path}/{}", pointer_token(key))),
				);
			}
			None => {}
		},
		Value::Array(items) => {
			let prefix = schema.get("prefixItems").and_then(Value::as_array);
			let rest = schema.get("items").filter(|s| s.is_object());
			for (i, item) in items.iter().enumerate() {
				if let Some(sub) = prefix.and_then(|p| p.get(i)).or(rest) {
					collect_extra_keys(sub, item, &format!("{path}/{i}"), out);
				}
			}
		}
		_ => {}
	}
}

/// Every 42-character `0x` string in `v` that is not EIP-55 checksummed, as `pointer: value`.
pub fn non_eip55(v: &Value) -> Vec<String> {
	let mut out = Vec::new();
	collect_non_eip55(v, "", &mut out);
	out
}

/// Panics unless every 42-character `0x` string in `v` is EIP-55 checksummed.
pub fn assert_eip55(v: &Value) {
	let bad = non_eip55(v);
	assert!(bad.is_empty(), "addresses not in EIP-55 form: {bad:?}");
}

fn collect_non_eip55(v: &Value, path: &str, out: &mut Vec<String>) {
	match v {
		Value::String(s) if s.len() == 42 && s.starts_with("0x") => {
			if alloy_primitives::Address::parse_checksummed(s, None).is_err() {
				out.push(format!("{path}: {s}"));
			}
		}
		Value::Array(items) => {
			for (i, item) in items.iter().enumerate() {
				collect_non_eip55(item, &format!("{path}/{i}"), out);
			}
		}
		Value::Object(map) => {
			for (key, child) in map {
				collect_non_eip55(child, &format!("{path}/{}", pointer_token(key)), out);
			}
		}
		_ => {}
	}
}

/// One line of `fixtures/wire/manifest.json`: the value at `pointer` in `file` (the whole file
/// without one) is a `schema`, or each element of it is when `each` is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
	pub file: String,
	pub schema: String,
	pub pointer: Option<String>,
	pub each: bool,
}

/// Every manifest entry, in file order.
pub fn manifest() -> Vec<ManifestEntry> {
	let manifest = wire_fixture("manifest.json");
	manifest
		.as_array()
		.expect("manifest is an array")
		.iter()
		.map(|e| ManifestEntry {
			file: e["file"].as_str().expect("manifest file").to_owned(),
			schema: e["schema"].as_str().expect("manifest schema").to_owned(),
			pointer: e
				.get("pointer")
				.map(|p| p.as_str().expect("manifest pointer").to_owned()),
			each: e
				.get("each")
				.is_some_and(|b| b.as_bool().expect("manifest each")),
		})
		.collect()
}

/// The values a manifest entry names.
pub fn entry_values(entry: &ManifestEntry) -> Vec<Value> {
	let whole = wire_fixture(&entry.file);
	let at = match &entry.pointer {
		Some(pointer) => whole
			.pointer(pointer)
			.unwrap_or_else(|| panic!("{} has nothing at {pointer}", entry.file))
			.clone(),
		None => whole,
	};
	if entry.each {
		at.as_array()
			.unwrap_or_else(|| panic!("{} {:?} is not an array", entry.file, entry.pointer))
			.clone()
	} else {
		vec![at]
	}
}
