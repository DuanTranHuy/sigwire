//! Wire integers: every integer is a JSON decimal string, because
//! u64 and u128 exceed JavaScript's safe integer range. Parsing applies the canonical pattern
//! first (`^(0|[1-9][0-9]*)$`, or `^(0|-?[1-9][0-9]*)$` for `i32`) and then the range, so
//! `"+1"`, `"01"`, `"-0"`, and `" 1"` are rejected even where Rust's `FromStr` accepts them.

use std::fmt;

/// Why a wire string is not a valid integer of the requested width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecIntError {
	/// The string is not a canonical decimal integer.
	#[error("not a canonical decimal integer string")]
	Pattern,
	/// The integer does not fit the requested width.
	#[error("integer out of range")]
	Range,
}

/// An integer width that travels as a decimal string.
pub trait DecInt: Copy {
	/// The Rust name of the width, for error messages.
	const NAME: &'static str;
	/// The wire string: decimal digits, with a leading `-` if negative.
	fn to_dec(self) -> String;
	/// Parses a canonical wire string; fails with `Pattern` or `Range`.
	fn from_dec(s: &str) -> Result<Self, DecIntError>;
}

/// `^(0|[1-9][0-9]*)$`.
fn is_unsigned_pattern(s: &str) -> bool {
	match s.as_bytes() {
		[] => false,
		[b'0'] => true,
		[first, rest @ ..] => (b'1'..=b'9').contains(first) && rest.iter().all(u8::is_ascii_digit),
	}
}

/// `^(0|-?[1-9][0-9]*)$`.
fn is_signed_pattern(s: &str) -> bool {
	match s.strip_prefix('-') {
		Some(magnitude) => magnitude != "0" && is_unsigned_pattern(magnitude),
		None => is_unsigned_pattern(s),
	}
}

macro_rules! dec_int {
	($($t:ty => $pattern:ident),* $(,)?) => {$(
		impl DecInt for $t {
			const NAME: &'static str = stringify!($t);

			fn to_dec(self) -> String {
				self.to_string()
			}

			fn from_dec(s: &str) -> Result<Self, DecIntError> {
				if !$pattern(s) {
					return Err(DecIntError::Pattern);
				}
				// The pattern admits only digits and a leading minus, so a parse failure
				// can only be overflow.
				s.parse::<$t>().map_err(|_| DecIntError::Range)
			}
		}
	)*};
}

dec_int!(
	u8 => is_unsigned_pattern,
	u16 => is_unsigned_pattern,
	u32 => is_unsigned_pattern,
	u64 => is_unsigned_pattern,
	u128 => is_unsigned_pattern,
	i32 => is_signed_pattern,
);

struct DecVisitor<T>(std::marker::PhantomData<T>);

impl<T: DecInt> serde::de::Visitor<'_> for DecVisitor<T> {
	type Value = T;

	fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "a decimal string holding a {}", T::NAME)
	}

	fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
		T::from_dec(v).map_err(|e| E::custom(format_args!("{e} for {}", T::NAME)))
	}
}

/// `#[serde(with = "dec")]` for an integer field.
pub mod dec {
	use super::{DecInt, DecVisitor};
	use serde::{Deserializer, Serializer};

	/// Writes the integer as a decimal string.
	pub fn serialize<T: DecInt, S: Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&value.to_dec())
	}

	/// Reads a canonical decimal string; a JSON number does not decode.
	pub fn deserialize<'de, T: DecInt, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
		d.deserialize_str(DecVisitor(std::marker::PhantomData))
	}
}

/// `#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]` for an
/// optional integer field. The contract's optional fields are absent, never `null`, so a
/// present field must hold a decimal string.
pub mod opt_dec {
	use super::{DecInt, DecVisitor};
	use serde::{Deserializer, Serializer};

	/// Writes `Some` as a decimal string and `None` as a unit (`null` in JSON).
	pub fn serialize<T: DecInt, S: Serializer>(value: &Option<T>, s: S) -> Result<S::Ok, S::Error> {
		match value {
			Some(v) => s.serialize_str(&v.to_dec()),
			None => s.serialize_none(),
		}
	}

	/// Reads a present field as `Some`; `null` does not decode.
	pub fn deserialize<'de, T: DecInt, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
		d.deserialize_str(DecVisitor(std::marker::PhantomData))
			.map(Some)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde::{Deserialize, Serialize};

	fn bounds<T: DecInt + PartialEq + fmt::Debug>(max: T, max_str: &str, over: &str) {
		assert_eq!(
			T::from_dec("0").map(T::to_dec),
			Ok("0".to_string()),
			"{}",
			T::NAME
		);
		assert_eq!(T::from_dec(max_str), Ok(max), "{}", T::NAME);
		assert_eq!(max.to_dec(), max_str, "{}", T::NAME);
		assert_eq!(T::from_dec(over), Err(DecIntError::Range), "{}", T::NAME);
		for bad in [
			"", "01", "00", "-0", "+1", " 1", "1 ", "1.0", "1e3", "0x1", "١",
		] {
			assert_eq!(
				T::from_dec(bad),
				Err(DecIntError::Pattern),
				"{} {bad:?}",
				T::NAME
			);
		}
	}

	#[test]
	fn dec_ints_round_trip_bounds() {
		bounds(u8::MAX, "255", "256");
		bounds(u16::MAX, "65535", "65536");
		bounds(u32::MAX, "4294967295", "4294967296");
		bounds(u64::MAX, "18446744073709551615", "18446744073709551616");
		bounds(
			u128::MAX,
			"340282366920938463463374607431768211455",
			"340282366920938463463374607431768211456",
		);
		bounds(i32::MAX, "2147483647", "2147483648");
		for bad in ["-1", "-35"] {
			assert_eq!(u64::from_dec(bad), Err(DecIntError::Pattern));
		}
		assert_eq!(i32::from_dec("-35"), Ok(-35));
		assert_eq!(i32::from_dec("-2147483648"), Ok(i32::MIN));
		assert_eq!(i32::MIN.to_dec(), "-2147483648");
		assert_eq!(i32::from_dec("-2147483649"), Err(DecIntError::Range));
		for bad in ["-", "-01", "--1", "- 1"] {
			assert_eq!(i32::from_dec(bad), Err(DecIntError::Pattern), "{bad:?}");
		}
	}

	#[derive(Debug, PartialEq, Serialize, Deserialize)]
	struct Sample {
		#[serde(with = "dec")]
		big: u128,
		#[serde(with = "dec")]
		signed: i32,
		#[serde(default, with = "opt_dec", skip_serializing_if = "Option::is_none")]
		maybe: Option<u32>,
	}

	#[test]
	fn serde_modules_use_strings_only() {
		let value = Sample {
			big: u128::MAX,
			signed: -35,
			maybe: Some(7),
		};
		let json = serde_json::to_string(&value).unwrap();
		assert_eq!(
			json,
			r#"{"big":"340282366920938463463374607431768211455","signed":"-35","maybe":"7"}"#
		);
		assert_eq!(serde_json::from_str::<Sample>(&json).unwrap(), value);

		let absent = Sample {
			maybe: None,
			..value
		};
		let json = serde_json::to_string(&absent).unwrap();
		assert_eq!(
			json,
			r#"{"big":"340282366920938463463374607431768211455","signed":"-35"}"#
		);
		assert_eq!(serde_json::from_str::<Sample>(&json).unwrap(), absent);

		// An escaped string is not borrowable; the visitor still reads it.
		let escaped = r#"{"big":"1","signed":"0"}"#;
		assert_eq!(serde_json::from_str::<Sample>(escaped).unwrap().big, 1);

		for bad in [
			r#"{"big":1,"signed":"0"}"#,
			r#"{"big":"1","signed":0}"#,
			r#"{"big":"01","signed":"0"}"#,
			r#"{"big":"1","signed":"-0"}"#,
			r#"{"big":"1","signed":"0","maybe":null}"#,
			r#"{"big":"1","signed":"0","maybe":7}"#,
			r#"{"big":"1","signed":"0","maybe":"4294967296"}"#,
		] {
			assert!(serde_json::from_str::<Sample>(bad).is_err(), "{bad}");
		}
	}
}
