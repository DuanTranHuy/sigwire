//! Wire addresses: EIP-55 in responses, any-case `0x` plus 40 hex digits in requests.
//! The native coin is the zero address everywhere.

use std::fmt;

/// A 20-byte address on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireAddress(pub [u8; 20]);

/// Why a request string is not an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("expected 0x followed by 40 hex digits")]
pub struct AddressError;

impl WireAddress {
	/// The EIP-55 checksummed form.
	pub fn to_checksum(&self) -> String {
		alloy_primitives::Address::from(self.0).to_checksum(None)
	}

	/// Parses `0x` plus 40 hex digits in any case. The checksum is not checked: requests may
	/// use lowercase addresses.
	pub fn parse(s: &str) -> Result<Self, AddressError> {
		let digits = s.strip_prefix("0x").ok_or(AddressError)?;
		if digits.len() != 40 {
			return Err(AddressError);
		}
		let mut out = [0u8; 20];
		hex::decode_to_slice(digits, &mut out).map_err(|_| AddressError)?;
		Ok(Self(out))
	}
}

impl fmt::Display for WireAddress {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str(&self.to_checksum())
	}
}

impl serde::Serialize for WireAddress {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&self.to_checksum())
	}
}

struct AddressVisitor;

impl serde::de::Visitor<'_> for AddressVisitor {
	type Value = WireAddress;

	fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str("0x followed by 40 hex digits")
	}

	fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<WireAddress, E> {
		WireAddress::parse(v).map_err(E::custom)
	}
}

impl<'de> serde::Deserialize<'de> for WireAddress {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		d.deserialize_str(AddressVisitor)
	}
}

/// `0x` plus 40 lowercase hex digits, the form WebSocket `account:` keys use.
pub fn lower_hex(a: &[u8; 20]) -> String {
	format!("0x{}", hex::encode(a))
}

#[cfg(test)]
mod tests {
	use super::*;

	/// `b"modl" ++ b"py/clob_" ++ [0; 8]`, a custody account.
	const CUSTODY: [u8; 20] = *b"modlpy/clob_\0\0\0\0\0\0\0\0";
	const CUSTODY_EIP55: &str = "0x6D6f646c70792F636c6F625f0000000000000000";
	const ASSET_7_EIP55: &str = "0xFFFFFfFf00000000000000000000000000000007";
	const ASSET_9_EIP55: &str = "0xFFFfFffF00000000000000000000000000000009";

	/// A `pallet-assets` token's address: the prefix, then the asset id.
	fn token(id: u8) -> [u8; 20] {
		let mut token = [0; 20];
		token[..4].copy_from_slice(&[0xFF; 4]);
		token[19] = id;
		token
	}

	fn decode(json: &str) -> Result<WireAddress, serde_json::Error> {
		serde_json::from_str(json)
	}

	#[test]
	fn address_out_is_eip55_and_in_is_case_insensitive() {
		let custody = WireAddress(CUSTODY);
		assert_eq!(
			serde_json::to_string(&custody).unwrap(),
			format!("\"{CUSTODY_EIP55}\"")
		);
		assert_eq!(custody.to_string(), CUSTODY_EIP55);
		let asset7 = WireAddress(token(7));
		assert_eq!(asset7.to_checksum(), ASSET_7_EIP55);
		let asset9 = WireAddress(token(9));
		assert_eq!(asset9.to_checksum(), ASSET_9_EIP55);
		assert_eq!(
			WireAddress::default().to_checksum(),
			"0x0000000000000000000000000000000000000000"
		);

		for (checksummed, expected) in [(CUSTODY_EIP55, custody), (ASSET_7_EIP55, asset7)] {
			let digits = &checksummed[2..];
			for form in [
				checksummed.to_string(),
				format!("0x{}", digits.to_lowercase()),
				format!("0x{}", digits.to_uppercase()),
			] {
				assert_eq!(decode(&format!("\"{form}\"")).unwrap(), expected, "{form}");
			}
		}

		let forty = "6d6f646c70792f636c6f625f0000000000000000";
		for bad in [
			forty.to_string(),
			format!("0X{forty}"),
			format!("0x{}", &forty[1..]),
			format!("0x{forty}0"),
			format!("0x{}g", &forty[1..]),
			format!(" 0x{forty}"),
			String::new(),
		] {
			assert!(WireAddress::parse(&bad).is_err(), "{bad:?}");
			assert!(decode(&format!("\"{bad}\"")).is_err(), "{bad:?}");
		}
		assert!(decode("null").is_err());
		assert!(decode("12").is_err());
	}

	#[test]
	fn lower_hex_is_prefixed_lowercase() {
		assert_eq!(
			lower_hex(&CUSTODY),
			"0x6d6f646c70792f636c6f625f0000000000000000"
		);
		assert_eq!(
			lower_hex(&token(7)),
			"0xffffffff00000000000000000000000000000007"
		);
	}
}
