//! Functions and traits used to serialize types that we don't own (and thus can't implement
//! [Serialize] for)
//!
//! All foreign types should use the `sanitize()` function through the
//! `#[serde(serialize_with = "sanitize")]` stanza, and implement the Sanitize trait
//! to safely handle PII (Personally Identifiable Information) through proxy objects.
//!
//! If you don't want to bother implementing the full [Sanitize] trait, you can simply implement
//! [DebugAsUnsanitized], which will implement it for you as an UnsanitizedString containing the debug
//! representation of your error type.
//!
//! A full dedicated [Sanitize] implementation is still preferable if parts of
//! the error can be unredacted.
//!
//! Matches on foreign types should name every variant, so that new variants force a decision on
//! how to classify their contents.

#![deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]

use serde::{Serialize, Serializer, ser::SerializeMap};

/// Types that serialize through a representation made only of PII-labeled data, i.e. where all
/// free-form text is a [SanitizedString] or an [UnsanitizedString].
pub trait Sanitize {
    #[cfg(not(pii_check))]
    type Repr: Serialize;
    /// The PII labeling check verifies every representation.
    #[cfg(pii_check)]
    type Repr: Serialize + crate::pii_labeled::PiiLabeled;
    fn sanitize(&self) -> Self::Repr;
}

/// Serialize a [Sanitize] type through its representation. For use with
/// `#[serde(serialize_with = "sanitize")]`.
pub fn sanitize<T: Sanitize, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    value.sanitize().serialize(serializer)
}

/// Escape hatch for foreign types without a dedicated representation: they're serialized whole as
/// their Debug output, labeled unsanitized. Adding one only takes
/// `impl DebugAsUnsanitized for foo::Error {}`.
///
/// Prefer a dedicated [Sanitize] impl when parts of the error are worth keeping after redaction,
/// as consumers will redact the whole Debug output.
///
/// This shall hopefully become a blanket impl over [std::error::Error] if specialization is ever
/// stabilized.
///
/// New implementors must also be added to the `sanitized!` list in `src/pii_labeled.rs`.
pub trait DebugAsUnsanitized: std::fmt::Debug {}

impl<T: DebugAsUnsanitized> Sanitize for T {
    type Repr = UnsanitizedString;
    fn sanitize(&self) -> UnsanitizedString {
        UnsanitizedString(format!("{self:?}"))
    }
}

/// Free-form text that is known not to contain PII. Serialized as a plain string.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct SanitizedString(String);

impl SanitizedString {
    /// Declare `s` free of PII. Nothing can verify that, so each call needs a justification.
    pub fn assume_sanitized(s: String) -> Self {
        Self(s)
    }
}

impl std::fmt::Display for SanitizedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Free-form text that may contain PII (paths, data read from the target, ...).
///
/// Serialized as `{"$unsanitized": "..."}` so that consumers can redact it without knowing the
/// schema.
#[derive(Debug)]
pub struct UnsanitizedString(pub String);

impl std::fmt::Display for UnsanitizedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lossy conversion, for paths and other OS strings.
impl From<&std::ffi::OsStr> for UnsanitizedString {
    fn from(s: &std::ffi::OsStr) -> Self {
        Self(s.to_string_lossy().into_owned())
    }
}

impl Serialize for UnsanitizedString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("$unsanitized", &self.0)?;
        map.end()
    }
}

#[derive(Serialize)]
pub struct IoErrorRepr {
    kind: SanitizedString,
    #[serde(flatten)]
    payload: IoErrorPayload,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IoErrorPayload {
    OsError(i32),
    Message(UnsanitizedString),
}

impl Sanitize for std::io::Error {
    type Repr = IoErrorRepr;
    fn sanitize(&self) -> IoErrorRepr {
        IoErrorRepr {
            // `ErrorKind` is a fieldless enum, so its Debug output is just the variant name.
            kind: SanitizedString::assume_sanitized(format!("{:?}", self.kind())),
            payload: match self.raw_os_error() {
                // Rest of payload is localized strerror(), we don't need it.
                Some(errno) => IoErrorPayload::OsError(errno),
                None => IoErrorPayload::Message(UnsanitizedString(self.to_string())),
            },
        }
    }
}

#[derive(Serialize)]
pub enum ScrollErrorRepr {
    TooBig { size: usize, len: usize },
    BadOffset(usize),
    BadInput { size: usize, msg: &'static str },
    Custom(UnsanitizedString),
    IO(IoErrorRepr),
}

impl Sanitize for scroll::Error {
    type Repr = ScrollErrorRepr;
    fn sanitize(&self) -> ScrollErrorRepr {
        use ScrollErrorRepr as Repr;
        use scroll::Error as E;
        match self {
            E::TooBig { size, len } => Repr::TooBig {
                size: *size,
                len: *len,
            },
            E::BadOffset(offset) => Repr::BadOffset(*offset),
            E::BadInput { size, msg } => Repr::BadInput { size: *size, msg },
            E::Custom(msg) => Repr::Custom(UnsanitizedString(msg.clone())),
            E::IO(e) => Repr::IO(e.sanitize()),
        }
    }
}

#[derive(Serialize)]
pub enum GoblinErrorRepr {
    /// String from the binary, could contain private data, e.g. rpath
    Malformed(UnsanitizedString),
    BadMagic(u64),
    Scroll(ScrollErrorRepr),
    IO(IoErrorRepr),
    BufferTooShort(usize, &'static str),
    Unknown(UnsanitizedString),
}

impl Sanitize for goblin::error::Error {
    type Repr = GoblinErrorRepr;
    fn sanitize(&self) -> GoblinErrorRepr {
        use GoblinErrorRepr as Repr;
        use goblin::error::Error as E;
        match self {
            E::Malformed(msg) => Repr::Malformed(UnsanitizedString(msg.clone())),
            E::BadMagic(magic) => Repr::BadMagic(*magic),
            E::Scroll(e) => Repr::Scroll(e.sanitize()),
            E::IO(e) => Repr::IO(e.sanitize()),
            E::BufferTooShort(len, what) => Repr::BufferTooShort(*len, what),
            other => Repr::Unknown(UnsanitizedString(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, serde_json::json};

    #[test]
    fn debug_as_unsanitized() {
        #[derive(Debug)]
        struct Foreign;
        impl DebugAsUnsanitized for Foreign {}
        #[derive(serde::Serialize)]
        struct W(#[serde(serialize_with = "sanitize")] Foreign);
        assert_eq!(
            serde_json::to_value(W(Foreign)).unwrap(),
            json!({"$unsanitized": "Foreign"})
        );
    }

    #[derive(serde::Serialize)]
    struct Io(#[serde(serialize_with = "sanitize")] std::io::Error);

    #[test]
    fn io_error_os() {
        let err = std::io::Error::from_raw_os_error(2);
        assert_eq!(
            serde_json::to_value(Io(err)).unwrap(),
            json!({"kind": "NotFound", "os_error": 2})
        );
    }

    #[test]
    fn io_error_static_message() {
        use std::io::Read;
        let err = (&[0u8; 2][..]).read_exact(&mut [0u8; 4]).unwrap_err();
        assert_eq!(
            serde_json::to_value(Io(err)).unwrap(),
            json!({"kind": "UnexpectedEof", "message": {"$unsanitized": "failed to fill whole buffer"}})
        );
    }

    #[test]
    fn io_error_custom() {
        let err = std::io::Error::other("/home/user/secret");
        assert_eq!(
            serde_json::to_value(Io(err)).unwrap(),
            json!({"kind": "Other", "message": {"$unsanitized": "/home/user/secret"}})
        );
    }

    #[derive(serde::Serialize)]
    struct Scroll(#[serde(serialize_with = "sanitize")] scroll::Error);

    #[test]
    fn scroll_error_too_big() {
        let err = scroll::Error::TooBig { size: 8, len: 4 };
        assert_eq!(
            serde_json::to_value(Scroll(err)).unwrap(),
            json!({"TooBig": {"size": 8, "len": 4}})
        );
    }

    #[test]
    fn scroll_error_custom() {
        let err = scroll::Error::Custom("/home/user/secret".into());
        assert_eq!(
            serde_json::to_value(Scroll(err)).unwrap(),
            json!({"Custom": {"$unsanitized": "/home/user/secret"}})
        );
    }

    #[derive(serde::Serialize)]
    struct Goblin(#[serde(serialize_with = "sanitize")] goblin::error::Error);

    #[test]
    fn goblin_error_malformed() {
        let err = goblin::error::Error::Malformed("bad section name .secret".into());
        assert_eq!(
            serde_json::to_value(Goblin(err)).unwrap(),
            json!({"Malformed": {"$unsanitized": "bad section name .secret"}})
        );
    }

    #[test]
    fn goblin_error_nested_scroll() {
        let err = goblin::error::Error::Scroll(scroll::Error::BadOffset(0x1000));
        assert_eq!(
            serde_json::to_value(Goblin(err)).unwrap(),
            json!({"Scroll": {"BadOffset": 0x1000}})
        );
    }

    #[test]
    fn goblin_error_buffer_too_short() {
        let err = goblin::error::Error::BufferTooShort(3, "symbols");
        assert_eq!(
            serde_json::to_value(Goblin(err)).unwrap(),
            json!({"BufferTooShort": [3, "symbols"]})
        );
    }
}
