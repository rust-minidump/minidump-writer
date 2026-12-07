//! Functions used by Serde to serialize types that we don't own (and thus can't implement
//! [Serialize] for)

use serde::{Serialize, Serializer, ser::SerializeMap};

/// Useful for types that implement [Error][std::error::Error] and don't need any special
/// treatment.
pub fn serialize_generic_error<S: Serializer, E: std::error::Error>(
    error: &E,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // I guess we'll have to see if it's more useful to store the debug representation of a
    // foreign error type or something else (like maybe iterating its error chain into a
    // list?)
    let dbg = format!("{error:#?}");
    serializer.serialize_str(&dbg)
}
/// Serialize [std::io::Error]
pub fn serialize_io_error<S: Serializer>(
    error: &std::io::Error,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_generic_error(error, serializer)
}
/// Serialize [scroll::Error]
pub fn serialize_scroll_error<S: Serializer>(
    error: &scroll::Error,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_generic_error(error, serializer)
}

/// Free-form text that is known not to contain PII. Serialized as a plain string.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct SanitizedString(String);

#[cfg_attr(
    not(any(target_os = "linux", target_os = "android")),
    expect(dead_code)
)]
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
#[cfg_attr(
    not(any(target_os = "linux", target_os = "android")),
    expect(dead_code)
)]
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
