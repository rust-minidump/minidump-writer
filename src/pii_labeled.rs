//! Compile-time check for PII (Persomally Identifiable Information) labeling. It is done through an
//! auto trait, which is an unstable feature, and should catch most inadvertent leaks when modifying
//! the relevant structures.
//!
//! It should be exploited as part of the CI pipeline, rather than part of the general build, to
//! avoid depending on nightly or requiring build scripts.
//!
//! Byte buffers can't be rejected individually: negative impls can't target `Vec<u8>` alone, and any
//! impl on `[u8]` disables the auto trait for all slices. Instead, `u8` itself is rejected, even as a
//! plain field.

use crate::serializers::{Sanitize, SanitizedString, UnsanitizedString};

pub auto trait PiiLabeled {}

// These all need to be wrapped in SanitizedString or UnsanitizedString.
impl !PiiLabeled for str {}
impl !PiiLabeled for String {}
impl !PiiLabeled for std::ffi::OsStr {}
impl !PiiLabeled for std::ffi::OsString {}
impl !PiiLabeled for std::ffi::CStr {}
impl !PiiLabeled for std::ffi::CString {}
// Raw bytes can hold anything a string can.
impl !PiiLabeled for u8 {}
// `Vec` uses `u8` pointers internally, only its elements matter.
impl<T: PiiLabeled> PiiLabeled for Vec<T> {}

impl PiiLabeled for &'static str {}
impl PiiLabeled for SanitizedString {}
impl PiiLabeled for UnsanitizedString {}

/// Opt in foreign types that are serialized through [Sanitize].
///
/// Every [Sanitize] implementor that isn't structurally [PiiLabeled] must be listed below,
/// including new [DebugAsUnsanitized](crate::serializers::DebugAsUnsanitized) ones.
macro_rules! sanitized {
    ($($t:ty),* $(,)?) => {
        $(impl PiiLabeled for $t where $t: Sanitize {})*
    };
}

sanitized!(std::io::Error, goblin::error::Error, scroll::Error);
#[cfg(any(target_os = "linux", target_os = "android"))]
sanitized!(procfs_core::ProcError, std::string::FromUtf8Error);

// The error is #[serde(skip)] but auto trait doesn't care
impl PiiLabeled for serde_json::Error {}

/// Make the compiler monomorphize with a given type to check it for PII labeling
#[cfg(any(target_os = "linux", target_os = "android"))]
fn assert_pii_labeled<T: PiiLabeled>() {}
#[cfg(any(target_os = "linux", target_os = "android"))]
const _: fn() = assert_pii_labeled::<crate::linux::minidump_writer::SoftErrors>;
