//! Functions used by Serde to serialize types that we don't own (and thus can't implement
//! [Serialize] for)
//!
//! Matches on foreign types must name every variant, so that new variants force a decision on
//! how to classify their contents.

#![deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]

use crate::serializers::*;

#[derive(serde::Serialize)]
pub enum ProcErrorRepr {
    Io {
        error: IoErrorRepr,
        path: Option<SanitizedString>,
    },
    /// The `{:#?}` output of errors that only carry a procfs path.
    #[serde(untagged)]
    Sanitized(SanitizedString),
    /// The `{:#?}` output of errors carrying free-form messages.
    #[serde(untagged)]
    Unsanitized(UnsanitizedString),
}

impl Sanitize for procfs_core::ProcError {
    type Repr = ProcErrorRepr;
    fn sanitize(&self) -> ProcErrorRepr {
        use procfs_core::ProcError::*;
        let debug = format!("{self:#?}");
        match self {
            // procfs paths are built by procfs or by us (`/proc/<pid>/maps`, ...), so they're
            // essentially API method names and safe to publish.
            PermissionDenied(_) | NotFound(_) | Incomplete(_) => {
                ProcErrorRepr::Sanitized(SanitizedString::assume_sanitized(debug))
            }
            Io(e, p) => ProcErrorRepr::Io {
                error: e.sanitize(),
                path: p
                    .as_deref()
                    .map(|p| SanitizedString::assume_sanitized(p.to_string_lossy().into_owned())),
            },
            Other(_) | InternalError(_) => ProcErrorRepr::Unsanitized(UnsanitizedString(debug)),
        }
    }
}

#[derive(serde::Serialize)]
pub struct FromUtf8ErrorRepr {
    valid_up_to: usize,
    error_len: Option<usize>,
    len: usize,
    /// The string that failed to decode, by definition fairly arbitrary.
    bytes: UnsanitizedString,
}

impl Sanitize for std::string::FromUtf8Error {
    type Repr = FromUtf8ErrorRepr;
    fn sanitize(&self) -> FromUtf8ErrorRepr {
        let utf8 = self.utf8_error();
        FromUtf8ErrorRepr {
            valid_up_to: utf8.valid_up_to(),
            error_len: utf8.error_len(),
            len: self.as_bytes().len(),
            bytes: UnsanitizedString(String::from_utf8_lossy(self.as_bytes()).into_owned()),
        }
    }
}

impl Sanitize for std::time::SystemTimeError {
    type Repr = std::time::Duration;
    fn sanitize(&self) -> std::time::Duration {
        self.duration()
    }
}

#[cfg(test)]
mod tests {
    use {super::*, serde_json::json};

    #[derive(serde::Serialize)]
    struct Proc(#[serde(serialize_with = "sanitize")] procfs_core::ProcError);

    #[test]
    fn proc_error_not_found() {
        let err = procfs_core::ProcError::NotFound(Some("/proc/42/maps".into()));
        assert_eq!(
            serde_json::to_value(Proc(err)).unwrap(),
            json!("NotFound(\n    Some(\n        \"/proc/42/maps\",\n    ),\n)")
        );
    }

    #[test]
    fn proc_error_other() {
        let err = procfs_core::ProcError::Other("/home/user/secret".into());
        assert_eq!(
            serde_json::to_value(Proc(err)).unwrap(),
            json!({"$unsanitized": "Other(\n    \"/home/user/secret\",\n)"})
        );
    }

    #[test]
    fn proc_error_io() {
        let err = procfs_core::ProcError::Io(std::io::Error::from_raw_os_error(13), None);
        assert_eq!(
            serde_json::to_value(Proc(err)).unwrap(),
            json!({"Io": {
                "error": {"kind": "PermissionDenied", "os_error": 13},
                "path": null,
            }})
        );
    }

    #[test]
    fn from_utf8_error() {
        #[derive(serde::Serialize)]
        struct W(#[serde(serialize_with = "sanitize")] std::string::FromUtf8Error);
        let err = String::from_utf8(b"/home/\xffuser".to_vec()).unwrap_err();
        assert_eq!(
            serde_json::to_value(W(err)).unwrap(),
            json!({
                "valid_up_to": 6,
                "error_len": 1,
                "len": 11,
                "bytes": {"$unsanitized": "/home/\u{fffd}user"},
            })
        );
    }

    #[test]
    fn system_time_error() {
        use std::time::{Duration, UNIX_EPOCH};
        #[derive(serde::Serialize)]
        struct W(#[serde(serialize_with = "sanitize")] std::time::SystemTimeError);
        let err = UNIX_EPOCH
            .duration_since(UNIX_EPOCH + Duration::from_millis(1500))
            .unwrap_err();
        assert_eq!(
            serde_json::to_value(W(err)).unwrap(),
            json!({"secs": 1, "nanos": 500_000_000})
        );
    }
}
