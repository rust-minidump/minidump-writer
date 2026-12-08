//! Functions used by Serde to serialize types that we don't own (and thus can't implement
//! [Serialize] for)

use crate::serializers::*;

impl DebugAsUnsanitized for procfs_core::ProcError {}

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
