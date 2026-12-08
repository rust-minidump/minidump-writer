//! Functions used by Serde to serialize types that we don't own (and thus can't implement
//! [Serialize] for)

use crate::serializers::*;

impl DebugAsUnsanitized for procfs_core::ProcError {}
impl DebugAsUnsanitized for std::string::FromUtf8Error {}
impl DebugAsUnsanitized for std::time::SystemTimeError {}
