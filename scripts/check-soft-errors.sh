#!/usr/bin/env bash
# Check that soft errors only contain PII-labeled data. See src/pii_labeled.rs.

set -euo pipefail
cd "$(dirname "$0")/.."

status=0

# Check the PiiLabeled auto-trait with an ugly hack to enable unstable
# features on stable rust.
RUSTC_BOOTSTRAP=minidump_writer cargo rustc --lib --profile check "$@" -- \
    --cfg pii_check -D warnings

# Custom serialization is only allowed through the sanitize prism
if git grep -nE '(serialize_)?with *= *"' -- src crates | grep -v 'serialize_with = "sanitize"'; then
    echo 'error: only `serialize_with = "sanitize"` is allowed' >&2
    status=1
fi

# Whitelist here custom Serialize implementation since it would bypass the
# PiiLabeled checks
if git grep -nE 'impl(<[^>]*>)? +(serde::)?Serialize +for' -- src crates \
    ':!crates/linux/process-backend/src/regs.rs' \
    ':!crates/linux/process-backend/src/remote/wire/cstr_with_null.rs' |
    grep -v 'Serialize for UnsanitizedString'; then
    echo 'error: hand-written Serialize impls bypass the PII labeling check' >&2
    status=1
fi

exit $status
