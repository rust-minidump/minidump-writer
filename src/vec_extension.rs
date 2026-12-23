//! Vec extension functions/methods.

/// We need a TryReserveError that is serializable, so we create one here.
#[derive(Debug, thiserror::Error, serde::Serialize)]
#[error("failed to reserve {capacity} elements of {element_size} bytes")]
pub struct TryReserveError {
    capacity: usize,
    element_size: usize,
}

pub fn vec_with_capacity<T>(capacity: usize) -> Result<Vec<T>, TryReserveError> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity).map_err(|_| TryReserveError {
        capacity,
        element_size: std::mem::size_of::<T>(),
    })?;
    Ok(v)
}
