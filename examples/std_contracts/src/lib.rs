//! Kernalith Calibration Suite (modeled on AWS/Rust Foundation `verify-rust-std` contracts).
//! Contains real `unsafe` and boundary-critical primitives WITHOUT pre-written proofs,
//! used to benchmark `kernalith prove` autonomous synthesis + Anti-Vacuous Mutation Kill rates.

/// Task 1: Non-zero unchecked division wrapper (core::num::NonZero style).
/// # Safety
/// Caller must guarantee `divisor != 0`.
#[inline]
pub unsafe fn div_nonzero_unchecked(numerator: u32, divisor: u32) -> u32 {
    if divisor == 0 {
        // SAFETY: Precondition guarantees divisor != 0
        unsafe { core::hint::unreachable_unchecked() }
    }
    numerator / divisor
}

/// Task 2: Checked ring-buffer index advance without wraparound overflow.
#[inline]
pub fn ring_advance(head: usize, step: usize, capacity: usize) -> Option<usize> {
    if capacity == 0 || head >= capacity || step > capacity {
        return None;
    }
    let rem = capacity - head;
    if step < rem {
        Some(head + step)
    } else {
        Some(step - rem)
    }
}

/// Task 3: Safe checked power-of-two memory alignment (core::alloc::Layout style).
#[inline]
pub fn align_up_pow2(addr: usize, align: usize) -> Option<usize> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    let sum = addr.checked_add(mask)?;
    Some(sum & !mask)
}

/// Task 4: Checked slice split using raw pointer arithmetic (core::slice::split_at style).
#[inline]
pub fn checked_split_slice<T>(slice: &[T], mid: usize) -> Option<(&[T], &[T])> {
    if mid > slice.len() {
        return None;
    }
    let ptr = slice.as_ptr();
    let len = slice.len();
    // SAFETY: `mid <= len`, so both sub-slices lie strictly inside `slice`.
    unsafe {
        let left = core::slice::from_raw_parts(ptr, mid);
        let right = core::slice::from_raw_parts(ptr.add(mid), len - mid);
        Some((left, right))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanity_checks() {
        assert_eq!(unsafe { div_nonzero_unchecked(20, 4) }, 5);
        assert_eq!(ring_advance(6, 3, 8), Some(1));
        assert_eq!(ring_advance(2, 3, 8), Some(5));
        assert_eq!(align_up_pow2(13, 8), Some(16));
        assert_eq!(align_up_pow2(16, 8), Some(16));
        assert_eq!(align_up_pow2(13, 3), None);
        let arr = [10, 20, 30, 40];
        let (l, r) = checked_split_slice(&arr, 2).unwrap();
        assert_eq!(l, &[10, 20]);
        assert_eq!(r, &[30, 40]);
    }
}
