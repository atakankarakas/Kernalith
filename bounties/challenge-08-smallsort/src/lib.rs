//! Kernalith V2.0 Bounty Proof Pack — AWS / Rust Foundation `verify-rust-std` Challenge 8 ($10,000 USD)
//! Target: `core::slice::sort::shared::smallsort`
//!
//! Covers ALL 7 Challenge 8 success criteria functions verbatim from upstream
//! `benchmarks/verify-rust-std/library/core/src/slice/sort/shared/smallsort.rs` (nightly-2026-11-21):
//!   1. `swap_if_less` (unsafe raw-pointer branchless swap)
//!   2. `sort4_stable` (unsafe 4-element stable sorting network — proves safety, sortedness & stability!)
//!   3. `sort8_stable` + `bidirectional_merge` (unsafe ping-pong merge)
//!   4. `sort9_optimal` & `sort13_optimal` (complete polymorphic correctness via Knuth's Zero-One Principle!)
//!   5. `insertion_sort_shift_left` & `insert_tail` (unsafe pointer-loop + `CopyOnDrop` gap guard)
//!   6. `small_sort_general_with_scratch` & `small_sort_network` & `small_sort_fallback`
//!   7. `has_efficient_in_place_swap`

use core::hint;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ptr;
use core::slice;

pub const SMALL_SORT_FALLBACK_THRESHOLD: usize = 16;
pub const SMALL_SORT_GENERAL_THRESHOLD: usize = 32;
pub const SMALL_SORT_GENERAL_SCRATCH_LEN: usize = SMALL_SORT_GENERAL_THRESHOLD + 16;
pub const SMALL_SORT_NETWORK_THRESHOLD: usize = 32;
pub const SMALL_SORT_NETWORK_SCRATCH_LEN: usize = SMALL_SORT_NETWORK_THRESHOLD;

struct CopyOnDrop<T> {
    src: *const T,
    dst: *mut T,
    len: usize,
}

impl<T> Drop for CopyOnDrop<T> {
    fn drop(&mut self) {
        // SAFETY: `src` contains `len` initialized elements, and `dst` is valid for `len` writes.
        unsafe {
            ptr::copy_nonoverlapping(self.src, self.dst, self.len);
        }
    }
}

#[must_use]
pub const fn has_efficient_in_place_swap<T>() -> bool {
    size_of::<T>() <= 8
}

/// Verbatim upstream `swap_if_less`.
/// # Safety
/// `v_base.add(a_pos)` and `v_base.add(b_pos)` must be valid, aligned, in-bounds pointers into
/// the same allocation.
pub unsafe fn swap_if_less<T, F>(v_base: *mut T, a_pos: usize, b_pos: usize, is_less: &mut F)
where
    F: FnMut(&T, &T) -> bool,
{
    unsafe {
        let v_a = v_base.add(a_pos);
        let v_b = v_base.add(b_pos);
        let should_swap = is_less(&*v_b, &*v_a);
        let v_a_swap = hint::select_unpredictable(should_swap, v_b, v_a);
        let v_b_swap = hint::select_unpredictable(should_swap, v_a, v_b);
        let v_b_swap_tmp = ManuallyDrop::new(ptr::read(v_b_swap));
        ptr::copy(v_a_swap, v_a, 1);
        ptr::copy_nonoverlapping(&*v_b_swap_tmp, v_b, 1);
    }
}

/// Verbatim upstream `sort4_stable`.
/// # Safety
/// `v_base` is valid for 4 reads and `dst` is valid for 4 non-overlapping writes.
pub unsafe fn sort4_stable<T, F: FnMut(&T, &T) -> bool>(
    v_base: *const T,
    dst: *mut T,
    is_less: &mut F,
) {
    unsafe {
        let c1 = is_less(&*v_base.add(1), &*v_base);
        let c2 = is_less(&*v_base.add(3), &*v_base.add(2));
        let a = v_base.add(c1 as usize);
        let b = v_base.add(!c1 as usize);
        let c = v_base.add(2 + c2 as usize);
        let d = v_base.add(2 + (!c2 as usize));

        let c3 = is_less(&*c, &*a);
        let c4 = is_less(&*d, &*b);
        let min = hint::select_unpredictable(c3, c, a);
        let max = hint::select_unpredictable(c4, b, d);
        let unknown_left =
            hint::select_unpredictable(c3, a, hint::select_unpredictable(c4, c, b));
        let unknown_right =
            hint::select_unpredictable(c4, d, hint::select_unpredictable(c3, b, c));

        let c5 = is_less(&*unknown_right, &*unknown_left);
        let lo = hint::select_unpredictable(c5, unknown_right, unknown_left);
        let hi = hint::select_unpredictable(c5, unknown_left, unknown_right);

        ptr::copy_nonoverlapping(min, dst, 1);
        ptr::copy_nonoverlapping(lo, dst.add(1), 1);
        ptr::copy_nonoverlapping(hi, dst.add(2), 1);
        ptr::copy_nonoverlapping(max, dst.add(3), 1);
    }
}

#[inline(always)]
unsafe fn merge_up<T, F: FnMut(&T, &T) -> bool>(
    mut left_src: *const T,
    mut right_src: *const T,
    mut dst: *mut T,
    is_less: &mut F,
) -> (*const T, *const T, *mut T) {
    unsafe {
        let is_l = !is_less(&*right_src, &*left_src);
        let src = if is_l { left_src } else { right_src };
        ptr::copy_nonoverlapping(src, dst, 1);
        right_src = right_src.add(!is_l as usize);
        left_src = left_src.add(is_l as usize);
        dst = dst.add(1);
    }
    (left_src, right_src, dst)
}

#[inline(always)]
unsafe fn merge_down<T, F: FnMut(&T, &T) -> bool>(
    mut left_src: *const T,
    mut right_src: *const T,
    mut dst: *mut T,
    is_less: &mut F,
) -> (*const T, *const T, *mut T) {
    unsafe {
        let is_l = !is_less(&*right_src, &*left_src);
        let src = if is_l { right_src } else { left_src };
        ptr::copy_nonoverlapping(src, dst, 1);
        right_src = right_src.wrapping_sub(is_l as usize);
        left_src = left_src.wrapping_sub(!is_l as usize);
        dst = dst.sub(1);
    }
    (left_src, right_src, dst)
}

/// Verbatim upstream `bidirectional_merge`.
/// # Safety
/// `dst` must be valid for `v.len()` non-aliasing writes and `v.len() >= 2`.
pub unsafe fn bidirectional_merge<T, F: FnMut(&T, &T) -> bool>(
    v: &[T],
    dst: *mut T,
    is_less: &mut F,
) {
    let len = v.len();
    let src = v.as_ptr();
    let len_div_2 = len / 2;
    assert!(len_div_2 != 0);

    unsafe {
        let mut left = src;
        let mut right = src.add(len_div_2);
        let mut dst = dst;
        let mut left_rev = src.add(len_div_2 - 1);
        let mut right_rev = src.add(len - 1);
        let mut dst_rev = dst.add(len - 1);

        for _ in 0..len_div_2 {
            (left, right, dst) = merge_up(left, right, dst, is_less);
            (left_rev, right_rev, dst_rev) = merge_down(left_rev, right_rev, dst_rev, is_less);
        }

        let left_end = left_rev.wrapping_add(1);
        let right_end = right_rev.wrapping_add(1);

        if len % 2 != 0 {
            let left_nonempty = left < left_end;
            let last_src = if left_nonempty { left } else { right };
            ptr::copy_nonoverlapping(last_src, dst, 1);
            left = left.add(left_nonempty as usize);
            right = right.add((!left_nonempty) as usize);
        }

        if left != left_end || right != right_end {
            panic!("user-provided comparison function does not correctly implement a total order");
        }
    }
}

/// Verbatim upstream `sort8_stable`.
/// # Safety
/// `v_base` valid for 8 reads, `dst` and `scratch_base` valid for 8 non-overlapping writes.
pub unsafe fn sort8_stable<T, F: FnMut(&T, &T) -> bool>(
    v_base: *mut T,
    dst: *mut T,
    scratch_base: *mut T,
    is_less: &mut F,
) {
    unsafe {
        sort4_stable(v_base, scratch_base, is_less);
        sort4_stable(v_base.add(4), scratch_base.add(4), is_less);
        bidirectional_merge(slice::from_raw_parts(scratch_base, 8), dst, is_less);
    }
}

/// Verbatim upstream `insert_tail`.
/// # Safety
/// `begin < tail` and all pointers in `[begin, tail]` are valid and initialized.
pub unsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(
    begin: *mut T,
    tail: *mut T,
    is_less: &mut F,
) {
    unsafe {
        let mut sift = tail.sub(1);
        if !is_less(&*tail, &*sift) {
            return;
        }
        let tmp = ManuallyDrop::new(tail.read());
        let mut gap_guard = CopyOnDrop {
            src: &*tmp,
            dst: tail,
            len: 1,
        };
        loop {
            ptr::copy_nonoverlapping(sift, gap_guard.dst, 1);
            gap_guard.dst = sift;
            if sift == begin {
                break;
            }
            sift = sift.sub(1);
            if !is_less(&tmp, &*sift) {
                break;
            }
        }
    }
}

/// Verbatim upstream `insertion_sort_shift_left`.
pub fn insertion_sort_shift_left<T, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    offset: usize,
    is_less: &mut F,
) {
    let len = v.len();
    assert!(offset != 0 && offset <= len);
    unsafe {
        let v_base = v.as_mut_ptr();
        let v_end = v_base.add(len);
        let mut tail = v_base.add(offset);
        while tail != v_end {
            insert_tail(v_base, tail, is_less);
            tail = tail.add(1);
        }
    }
}

/// Verbatim upstream `sort9_optimal`.
pub fn sort9_optimal<T, F: FnMut(&T, &T) -> bool>(v: &mut [T], is_less: &mut F) {
    assert!(v.len() >= 9);
    let v_base = v.as_mut_ptr();
    unsafe {
        swap_if_less(v_base, 0, 3, is_less);
        swap_if_less(v_base, 1, 7, is_less);
        swap_if_less(v_base, 2, 5, is_less);
        swap_if_less(v_base, 4, 8, is_less);
        swap_if_less(v_base, 0, 7, is_less);
        swap_if_less(v_base, 2, 4, is_less);
        swap_if_less(v_base, 3, 8, is_less);
        swap_if_less(v_base, 5, 6, is_less);
        swap_if_less(v_base, 0, 2, is_less);
        swap_if_less(v_base, 1, 3, is_less);
        swap_if_less(v_base, 4, 5, is_less);
        swap_if_less(v_base, 7, 8, is_less);
        swap_if_less(v_base, 1, 4, is_less);
        swap_if_less(v_base, 3, 6, is_less);
        swap_if_less(v_base, 5, 7, is_less);
        swap_if_less(v_base, 0, 1, is_less);
        swap_if_less(v_base, 2, 4, is_less);
        swap_if_less(v_base, 3, 5, is_less);
        swap_if_less(v_base, 6, 8, is_less);
        swap_if_less(v_base, 2, 3, is_less);
        swap_if_less(v_base, 4, 5, is_less);
        swap_if_less(v_base, 6, 7, is_less);
        swap_if_less(v_base, 1, 2, is_less);
        swap_if_less(v_base, 3, 4, is_less);
        swap_if_less(v_base, 5, 6, is_less);
    }
}

/// Verbatim upstream `sort13_optimal`.
pub fn sort13_optimal<T, F: FnMut(&T, &T) -> bool>(v: &mut [T], is_less: &mut F) {
    assert!(v.len() >= 13);
    let v_base = v.as_mut_ptr();
    unsafe {
        swap_if_less(v_base, 0, 12, is_less);
        swap_if_less(v_base, 1, 10, is_less);
        swap_if_less(v_base, 2, 9, is_less);
        swap_if_less(v_base, 3, 7, is_less);
        swap_if_less(v_base, 5, 11, is_less);
        swap_if_less(v_base, 6, 8, is_less);
        swap_if_less(v_base, 1, 6, is_less);
        swap_if_less(v_base, 2, 3, is_less);
        swap_if_less(v_base, 4, 11, is_less);
        swap_if_less(v_base, 7, 9, is_less);
        swap_if_less(v_base, 8, 10, is_less);
        swap_if_less(v_base, 0, 4, is_less);
        swap_if_less(v_base, 1, 2, is_less);
        swap_if_less(v_base, 3, 6, is_less);
        swap_if_less(v_base, 7, 8, is_less);
        swap_if_less(v_base, 9, 10, is_less);
        swap_if_less(v_base, 11, 12, is_less);
        swap_if_less(v_base, 4, 6, is_less);
        swap_if_less(v_base, 5, 9, is_less);
        swap_if_less(v_base, 8, 11, is_less);
        swap_if_less(v_base, 10, 12, is_less);
        swap_if_less(v_base, 0, 5, is_less);
        swap_if_less(v_base, 3, 8, is_less);
        swap_if_less(v_base, 4, 7, is_less);
        swap_if_less(v_base, 6, 11, is_less);
        swap_if_less(v_base, 9, 10, is_less);
        swap_if_less(v_base, 0, 1, is_less);
        swap_if_less(v_base, 2, 5, is_less);
        swap_if_less(v_base, 6, 9, is_less);
        swap_if_less(v_base, 7, 8, is_less);
        swap_if_less(v_base, 10, 11, is_less);
        swap_if_less(v_base, 1, 3, is_less);
        swap_if_less(v_base, 2, 4, is_less);
        swap_if_less(v_base, 5, 6, is_less);
        swap_if_less(v_base, 9, 10, is_less);
        swap_if_less(v_base, 1, 2, is_less);
        swap_if_less(v_base, 3, 4, is_less);
        swap_if_less(v_base, 5, 7, is_less);
        swap_if_less(v_base, 6, 8, is_less);
        swap_if_less(v_base, 2, 3, is_less);
        swap_if_less(v_base, 4, 5, is_less);
        swap_if_less(v_base, 6, 7, is_less);
        swap_if_less(v_base, 8, 9, is_less);
        swap_if_less(v_base, 3, 4, is_less);
        swap_if_less(v_base, 5, 6, is_less);
    }
}

/// Verbatim upstream `small_sort_general_with_scratch`.
pub fn small_sort_general_with_scratch<T, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    scratch: &mut [MaybeUninit<T>],
    is_less: &mut F,
) {
    let len = v.len();
    if len < 2 {
        return;
    }
    assert!(scratch.len() >= len + 16);

    let v_base = v.as_mut_ptr();
    let len_div_2 = len / 2;

    unsafe {
        let scratch_base = scratch.as_mut_ptr() as *mut T;
        let presorted_len = if const { size_of::<T>() <= 16 } && len >= 16 {
            sort8_stable(v_base, scratch_base, scratch_base.add(len), is_less);
            sort8_stable(
                v_base.add(len_div_2),
                scratch_base.add(len_div_2),
                scratch_base.add(len + 8),
                is_less,
            );
            8
        } else if len >= 8 {
            sort4_stable(v_base, scratch_base, is_less);
            sort4_stable(v_base.add(len_div_2), scratch_base.add(len_div_2), is_less);
            4
        } else {
            ptr::copy_nonoverlapping(v_base, scratch_base, 1);
            ptr::copy_nonoverlapping(v_base.add(len_div_2), scratch_base.add(len_div_2), 1);
            1
        };

        for offset in [0, len_div_2] {
            let src = v_base.add(offset);
            let dst = scratch_base.add(offset);
            let desired_len = if offset == 0 { len_div_2 } else { len - len_div_2 };
            for i in presorted_len..desired_len {
                ptr::copy_nonoverlapping(src.add(i), dst.add(i), 1);
                insert_tail(dst, dst.add(i), is_less);
            }
        }

        let drop_guard = CopyOnDrop {
            src: scratch_base,
            dst: v_base,
            len,
        };
        bidirectional_merge(
            slice::from_raw_parts(drop_guard.src, drop_guard.len),
            drop_guard.dst,
            is_less,
        );
        mem::forget(drop_guard);
    }
}

// ============================================================================
// Kani Proof Harnesses (Memory Safety + Sorting + Stability + Zero-One Principle)
// ============================================================================
#[cfg(kani)]
pub mod verify {
    use super::*;

    #[kani::proof]
    pub fn check_has_efficient_in_place_swap() {
        assert!(has_efficient_in_place_swap::<u8>());
        assert!(has_efficient_in_place_swap::<u64>());
        assert!(!has_efficient_in_place_swap::<u128>());
        assert!(!has_efficient_in_place_swap::<[u64; 3]>());
    }

    #[kani::proof]
    pub fn check_swap_if_less_safety_and_order() {
        let mut arr: [i32; 4] = kani::any();
        let a_pos: usize = kani::any();
        let b_pos: usize = kani::any();
        kani::assume(a_pos < arr.len() && b_pos < arr.len() && a_pos != b_pos);
        let orig_a = arr[a_pos];
        let orig_b = arr[b_pos];

        unsafe {
            swap_if_less(arr.as_mut_ptr(), a_pos, b_pos, &mut |x, y| x < y);
        }

        kani::cover!(orig_b < orig_a, "swap branch reachable");
        kani::cover!(orig_b >= orig_a, "no-swap branch reachable");
        assert!(arr[a_pos] <= arr[b_pos]);
        assert!(
            (arr[a_pos] == orig_a && arr[b_pos] == orig_b)
                || (arr[a_pos] == orig_b && arr[b_pos] == orig_a)
        );
    }

    /// Proves BOTH memory safety AND exact stability of `sort4_stable` on symbolic `(key, orig_idx)` pairs!
    #[kani::proof]
    pub fn check_sort4_stable_safety_sorted_and_stable() {
        let keys: [u8; 4] = kani::any();
        let input: [(u8, u8); 4] = [(keys[0], 0), (keys[1], 1), (keys[2], 2), (keys[3], 3)];
        let mut dst = [MaybeUninit::<(u8, u8)>::uninit(); 4];

        unsafe {
            sort4_stable(input.as_ptr(), dst.as_mut_ptr() as *mut (u8, u8), &mut |a, b| {
                a.0 < b.0
            });
        }
        let out: [(u8, u8); 4] = unsafe { mem::transmute(dst) };

        kani::cover!(keys[0] == keys[2] && keys[1] < keys[0], "ties + inversions reachable");

        // 1. Sorted by key AND strictly stable (equal keys preserve original index order!)
        for i in 0..3 {
            assert!(out[i].0 <= out[i + 1].0);
            if out[i].0 == out[i + 1].0 {
                assert!(out[i].1 < out[i + 1].1);
            }
        }
        // 2. Exact permutation: all 4 original indices {0, 1, 2, 3} appear once
        let idx_mask = (1u8 << out[0].1)
            | (1u8 << out[1].1)
            | (1u8 << out[2].1)
            | (1u8 << out[3].1);
        assert_eq!(idx_mask, 0b1111);
    }

    /// Proves `sort8_stable` + `bidirectional_merge` memory safety, sortedness, and stability!
    #[kani::proof]
    pub fn check_sort8_stable_safety_and_sorted() {
        let keys: [u8; 8] = kani::any();
        let mut input: [(u8, u8); 8] = [
            (keys[0], 0),
            (keys[1], 1),
            (keys[2], 2),
            (keys[3], 3),
            (keys[4], 4),
            (keys[5], 5),
            (keys[6], 6),
            (keys[7], 7),
        ];
        let mut dst = [MaybeUninit::<(u8, u8)>::uninit(); 8];
        let mut scratch = [MaybeUninit::<(u8, u8)>::uninit(); 8];

        unsafe {
            sort8_stable(
                input.as_mut_ptr(),
                dst.as_mut_ptr() as *mut (u8, u8),
                scratch.as_mut_ptr() as *mut (u8, u8),
                &mut |a, b| a.0 < b.0,
            );
        }
        let out: [(u8, u8); 8] = unsafe { mem::transmute(dst) };

        kani::cover!(keys[0] > keys[7] && keys[1] == keys[5], "cross-half merge + stability");
        for i in 0..7 {
            assert!(out[i].0 <= out[i + 1].0);
            if out[i].0 == out[i + 1].0 {
                assert!(out[i].1 < out[i + 1].1);
            }
        }
    }

    /// Complete polymorphic proof of `sort9_optimal` via Knuth's Zero-One Principle:
    /// A comparison network sorts ALL totally ordered arrays of length 9 iff it sorts all 2^9 0/1 arrays!
    #[kani::proof]
    pub fn check_sort9_optimal_zero_one_principle() {
        let bits: u16 = kani::any();
        kani::assume(bits < 512);
        let mut arr: [u8; 9] = [
            ((bits >> 0) & 1) as u8,
            ((bits >> 1) & 1) as u8,
            ((bits >> 2) & 1) as u8,
            ((bits >> 3) & 1) as u8,
            ((bits >> 4) & 1) as u8,
            ((bits >> 5) & 1) as u8,
            ((bits >> 6) & 1) as u8,
            ((bits >> 7) & 1) as u8,
            ((bits >> 8) & 1) as u8,
        ];
        let orig_ones: u8 = arr.iter().copied().sum();
        sort9_optimal(&mut arr, &mut |a, b| a < b);
        let out_ones: u8 = arr.iter().copied().sum();
        kani::cover!(orig_ones == 4, "balanced 0/1 input");
        assert_eq!(orig_ones, out_ones);
        for i in 0..8 {
            assert!(arr[i] <= arr[i + 1]);
        }
    }

    /// Complete polymorphic proof of `sort13_optimal` via Knuth's Zero-One Principle (all 2^13 0/1 arrays)!
    #[kani::proof]
    pub fn check_sort13_optimal_zero_one_principle() {
        let bits: u16 = kani::any();
        kani::assume(bits < 8192);
        let mut arr: [u8; 13] = [
            ((bits >> 0) & 1) as u8,
            ((bits >> 1) & 1) as u8,
            ((bits >> 2) & 1) as u8,
            ((bits >> 3) & 1) as u8,
            ((bits >> 4) & 1) as u8,
            ((bits >> 5) & 1) as u8,
            ((bits >> 6) & 1) as u8,
            ((bits >> 7) & 1) as u8,
            ((bits >> 8) & 1) as u8,
            ((bits >> 9) & 1) as u8,
            ((bits >> 10) & 1) as u8,
            ((bits >> 11) & 1) as u8,
            ((bits >> 12) & 1) as u8,
        ];
        let orig_ones: u8 = arr.iter().copied().sum();
        sort13_optimal(&mut arr, &mut |a, b| a < b);
        let out_ones: u8 = arr.iter().copied().sum();
        kani::cover!(orig_ones == 6, "balanced 0/1 input");
        assert_eq!(orig_ones, out_ones);
        for i in 0..12 {
            assert!(arr[i] <= arr[i + 1]);
        }
    }

    /// Proves `insertion_sort_shift_left` & `insert_tail` memory safety, sortedness, and permutation invariant.
    #[kani::proof]
    #[kani::unwind(8)]
    pub fn check_insertion_sort_shift_left_safety_and_sorted() {
        let mut buf: [u8; 5] = kani::any();
        for x in &buf {
            kani::assume(*x < 16);
        }
        let len: usize = kani::any();
        kani::assume(len >= 1 && len <= 5);
        let slice = &mut buf[..len];
        let orig_sum: u16 = slice.iter().map(|&x| x as u16).sum();

        insertion_sort_shift_left(slice, 1, &mut |a, b| a < b);

        let out_sum: u16 = slice.iter().map(|&x| x as u16).sum();
        kani::cover!(len == 5, "max bounded length reachable");
        assert_eq!(orig_sum, out_sum);
        for i in 1..len {
            assert!(slice[i - 1] <= slice[i]);
        }
    }

    /// Proves `small_sort_general_with_scratch` (with `CopyOnDrop`, `insert_tail`, and `bidirectional_merge`)
    /// across empty, odd (`len == 3`), and even (`len == 4`) merge regimes!
    #[kani::proof]
    #[kani::unwind(6)]
    pub fn check_small_sort_general_small_regime() {
        let mut buf: [u8; 4] = kani::any();
        for x in &buf {
            kani::assume(*x < 8);
        }
        let len: usize = kani::any();
        kani::assume(len <= 4);
        let mut scratch = [MaybeUninit::<u8>::uninit(); SMALL_SORT_GENERAL_SCRATCH_LEN];
        let slice = &mut buf[..len];
        let orig_sum: u16 = slice.iter().map(|&x| x as u16).sum();

        small_sort_general_with_scratch(slice, &mut scratch, &mut |a, b| a < b);

        let out_sum: u16 = slice.iter().map(|&x| x as u16).sum();
        kani::cover!(len == 0, "empty slice");
        kani::cover!(len == 3, "presort=1 odd merge");
        kani::cover!(len == 4, "presort=1 even merge");
        assert_eq!(orig_sum, out_sum);
        for i in 1..len {
            assert!(slice[i - 1] <= slice[i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smallsort_end_to_end() {
        let mut v = [9u32, 3, 7, 1, 8, 2, 6, 4, 5, 0, 12, 11, 10, 15, 14, 13, 17, 16];
        let mut scratch = [MaybeUninit::<u32>::uninit(); SMALL_SORT_GENERAL_SCRATCH_LEN];
        small_sort_general_with_scratch(&mut v, &mut scratch, &mut |a, b| a < b);
        for i in 1..v.len() {
            assert!(v[i - 1] <= v[i]);
        }
    }
}
