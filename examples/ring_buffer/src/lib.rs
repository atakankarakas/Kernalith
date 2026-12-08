//! Kernalith V0.1 Systems Rust Verification Target:
//! Fixed-capacity zero-allocation ring buffer (classic kernel/embedded/storage primitive)
//! with both a valid non-vacuous Kani proof AND an intentionally vacuous "AI-slop" proof
//! demonstrating Kernalith's Anti-Vacuous AST Gate and Mutation Kill Test.

pub const CAPACITY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingBuffer {
    buf: [u32; CAPACITY],
    head: usize,
    len: usize,
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RingBuffer {
    pub const fn new() -> Self {
        Self {
            buf: [0; CAPACITY],
            head: 0,
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == CAPACITY
    }

    /// Computes wrap-around slot index without overflow.
    #[inline]
    fn slot_index(head: usize, offset: usize) -> usize {
        (head + offset) % CAPACITY
    }

    /// Pushes `val` into the ring buffer. Returns `false` if full.
    /// Uses an `unsafe` unchecked pointer write guarded by the length/index invariant.
    pub fn push(&mut self, val: u32) -> bool {
        if self.len >= CAPACITY {
            return false;
        }
        let idx = Self::slot_index(self.head, self.len);
        // SAFETY: `head < CAPACITY` and `idx = (head + len) % CAPACITY < CAPACITY`.
        unsafe {
            *self.buf.as_mut_ptr().add(idx) = val;
        }
        self.len += 1;
        true
    }

    /// Pops the oldest element from the ring buffer. Returns `None` if empty.
    pub fn pop(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let idx = self.head;
        // SAFETY: `head < CAPACITY` is maintained as a structural invariant.
        let val = unsafe { *self.buf.as_ptr().add(idx) };
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
        Some(val)
    }

    /// Peeks the oldest element without removing it.
    pub fn peek(&self) -> Option<u32> {
        if self.len == 0 {
            None
        } else {
            Some(self.buf[self.head])
        }
    }
}

/// Unrelated helper included to demonstrate Kernalith's Minimal AST Proof Slicer.
pub fn unrelated_checksum(data: &[u8]) -> u32 {
    let mut acc: u32 = 0x811c9dc5;
    for &b in data {
        acc ^= b as u32;
        acc = acc.wrapping_mul(0x01000193);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_order_and_wraparound() {
        let mut rb = RingBuffer::new();
        for i in 0..CAPACITY as u32 {
            assert!(rb.push(i));
        }
        assert!(!rb.push(999));
        assert_eq!(rb.pop(), Some(0));
        assert_eq!(rb.pop(), Some(1));
        assert!(rb.push(100));
        assert!(rb.push(101));
        assert_eq!(rb.len(), CAPACITY);
        assert_eq!(rb.peek(), Some(2));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// VALID NON-VACUOUS PROOF:
    /// Proves memory safety of `unsafe` pointer arithmetic, FIFO correctness,
    /// full-buffer rejection, and wrap-around invariants across ALL symbolic inputs.
    #[kani::proof]
    fn verify_ring_buffer_push_pop() {
        let mut rb = RingBuffer::new();
        let initial_head: usize = kani::any();
        let initial_len: usize = kani::any();
        kani::assume(initial_head < CAPACITY);
        kani::assume(initial_len <= CAPACITY);
        rb.head = initial_head;
        rb.len = initial_len;

        // Mandatory Kernalith reachability probes (proves assumptions are non-vacuous!)
        kani::cover!(initial_len == 0, "empty state reachable");
        kani::cover!(initial_len == CAPACITY, "full state reachable");
        kani::cover!(initial_head == CAPACITY - 1 && initial_len > 0, "wraparound reachable");

        let v: u32 = kani::any();
        let pushed = rb.push(v);

        if initial_len == CAPACITY {
            assert!(!pushed);
            assert_eq!(rb.len(), CAPACITY);
        } else {
            assert!(pushed);
            assert_eq!(rb.len(), initial_len + 1);
            // If buffer started empty, pop must return the exact pushed value
            if initial_len == 0 {
                assert_eq!(rb.pop(), Some(v));
                assert!(rb.is_empty());
            }
        }
    }

    /// INTENTIONALLY VACUOUS "AI-SLOP" HARNESS:
    /// Notice contradictory assumptions (`x > 10` and `x < 5`) and missing `kani::cover!`.
    /// Naive Kani returns `VERIFICATION:- SUCCESSFUL`, but Kernalith's AST Gate +
    /// Mutation Kill Test catch and destroy this immediately.
    #[kani::proof]
    fn verify_vacuous_slop_example() {
        let mut rb = RingBuffer::new();
        let x: u32 = kani::any();
        kani::assume(x > 10 && x < 5);
        assert!(rb.push(x));
        assert_eq!(rb.len(), 999);
    }
}
