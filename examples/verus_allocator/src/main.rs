// Kernalith V0.2 Real Verus Systems Target (VeruSAGE-Bench style):
// Fixed-pool Memory Slot / Frame Allocator with mathematical invariants
// verified deductively by Verus + Z3.

use vstd::arithmetic::div_mod::{lemma_fundamental_div_mod, lemma_mod_multiples_basic};
use vstd::prelude::*;

verus! {

pub struct SlotAllocator {
    pub capacity: usize,
    pub allocated: usize,
}

impl SlotAllocator {
    pub closed spec fn inv(&self) -> bool {
        self.allocated <= self.capacity
    }

    pub closed spec fn free_slots(&self) -> int {
        (self.capacity - self.allocated) as int
    }

    pub fn new(capacity: usize) -> (out: Self)
        ensures
            out.inv(),
            out.capacity == capacity,
            out.allocated == 0,
            out.free_slots() == capacity as int,
    {
        SlotAllocator {
            capacity,
            allocated: 0,
        }
    }

    pub fn alloc(&mut self) -> (ok: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).capacity == old(self).capacity,
            ok <==> old(self).allocated < old(self).capacity,
            ok ==> final(self).allocated == old(self).allocated + 1,
            !ok ==> final(self).allocated == old(self).allocated,
    {
        if self.allocated < self.capacity {
            self.allocated = self.allocated + 1;
            true
        } else {
            false
        }
    }

    pub fn free(&mut self) -> (ok: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).capacity == old(self).capacity,
            ok <==> old(self).allocated > 0,
            ok ==> final(self).allocated == old(self).allocated - 1,
            !ok ==> final(self).allocated == old(self).allocated,
    {
        if self.allocated > 0 {
            self.allocated = self.allocated - 1;
            true
        } else {
            false
        }
    }
}

pub fn align_up_checked(addr: usize, align: usize) -> (res: Option<usize>)
    requires
        align > 0,
    ensures
        match res {
            Some(v) => v >= addr && v % align == 0 && (v - addr) < align,
            None => true,
        },
{
    let rem = addr % align;
    if rem == 0 {
        Some(addr)
    } else {
        let delta = align - rem;
        if addr <= usize::MAX - delta {
            let aligned = addr + delta;
            proof {
                let q = (addr as int) / (align as int);
                lemma_fundamental_div_mod(addr as int, align as int);
                assert(aligned as int == (q + 1) * (align as int)) by (nonlinear_arith)
                    requires
                        align > 0,
                        rem == addr % align,
                        delta == align - rem,
                        aligned == addr + delta,
                        addr as int == (align as int) * q + (rem as int);
                lemma_mod_multiples_basic(q + 1, align as int);
            }
            Some(aligned)
        } else {
            None
        }
    }
}

} // verus!

fn main() {}
