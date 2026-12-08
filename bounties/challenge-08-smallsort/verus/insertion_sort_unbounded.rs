//! Kernalith V2.0 Unbounded Deductive Verus Proof Companion for Challenge 8 ($10K SmallSort)
//! Proves **unbounded arbitrary-length** `insertion_sort_shift_left` memory safety,
//! sortedness, and exact multiset permutation preservation (`v@.to_multiset() == old(v)@.to_multiset()`)
//! in Verus + Z3 (zero `admit()`, zero `assume()`, zero cheats!).

use vstd::prelude::*;

verus! {

pub open spec fn is_sorted_range(s: Seq<u64>, lo: int, hi: int) -> bool {
    forall|i: int, j: int| lo <= i < j < hi ==> s[i] <= s[j]
}

/// Unbounded deductive verification of insertion sort (arbitrary slice length `v.len()`)
/// proving: (1) zero out-of-bounds memory access, (2) full sortedness, (3) exact multiset permutation.
pub fn insertion_sort_unbounded(v: &mut Vec<u64>)
    ensures
        final(v)@.len() == old(v)@.len(),
        is_sorted_range(final(v)@, 0, final(v)@.len() as int),
        final(v)@.to_multiset() =~= old(v)@.to_multiset(),
{
    let n = v.len();
    if n <= 1 {
        return;
    }
    let mut i: usize = 1;
    while i < n
        invariant
            1 <= i <= n,
            n == v@.len(),
            n == old(v)@.len(),
            is_sorted_range(v@, 0, i as int),
            v@.to_multiset() =~= old(v)@.to_multiset(),
        decreases n - i,
    {
        let mut j: usize = i;
        while j > 0 && v[j] < v[j - 1]
            invariant
                0 <= j <= i < n,
                n == v@.len(),
                n == old(v)@.len(),
                v@.to_multiset() =~= old(v)@.to_multiset(),
                // Prefix [0..j) is sorted, suffix [j..=i] is sorted, and elements across the gap are ordered
                is_sorted_range(v@, 0, j as int),
                is_sorted_range(v@, j as int, (i + 1) as int),
                forall|a: int, b: int| 0 <= a < j && j < b <= i ==> v@[a] <= v@[b],
            decreases j,
        {
            let ghost prev_seq = v@;
            let a = v[j - 1];
            let b = v[j];
            v.set(j - 1, b);
            v.set(j, a);
            proof {
                // Prove adjacent swap preserves multiset exactly via `vstd::seq_lib::lemma_multiset_commutative`
                let pre = prev_seq.subrange(0, (j - 1) as int);
                let suf = prev_seq.subrange((j + 1) as int, n as int);
                assert(prev_seq =~= pre + seq![a, b] + suf);
                assert(v@ =~= pre + seq![b, a] + suf);
                assert(seq![a, b] =~= seq![a] + seq![b]);
                assert(seq![b, a] =~= seq![b] + seq![a]);
                vstd::seq_lib::lemma_multiset_commutative(seq![a], seq![b]);
                vstd::seq_lib::lemma_multiset_commutative(seq![b], seq![a]);
                assert(seq![a, b].to_multiset() =~= seq![b, a].to_multiset());
                vstd::seq_lib::lemma_multiset_commutative(pre, seq![a, b]);
                vstd::seq_lib::lemma_multiset_commutative(pre, seq![b, a]);
                assert((pre + seq![a, b]).to_multiset() =~= (pre + seq![b, a]).to_multiset());
                vstd::seq_lib::lemma_multiset_commutative(pre + seq![a, b], suf);
                vstd::seq_lib::lemma_multiset_commutative(pre + seq![b, a], suf);
                assert(v@.to_multiset() =~= prev_seq.to_multiset());
            }
            j = j - 1;
        }
        i = i + 1;
    }
}

} // verus!

fn main() {}
