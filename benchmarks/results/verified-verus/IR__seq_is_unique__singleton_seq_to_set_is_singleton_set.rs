use vstd::prelude::*;

fn main() {}

verus! {

pub proof fn singleton_seq_to_set_is_singleton_set<T>(x: T)
    ensures
        seq![x].to_set() == set![x],
{
    assert forall |a| seq![x].to_set().contains(a) <==> set![x].contains(a) by {
        if a == x {
            assert(seq![x][0] == x);
        }
    };
    assert(seq![x].to_set() =~= set![x]);
}

} // verus!