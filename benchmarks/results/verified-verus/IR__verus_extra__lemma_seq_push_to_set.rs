use vstd::prelude::*;

fn main() {}

verus! {

pub proof fn lemma_seq_push_to_set<A>(s: Seq<A>, x: A)
    ensures
        s.push(x).to_set() == s.to_set().insert(x),
{
    assert forall |a| s.push(x).to_set().contains(a) <==> s.to_set().insert(x).contains(a) by {
        if a == x {
            assert(s.push(x)[s.len() as int] == x);
        } else if s.push(x).contains(a) {
            let i = choose |i: int| 0 <= i < s.push(x).len() && s.push(x)[i] == a;
            assert(s[i] == a);
        } else if s.contains(a) {
            let i = choose |i: int| 0 <= i < s.len() && s[i] == a;
            assert(s.push(x)[i] == a);
        }
    };
    assert(s.push(x).to_set() =~= s.to_set().insert(x));
}

} // verus!