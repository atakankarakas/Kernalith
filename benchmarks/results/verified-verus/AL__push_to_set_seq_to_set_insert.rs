use vstd::prelude::*;

fn main() {}

verus! {

pub proof fn push_to_set_eq_to_set_insert<A>(s: Seq<A>, e: A)
    ensures s.push(e).to_set() == s.to_set().insert(e)
{
    assert forall |a| s.push(e).to_set().contains(a) <==> s.to_set().insert(e).contains(a) by {
        if a == e {
            assert(s.push(e)[s.len() as int] == e);
        } else if s.push(e).contains(a) {
            let i = choose |i: int| 0 <= i < s.push(e).len() && s.push(e)[i] == a;
            assert(s[i] == a);
        } else if s.contains(a) {
            let i = choose |i: int| 0 <= i < s.len() && s[i] == a;
            assert(s.push(e)[i] == a);
        }
    };
    assert(s.push(e).to_set() =~= s.to_set().insert(e));
}

} // verus!