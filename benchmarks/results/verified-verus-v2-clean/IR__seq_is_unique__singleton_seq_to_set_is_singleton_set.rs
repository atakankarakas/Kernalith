use vstd::prelude::*;
fn main() {}
verus! {

pub proof fn singleton_seq_to_set_is_singleton_set<T>(x: T)
    ensures
        seq![x].to_set() == set![x],
{
    broadcast use vstd::seq_lib::group_seq_properties, vstd::seq::group_seq_lemmas, vstd::set_lib::group_set_properties, vstd::set_lib::group_set_lib_default, vstd::map_lib::group_map_properties, vstd::map_lib::group_map_extra, vstd::multiset::group_multiset_properties;
    assert((seq ! [x] . to_set ()) =~= (set ! [x]));
}

} // verus!
