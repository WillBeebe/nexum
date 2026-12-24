generator sample_parties
    kind utf8
    output Utf8
    min_len 1
    max_len 16
end

property self_negotiation_always_rejected
    forall p: Utf8 from sample_parties
    invariant same_party_rejected(p) == true
    max_cases 16
    shrink_max_steps 4
end

scenario negotiate_core_checks
    entry same_party_rejected
    seed 42
    event at 0ms call "acme"
    assert sample_ok negotiate_sample_ok("zulu-requester", "alpha-executor") == true
    assert commutative negotiate_sample_ok("alpha-executor", "zulu-requester") == true
    assert subsec_short subsec_span_conflict_rejected() == true
    assert same_party same_party_rejected("acme") == true
end
