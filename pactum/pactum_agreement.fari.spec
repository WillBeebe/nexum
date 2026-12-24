generator sample_digests
    kind utf8
    output Utf8
    min_len 1
    max_len 32
end

property arbitrary_gap_digest_rejected_on_skipped_rev
    forall d: Utf8 from sample_digests
    invariant chain_link_gap_rejected(d) == true
    max_cases 16
    shrink_max_steps 4
end

scenario agreement_chain_and_binding_checks
    entry chain_link_gap_rejected
    seed 42
    event at 0ms call "sha256:3333333333333333333333333333333333333333333333333333333333333333"
    assert valid_chain valid_two_step_chain_ok() == true
    assert skip_rev_rejected chain_link_gap_rejected("sha256:2222222222222222222222222222222222222222222222222222222222222222") == true
    assert dup_app_rejected duplicate_approval_rejected() == true
end
