generator sample_digests
    kind utf8
    output Utf8
    min_len 1
    max_len 32
end

property short_strings_not_valid_digests
    forall s: Utf8 from sample_digests
    invariant is_valid_digest(s) == false
    max_cases 24
    shrink_max_steps 8
end

scenario policy_core_checks
    entry is_valid_digest
    seed 42
    event at 0ms call "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    assert valid_digest is_valid_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == true
    assert upper_hex_rejected is_valid_digest("sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef") == false
    assert bad_currency currency_is_valid("us") == false
    assert good_currency currency_is_valid("USD") == true
    assert tz_utc_norm rfc3339_normalizes_to("2026-12-14T04:00:00-05:00", "2026-12-14T09:00:00Z") == true
    assert frac_trim rfc3339_normalizes_to("2026-12-14T12:00:00.900Z", "2026-12-14T12:00:00.9Z") == true
    assert subsec_span rfc3339_span_equals("2026-12-14T12:00:00.900Z", "2026-12-14T13:00:00.800Z", 3599) == true
    assert ident_ws ident_is_valid(" us-west ") == false
    assert ident_ok ident_is_valid("us-west") == true
    assert sample_ok sample_policy_valid("acme-requester") == true
    assert sample_bad sample_policy_valid("") == false
end
