generator sample_bad_json
    kind utf8
    output Utf8
    min_len 1
    max_len 16
end

property short_random_strings_fail_policy_json
    forall s: Utf8 from sample_bad_json
    invariant policy_json_ok(s) == false
    max_cases 20
    shrink_max_steps 8
end

scenario json_strict_validation_checks
    entry policy_json_ok
    seed 42
    event at 0ms call "{\"schema\":\"pactum-policy/v1\",\"party_id\":\"a\"}"
    assert full_policy sample_full_policy_json_ok() == true
    assert unknown_field policy_json_ok("{\"schema\":\"pactum-policy/v1\",\"allow_regions\":[\"us-west\"]}") == false
    assert wrong_case policy_json_ok("{\"SCHEMA\":\"pactum-policy/v1\"}") == false
    assert case_variant_dup policy_json_ok("{\"review\":{\"require_independent_witness\":true,\"REQUIRE_INDEPENDENT_WITNESS\":false}}") == false
    assert exact_dup policy_json_ok("{\"budget\":{\"max_cents\":5000,\"max_cents\":100}}") == false
    assert trailing_garbage policy_json_ok("{\"party_id\":\"a\"} {\"extra\":true}") == false
    assert missing_required public_key_json_ok("{\"schema\":\"pactum-public-key/v1\",\"party_id\":\"a\"}") == false
    assert null_required public_key_json_ok("{\"schema\":\"pactum-public-key/v1\",\"party_id\":\"a\",\"public_key\":null}") == false
    assert valid_public_key public_key_json_ok("{\"schema\":\"pactum-public-key/v1\",\"party_id\":\"a\",\"public_key\":\"k\"}") == true
    assert valid_keyring keyring_json_ok("{\"schema\":\"pactum-keyring/v1\",\"keys\":{\"alice\":\"k1\",\"bob\":\"k2\"}}") == true
end
