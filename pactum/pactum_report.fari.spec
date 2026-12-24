generator bool_flags
    kind int_range
    output Int64
    min_int 0
    max_int 1
end

property valid_demo_requires_ok
    forall x: Int64 from bool_flags
    invariant demo_report_bool_prop(x) == true
    max_cases 8
    shrink_max_steps 2
end

scenario report_demo_checks
    entry demo_report_ok_check
    seed 42
    event at 0ms call true
    assert distinct demo_spec_parties_distinct() == true
    assert ok_branch demo_report_ok_check(true) == true
    assert err_branch demo_report_ok_check(false) == false
end
