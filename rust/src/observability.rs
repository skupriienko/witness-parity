//! VLSI stuck-at-fault oracle classification and MSA sensitivity scoring.

use std::collections::BTreeMap;

use crate::canonical::JsonVal;

pub fn classify_oracle_flags(flags: &BTreeMap<String, JsonVal>) -> (&'static str, Vec<&'static str>) {
    const PATTERNS: [(&str, &str); 16] = [
        ("tautology_const", "TAUTOLOGY_CONST"),
        ("tautology_bool", "TAUTOLOGY_BOOL"),
        ("self_compare", "SELF_COMPARE"),
        ("none_only_assert", "NONE_ONLY_ASSERT"),
        ("type_only_assert", "TYPE_ONLY_ASSERT"),
        ("len_ge_zero", "LEN_GE_ZERO"),
        ("swallowed_except", "SWALLOWED_EXCEPT"),
        ("unverified_mock", "UNVERIFIED_MOCK"),
        ("no_exception_match", "NO_EXCEPTION_MATCH"),
        ("uncoupled_sut_call", "UNCOUPLED_SUT_CALL"),
        ("missing_ret_assert", "MISSING_RET_ASSERT"),
        ("dead_branch_pred", "DEAD_BRANCH_PRED"),
        ("shadowed_assert", "SHADOWED_ASSERT"),
        ("ignored_exit_code", "IGNORED_EXIT_CODE"),
        ("empty_param_table", "EMPTY_PARAM_TABLE"),
        ("patched_sut_itself", "PATCHED_SUT_ITSELF"),
    ];
    let mut hits = Vec::new();
    for (key, label) in PATTERNS {
        if matches!(flags.get(key), Some(JsonVal::Bool(true))) {
            hits.push(label);
        }
    }
    let color = if hits.is_empty() { "WHITE" } else { "BLACK" };
    (color, hits)
}

pub fn compute_msa_metrics(white_count: i128, black_count: i128) -> (f64, f64, i128, &'static str) {
    let total = white_count + black_count;
    if total <= 0 {
        return (0.0, 100.0, 0, "BLACK");
    }
    let ratio = (white_count as f64) / (total as f64);
    let grr_pct = ((1.0 - ratio) * 100.0 * 100.0).round() / 100.0;
    let ndc = ((ratio * 10.0).floor() as i128).max(0);
    let verdict = if black_count == 0 && white_count > 0 {
        "WHITE"
    } else {
        "BLACK"
    };
    let ratio_rounded = (ratio * 10000.0).round() / 10000.0;
    (ratio_rounded, grr_pct, ndc, verdict)
}
