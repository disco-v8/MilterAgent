use super::*;
use crate::{
    ai::{AiFailure, AiResult, Classification},
    init::load_config,
    test_support::TestDirectory,
};

fn prepare(text: &str, values: &[(&str, &str)]) -> StagedFilters {
    let dir = TestDirectory::new();
    let path = dir.write("config.conf", text);
    let values = values
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    StagedFilters::prepare(&values, load_config(path)).unwrap()
}

#[test]
fn ai_regex_runtime_error_cannot_become_a_negated_match() {
    let regex = fancy_regex::RegexBuilder::new("(?i)(s|p|sp)*(?>z)")
        .backtrack_limit(0)
        .build()
        .unwrap();
    assert!(regex.is_match("spam").is_err());
    let rules = [crate::init::FilterRule {
        key: "ai_said".into(),
        regex,
        negate: true,
        action: "REJECT".into(),
    }];
    assert_eq!(
        process_single_filter(
            &HashMap::new(),
            &rules,
            &Arc::new(AtomicBool::new(false)),
            "test",
            0,
            Some(AiResult::Classified(Classification::Spam))
        ),
        FilterStep::NoMatch
    );
}

#[test]
fn local_stages_suppress_ai_without_changing_or_semantics() {
    for (rules, expected) in [
        (
            "filter[local] = x:T:WARN\nfilter[ai] = ai_said:spam:REJECT\n",
            "WARN",
        ),
        ("filter[ai] = x:F:AND, ai_said:spam:REJECT\n", "NONE"),
        (
            "filter[ai] = x:T:OR, x:F:AND, ai_said:spam:REJECT\n",
            "REJECT",
        ),
        (
            "filter[wait] = ai_said:spam:REJECT\nfilter[local_ai] = x:T:OR, ai_said:spam:DROP\n",
            "DROP",
        ),
    ] {
        let staged = prepare(rules, &[("x", "T")]);
        assert!(staged.pending.is_empty());
        assert_eq!(
            staged
                .resume(AiResult::Unavailable(AiFailure::Disabled))
                .unwrap()
                .unwrap()
                .0,
            expected
        );
    }
}

#[test]
fn unavailable_never_matches_negation_but_false_or_continues() {
    for (rules, expected) in [
        ("filter[ai] = ai_said:!^spam$:REJECT\n", "NONE"),
        ("filter[ai] = ai_said:!^spam$:AND, x:T:REJECT\n", "NONE"),
        ("filter[ai] = ai_said:^spam$:OR, x:T:WARN\n", "WARN"),
    ] {
        let staged = prepare(rules, &[("x", "T"), ("ai_said", "spam")]);
        assert_eq!(staged.pending.len(), 1);
        assert_eq!(
            staged
                .resume(AiResult::Unavailable(AiFailure::Timeout))
                .unwrap()
                .unwrap()
                .0,
            expected
        );
    }
}

#[test]
fn collects_all_pending_filters_and_shares_one_resolved_value() {
    let text = (0..24)
        .map(|i| {
            format!(
                "filter[same] = x:T:AND, ai_said:^spam$:AND, ai_said:!^safe$:{}\n",
                if i == 23 { "REJECT" } else { "WARN" }
            )
        })
        .collect::<String>();
    let staged = prepare(&text, &[("x", "T"), ("ai_said", "safe")]);
    assert_eq!(
        staged.pending.len(),
        24,
        "pending must not stop later filters in its chunk"
    );
    assert!(staged.pending.iter().all(|cursor| cursor.rule_index == 1));
    let result = staged
        .resume(AiResult::Classified(Classification::Spam))
        .unwrap()
        .unwrap()
        .0;
    assert!(matches!(result.as_str(), "WARN" | "REJECT"));
}

#[test]
fn continuation_starts_at_unexecuted_ai_rule_not_at_the_prefix() {
    let rule = |key: &str, pattern: &str, action: &str| crate::init::FilterRule {
        key: key.into(),
        regex: fancy_regex::Regex::new(pattern).unwrap(),
        negate: false,
        action: action.into(),
    };
    let rules = [rule("x", "T", "AND"), rule("ai_said", "^spam$", "REJECT")];
    let stop = Arc::new(AtomicBool::new(false));
    let values = HashMap::from([("x".into(), "T".into())]);
    assert_eq!(
        process_single_filter(&values, &rules, &stop, "test", 0, None),
        FilterStep::NeedsAi(1)
    );
    // A deliberately different prefix value detects accidental replay in this isolated evaluator test.
    let values = HashMap::from([("x".into(), "F".into())]);
    assert_eq!(
        process_single_filter(
            &values,
            &rules,
            &stop,
            "test",
            1,
            Some(AiResult::Classified(Classification::Spam))
        ),
        FilterStep::Action("REJECT".into())
    );
}
