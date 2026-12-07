use super::*;
use crate::{ai::AiFailure, test_support::TestDirectory};

fn invalid_ready_config(model: Option<&str>, key: &str) -> Config {
    let dir = TestDirectory::new();
    let prompt = dir.write("prompt.txt", "synthetic prompt\n");
    let credential = dir.write("key", key);
    let model_line = model.map_or(String::new(), |model| format!("AI_model {model}\n"));
    let path = dir.write("config.conf", format!(
        "AI_enabled yes\nAI_provider openai\n{model_line}AI_prompt_file {}\nAI_credential file:{}\n\
         filter[local] = header_subject:test:WARN\nfilter[ai] = ai_said:spam:REJECT\n",
        prompt.display(), credential.display()));
    let config = load_config(path);
    assert_eq!(config.ai.unavailable, AiFailure::Configuration);
    assert!(config.ai.settings.is_none());
    let values = std::collections::HashMap::from([("header_subject".into(), "test".into())]);
    assert_eq!(
        crate::filter::filter_check(&values, &config).unwrap().0,
        "WARN"
    );
    assert_eq!(config.ai_filters.len(), 1);
    assert!(!format!("{config:?}").contains("synthetic-credential"));
    config
}

#[test]
fn missing_model_is_unavailable_without_replacing_it_or_stopping_local_filters() {
    invalid_ready_config(None, "synthetic-credential");
}

#[test]
fn empty_credential_is_unavailable_and_local_filters_continue() {
    invalid_ready_config(Some("synthetic-model"), "");
}

#[test]
fn whitespace_only_credential_is_unavailable_and_local_filters_continue() {
    invalid_ready_config(Some("synthetic-model"), " \t\n");
}

#[test]
fn partitions_whole_filters_even_when_disabled_and_keeps_include_order() {
    let dir = TestDirectory::new();
    let include = dir.path().join("included");
    std::fs::create_dir(&include).unwrap();
    std::fs::write(
        include.join("rules.conf"),
        "filter[included] = ai_said:^safe$:ACCEPT\n",
    )
    .unwrap();
    let path = dir.write(
        "config.conf",
        format!(
            "filter[same] = header_subject:a:REJECT\n\
         filter[same] = header_subject:b:AND, ai_said:^spam$:REJECT\n\
         include {}\n\n\
         filter[last] = header_subject:c:WARN\n\
         AI_timeout_ms 25\n",
            include.display()
        ),
    );
    let config = load_config(path);
    assert_eq!(
        config
            .filters
            .iter()
            .map(|f| f.0.as_str())
            .collect::<Vec<_>>(),
        ["same", "last"]
    );
    assert_eq!(
        config
            .ai_filters
            .iter()
            .map(|f| f.0.as_str())
            .collect::<Vec<_>>(),
        ["same", "included"]
    );
    assert_eq!(config.ai_filters[0].1.len(), 2);
    assert!(config.ai.settings.is_none());
}

#[test]
fn rejects_entire_ai_definition_without_changing_legacy_partial_parsing() {
    let dir = TestDirectory::new();
    let path = dir.write(
        "config.conf",
        "filter[bad_ai_regex] = ai_said:[:AND, header_subject:x:REJECT\n\
         filter[bad_normal_regex] = header_subject:[:AND, ai_said:spam:REJECT\n\
         filter[bad_syntax] = header_subject:x:AND, ai_said\n\
         filter[bad_action] = ai_said:spam:UNKNOWN, header_subject:x:REJECT\n\
         filter[bad_case] = ai_said:spam:reject\n\
         filter[legacy] = header_subject:[:AND, header_subject:x:REJECT\n\
         filter[valid] = ai_said:!^safe$:OR, header_subject:x:WARN\n",
    );
    let config = load_config(path);
    assert_eq!(config.filters.len(), 1);
    assert_eq!(config.filters[0].0, "legacy");
    assert_eq!(config.ai_filters.len(), 1);
    assert_eq!(config.ai_filters[0].0, "valid");
}

#[test]
fn loads_prompt_exactly_and_redacts_secrets_from_debug() {
    let dir = TestDirectory::new();
    let prompt = "  synthetic prompt \n日本語\n";
    let prompt_file = dir.write("prompt.txt", prompt);
    let key_file = dir.write("key.txt", "synthetic-only-bearer-key\n");
    let path = dir.write(
        "config.conf",
        format!(
            "filter[ai] = ai_said:^spam$:REJECT\n\
         AI_enabled yes\nAI_provider gemini\nAI_model synthetic-model\n\
         AI_credential file:{}\nAI_prompt_file {}\n\
         AI_max_concurrent_requests 0\nAI_max_text_kib 128\n",
            key_file.display(),
            prompt_file.display()
        ),
    );
    let config = load_config(path);
    let settings = config.ai.settings.as_ref().unwrap();
    assert_eq!(&*settings.prompt, prompt);
    assert_eq!(settings.max_text_bytes, 131072);
    assert_eq!(config.ai.max_concurrent_requests, Some(0));
    let debug = format!("{config:?}");
    assert!(!debug.contains("synthetic-only-bearer-key"));
    assert!(!debug.contains(prompt));
    assert_eq!(config.ai_filters.len(), 1);
}

#[test]
fn invalid_ai_settings_are_not_silently_defaulted() {
    for (key, value) in [
        ("AI_enabled", "perhaps"),
        ("AI_provider", "unknown"),
        ("AI_timeout_ms", "0"),
        ("AI_timeout_ms", "-1"),
        ("AI_timeout_ms", "18446744073709551616"),
        ("AI_max_concurrent_requests", "-1"),
        ("AI_max_text_kib", "17"),
    ] {
        let dir = TestDirectory::new();
        let path = dir.write("config.conf", format!(
            "{key} {value}\nfilter[ai] = ai_said:spam:REJECT\nfilter[local] = header_subject:x:WARN\n"
        ));
        let config = load_config(path);
        assert!(config.ai.settings.is_none(), "{key}");
        assert_eq!(config.ai.unavailable, AiFailure::Configuration, "{key}");
        assert_eq!(config.ai.max_concurrent_requests, None);
        assert_eq!(config.ai_filters.len(), 1);
        assert_eq!(config.filters.len(), 1);
    }
}
