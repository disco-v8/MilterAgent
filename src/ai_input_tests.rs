use super::*;
use mail_parser::MessageParser;

fn input(raw: &str, headers: HashMap<String, Vec<String>>, limit: usize) -> Value {
    let parser = MessageParser::default();
    let message = parser.parse(raw.as_bytes()).unwrap();
    let value = build_mail_input(&message, &headers, limit).unwrap();
    assert!(value.len() <= limit);
    serde_json::from_str(&value).unwrap()
}

#[test]
fn nested_messages_use_local_attachment_ids_without_reordering_parts() {
    let raw = concat!(
        "Content-Type: multipart/mixed; boundary=outer\r\n\r\n",
        "--outer\r\nContent-Type: text/plain\r\n\r\nouter-body\r\n",
        "--outer\r\nContent-Type: message/rfc822\r\n\r\n",
        "Content-Type: multipart/mixed; boundary=inner\r\n\r\n",
        "--inner\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\ninner-attachment\r\n",
        "--inner\r\nContent-Type: message/rfc822\r\n\r\n",
        "Content-Type: multipart/mixed; boundary=deep\r\n\r\n",
        "--deep\r\nContent-Type: text/html\r\n\r\n<b>deep-body</b>\r\n",
        "--deep\r\nContent-Type: image/png\r\nContent-ID: <img>\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        "SU5MSU5FLUJJTkFSWS1DQU5BUlk=\r\n--deep--\r\n",
        "--inner--\r\n--outer--\r\n"
    );
    let parser = MessageParser::default();
    let message = parser.parse(raw.as_bytes()).unwrap();
    let ids = AttachmentIds::new(&message);
    assert_eq!(ids.0.len(), 3);
    let inner = message.parts.iter().find_map(|p| p.message()).unwrap();
    let deep = inner.parts.iter().find_map(|p| p.message()).unwrap();
    assert!(
        deep.parts
            .iter()
            .any(|p| matches!(&p.body, PartType::InlineBinary(_)))
    );
    let value: Value =
        serde_json::from_str(&build_mail_input(&message, &HashMap::new(), 65536).unwrap()).unwrap();
    let plain = value["mail"]["plain_parts"].as_array().unwrap();
    assert_eq!(plain[0]["content"].as_str().unwrap().trim(), "outer-body");
    assert_eq!(plain[0]["is_attachment"], false);
    assert_eq!(
        plain[1]["content"].as_str().unwrap().trim(),
        "inner-attachment"
    );
    assert_eq!(plain[1]["is_attachment"], true);
    assert_ne!(plain[0]["scope"], plain[1]["scope"]);
    assert!(
        value["mail"]["html_parts"][0]["scope"]
            .as_str()
            .unwrap()
            .matches('/')
            .count()
            >= 2
    );
    assert!(!value.to_string().contains("INLINE-BINARY-CANARY"));
}

#[test]
fn short_body_form_lends_unused_budget_to_long_form_without_cutting_short_text() {
    for (plain, html) in [
        (
            "short-plain".into(),
            format!("<b>{}</b>", "日本語🙂".repeat(12000)),
        ),
        ("日本語🙂".repeat(12000), "<b>short-html</b>".into()),
        ("日本語🙂".repeat(12000), String::new()),
        (
            String::new(),
            format!("<b>{}</b>", "日本語🙂".repeat(12000)),
        ),
        (
            "日本語🙂".repeat(12000),
            format!("<b>{}</b>", "日本語🙂".repeat(12000)),
        ),
    ] {
        let mut raw = "Content-Type: multipart/alternative; boundary=x\r\n\r\n".to_string();
        for (kind, text) in [("plain", &plain), ("html", &html)] {
            if !text.is_empty() {
                raw.push_str(&format!(
                    "--x\r\nContent-Type: text/{kind}; charset=utf-8\r\n\r\n{text}\r\n"
                ));
            }
        }
        raw.push_str("--x--\r\n");
        let value = input(&raw, HashMap::new(), 16384);
        let parts = &value["mail"];
        for (field, text) in [("plain_parts", &plain), ("html_parts", &html)] {
            let received = parts[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["content"].as_str().unwrap())
                .collect::<String>();
            if text.len() < 100 && !text.is_empty() {
                assert_eq!(received.trim_end_matches(['\r', '\n']), text);
            }
            if text.len() > 16384 && (plain.len() < 100 || html.len() < 100) {
                // UTF-8 data has no JSON escaping expansion: the long side should receive
                // most of the capacity, not remain limited to a half-empty split.
                assert!(
                    received.len() > 10000,
                    "unused short-form budget was not lent"
                );
            }
        }
        let kept: usize = parts["plain_parts"]
            .as_array()
            .unwrap()
            .iter()
            .chain(parts["html_parts"].as_array().unwrap())
            .map(|p| p["content"].as_str().unwrap().len())
            .sum();
        assert_eq!(value["agent_metadata"]["retained_body_utf8_bytes"], kept);
        assert_eq!(value["agent_metadata"]["truncated"], true);
    }
}

#[test]
fn malformed_binary_decode_is_metadata_only_not_raw_text_recovery() {
    let value = input(
        "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%%%BINARY-CANARY",
        HashMap::new(),
        16384,
    );
    assert!(!value.to_string().contains("BINARY-CANARY"));
    assert!(value["mail"]["plain_parts"].as_array().unwrap().is_empty());
    assert!(value["mail"]["html_parts"].as_array().unwrap().is_empty());
    assert_eq!(value["mail"]["attachments"].as_array().unwrap().len(), 1);
    assert_eq!(value["mail"]["attachments"][0]["decode_problem"], true);
}

#[test]
fn extracts_html_source_text_attachments_nested_mail_and_no_binary() {
    let raw = concat!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n",
        "--x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nplain-marker\r\n",
        "--x\r\nContent-Type: text/html\r\n\r\n<a href=\"https://hidden.invalid\" style=\"display:none\">HTML-marker</a>\r\n",
        "--x\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"note.txt\"\r\n\r\nattached-text\r\n",
        "--x\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=\"note.html\"\r\n\r\n<b>attached-html</b>\r\n",
        "--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"binary.bin\"\r\n\r\nUTF8-BINARY-MUST-NOT-BE-SENT\r\n",
        "--x\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=\"sheet.csv\"\r\n\r\nCSV-CONTENTS-MUST-NOT-BE-SENT\r\n",
        "--x\r\nContent-Type: message/rfc822\r\n\r\n",
        "Subject: nested-header\r\nContent-Type: text/plain\r\n\r\nnested-body\r\n",
        "--x--\r\n"
    );
    let headers = HashMap::from([
        (
            "Received".into(),
            vec!["first-hop".into(), "second-hop".into()],
        ),
        ("ai_said".into(), vec!["safe".into()]),
    ]);
    let value = input(raw, headers, 65536);
    let data = &value["mail"];
    assert_eq!(
        data["headers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| h["name"] == "Received")
            .count(),
        2
    );
    assert!(
        data["plain_parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["content"].as_str().unwrap().contains("attached-text")
                && p["is_attachment"] == true)
    );
    assert!(
        data["html_parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["content"].as_str().unwrap().contains("display:none"))
    );
    assert!(
        data["html_parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["content"].as_str().unwrap().contains("attached-html")
                && p["is_attachment"] == true)
    );
    assert!(data["plain_parts"].as_array().unwrap().iter().any(|p| p["content"].as_str().unwrap().contains("nested-body") && p["scope"] != "root"));
    let text = value.to_string();
    assert!(!text.contains("UTF8-BINARY-MUST-NOT-BE-SENT"));
    assert!(!text.contains("CSV-CONTENTS-MUST-NOT-BE-SENT"));
    assert!(
        text.contains("binary.bin") && text.contains("sheet.csv") && text.contains("nested-header")
    );
    assert_eq!(value["agent_metadata"]["truncated"], false);
}

#[test]
fn all_five_budgets_include_notices_and_json_escaping_and_share_body_space() {
    let plain = "日本語🙂\n\"\\\u{0001}".repeat(30000);
    let html = format!("<a href=\"hidden\">{}</a>", plain);
    let raw = format!(
        "Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{plain}\r\n--x\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n--x--\r\n"
    );
    for kib in [16, 32, 64, 128, 256] {
        let value = input(&raw, HashMap::new(), kib * 1024);
        assert_eq!(value["agent_metadata"]["truncated"], true);
        assert!(!value["mail"]["plain_parts"].as_array().unwrap().is_empty());
        assert!(!value["mail"]["html_parts"].as_array().unwrap().is_empty());
        assert!(
            value["agent_metadata"]["source_body_utf8_bytes"]
                .as_u64()
                .unwrap()
                > value["agent_metadata"]["retained_body_utf8_bytes"]
                    .as_u64()
                    .unwrap()
        );
    }
}

#[test]
fn exact_threshold_and_adjacent_inputs_remain_valid_json() {
    let parser = MessageParser::default();
    for kib in [16, 32, 64, 128, 256] {
        let limit = kib * 1024;
        let mut length = limit - 600;
        for _ in 0..8 {
            let raw = format!("Content-Type: text/plain\r\n\r\n{}", "x".repeat(length));
            let msg = parser.parse(raw.as_bytes()).unwrap();
            let full = build_mail_input(&msg, &HashMap::new(), limit + 4096).unwrap();
            if full.len() == limit {
                break;
            }
            if full.len() < limit {
                length += limit - full.len();
            } else {
                length -= full.len() - limit;
            }
        }
        for delta in [-1isize, 0, 1] {
            let raw = format!(
                "Content-Type: text/plain\r\n\r\n{}",
                "x".repeat(length.checked_add_signed(delta).unwrap())
            );
            let msg = parser.parse(raw.as_bytes()).unwrap();
            let full = build_mail_input(&msg, &HashMap::new(), limit + 4096).unwrap();
            assert_eq!(full.len(), limit.checked_add_signed(delta).unwrap());
            let bounded = build_mail_input(&msg, &HashMap::new(), limit).unwrap();
            let value: Value = serde_json::from_str(&bounded).unwrap();
            assert!(bounded.len() <= limit);
            assert_eq!(value["agent_metadata"]["truncated"], delta > 0);
        }
    }
}

#[test]
fn enormous_metadata_and_empty_mail_are_bounded_without_dropping_classification_input() {
    let headers = HashMap::from([("X-Large".into(), vec!["🙂\"\\".repeat(50000)])]);
    let mut raw = "Content-Type: multipart/mixed; boundary=x\r\n\r\n".to_string();
    for i in 0..400 {
        raw.push_str(&format!("--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{i}{}\"\r\n\r\nbinary-marker\r\n", "a".repeat(200)));
    }
    raw.push_str("--x--\r\n");
    let value = input(&raw, headers, 16384);
    assert_eq!(value["agent_metadata"]["truncated"], true);
    assert!(!value.to_string().contains("binary-marker"));
    let empty = input("\r\n", HashMap::new(), 16384);
    assert_eq!(empty["agent_metadata"]["truncated"], false);
}
