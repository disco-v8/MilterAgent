use super::*;
use crate::init::FilterRule;
use fancy_regex::Regex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::{Duration, timeout},
};

const TEST_TIMEOUT: Duration = Duration::from_secs(2);
const QUIET_TIMEOUT: Duration = Duration::from_millis(30);

#[path = "client_ai_tests.rs"]
mod ai_tests;

fn test_config(rules: &[(&str, &str, bool, &str)]) -> Config {
    Config {
        address: "127.0.0.1:0".to_string(),
        client_timeout: 5,
        log_file: None,
        log_level: 0,
        filters: if rules.is_empty() {
            Vec::new()
        } else {
            vec![(
                "regression".to_string(),
                rules
                    .iter()
                    .map(|(key, regex, negate, action)| FilterRule {
                        key: key.to_string(),
                        regex: Regex::new(regex).unwrap(),
                        negate: *negate,
                        action: action.to_string(),
                    })
                    .collect(),
            )]
        },
        remote_ip_target: 2,
        ai_filters: Vec::new(),
        ai: crate::ai::AiConfig::default(),
        add_subject_prefix: 3,
        warn_subject_prefix: "[WARN]".to_string(),
        reject_subject_prefix: "[REJECT]".to_string(),
        spamhaus_report: false,
        spamhaus_api_token: None,
        spamhaus_api_url: None,
        spamhaus_safe_addresses: Vec::new(),
    }
}

// Tests use the real client handler on a private ephemeral loopback port.
struct Session {
    stream: TcpStream,
    handler: JoinHandle<()>,
    _shutdown: broadcast::Sender<()>,
}

impl Session {
    async fn open(config: Config, actions: u32, protocol: u32) -> Self {
        let service = AiService::new(config.ai.max_concurrent_requests.unwrap_or(2));
        Self::open_with_service(config, actions, protocol, service).await
    }

    async fn open_with_service(
        config: Config,
        actions: u32,
        protocol: u32,
        ai_service: Arc<AiService>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, rx) = broadcast::channel(1);
        let handler = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(stream, rx, Arc::new(RwLock::new(config)), ai_service).await;
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let mut session = Self {
            stream,
            handler,
            _shutdown: shutdown,
        };
        let payload = [6u32, actions, protocol]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        session.send(b'O', &payload).await;
        let (command, reply) = session.read().await;
        assert_eq!(command, b'O');
        let expected = [6u32, actions, protocol & !0x30]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        assert_eq!(reply, expected, "plan A must preserve offered capabilities");
        session
    }

    async fn send(&mut self, command: u8, payload: &[u8]) {
        let mut packet = ((payload.len() + 1) as u32).to_be_bytes().to_vec();
        packet.push(command);
        packet.extend_from_slice(payload);
        self.stream.write_all(&packet).await.unwrap();
    }

    async fn read(&mut self) -> (u8, Vec<u8>) {
        timeout(TEST_TIMEOUT, async {
            let size = self.stream.read_u32().await.unwrap() as usize;
            assert!(size > 0);
            let mut packet = vec![0; size];
            self.stream.read_exact(&mut packet).await.unwrap();
            (packet[0], packet[1..].to_vec())
        })
        .await
        .expect("the handler must reply without an MTA timeout")
    }

    async fn quiet(&mut self) {
        assert!(
            timeout(QUIET_TIMEOUT, self.stream.read_u8()).await.is_err(),
            "no reply or disconnect is permitted for this event"
        );
    }

    async fn headers(&mut self, subject: &str) {
        self.send(b'L', b"From\0sender@example.com\0").await;
        self.send(b'L', b"Content-Type\0text/plain; charset=utf-8\0")
            .await;
        let payload = format!("Subject\0{subject}\0");
        self.send(b'L', payload.as_bytes()).await;
    }

    async fn finish(&mut self) -> Vec<(u8, Vec<u8>)> {
        self.send(b'E', &[]).await;
        let mut replies = Vec::new();
        loop {
            let reply = self.read().await;
            let final_reply = !matches!(reply.0, b'm' | b'h');
            replies.push(reply);
            if final_reply {
                return replies;
            }
        }
    }

    async fn close(mut self) {
        self.send(b'Q', &[]).await;
        timeout(TEST_TIMEOUT, self.handler)
            .await
            .expect("QUIT must end the handler")
            .unwrap();
    }
}

#[tokio::test]
async fn preserves_optneg_and_normal_streaming() {
    for (actions, protocol) in [(0x1ff, 0x1fffff), (0x11, 0x800b0), (0, 0)] {
        let mut session = Session::open(test_config(&[]), actions, protocol).await;
        if protocol == 0x1fffff {
            session.headers("normal").await;
            session.send(b'B', b"normal body").await;
            session.quiet().await;
            assert_eq!(session.finish().await, vec![(b'a', Vec::new())]);
        }
        session.close().await;
    }
}

#[tokio::test]
async fn honors_each_negotiated_no_reply_flag() {
    let events: &[(u8, u32, &[u8])] = &[
        (b'C', 0x1000, b"remote.example\x004\x00\x19192.0.2.1\0"),
        (b'H', 0x2000, b"remote.example\0"),
        (b'M', 0x4000, b"<sender@example.com>\0"),
        (b'R', 0x8000, b"<recipient@example.com>\0"),
        (b'T', 0x10000, b""),
        (b'U', 0x20000, b"NOOP\0"),
        (b'N', 0x40000, b""),
        (b'L', 0x80, b"Subject\0normal\0"),
        (b'B', 0x80000, b"body"),
    ];
    for &(command, no_reply, payload) in events {
        for protocol in [0, no_reply] {
            let mut session = Session::open(test_config(&[]), 0x1ff, protocol).await;
            session.send(command, payload).await;
            if protocol == 0 {
                assert_eq!(session.read().await, (b'c', Vec::new()));
            } else {
                session.quiet().await;
            }
            // A reply-required event also detects a stray no-reply response.
            session.send(b'H', b"next.example\0").await;
            if protocol == 0x2000 {
                session.send(b'N', &[]).await;
            }
            assert_eq!(session.read().await, (b'c', Vec::new()));
            session.quiet().await;
            session.close().await;
        }
    }
}

#[tokio::test]
async fn evaluates_empty_body_and_completely_empty_mail() {
    for zero_length_body in [false, true] {
        let mut session = Session::open(
            test_config(&[("header_subject", "^empty$", false, "REJECT")]),
            0,
            0x1fffff,
        )
        .await;
        session.headers("empty").await;
        if zero_length_body {
            session.send(b'B', &[]).await;
        }
        let replies = session.finish().await;
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].0, b'y');
        assert!(replies[0].1.starts_with(b"550 5.7.1 "));
        session.quiet().await;
        session.close().await;
    }
    let mut session = Session::open(
        test_config(&[("decode_subject", "^\\(なし\\)$", false, "DROP")]),
        0,
        0x1fffff,
    )
    .await;
    assert_eq!(session.finish().await, vec![(b'd', Vec::new())]);
    session.close().await;
}

#[tokio::test]
async fn preserves_body_bytes_across_chunk_boundaries() {
    let bytes = [0x00, 0xff, 0x80, b'\r', b'\n'];
    let mut collected = Vec::new();
    decode_body(&bytes[..2], &mut collected);
    decode_body(&bytes[2..], &mut collected);
    assert_eq!(collected, bytes, "BODY must preserve arbitrary bytes");
    let body = "通常メール".as_bytes();
    for chunks in [vec![body], vec![&body[..2], &body[2..5], &body[5..]]] {
        let mut session = Session::open(
            test_config(&[("decode_text", "通常メール", false, "WARN")]),
            0x1ff,
            0x1fffff,
        )
        .await;
        session.headers("chunks").await;
        for chunk in chunks {
            session.send(b'B', chunk).await;
        }
        let replies = session.finish().await;
        assert_eq!(
            replies.iter().map(|reply| reply.0).collect::<Vec<_>>(),
            b"mha"
        );
        assert!(replies[0].1.ends_with(b" [WARN]chunks\0"));
        assert!(
            replies[1]
                .1
                .starts_with(b"X-MilterAgent\0 Warning: 'regression'")
        );
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn abort_discards_headers_body_and_mail_macros() {
    for key in ["header_subject", "decode_text", "macro_macro_queueid"] {
        let mut session = Session::open(
            test_config(&[(key, "OLD", false, "REJECT")]),
            0x1ff,
            0x1fffff,
        )
        .await;
        session.send(b'D', b"Mi\0OLD\0").await;
        session.headers("OLD").await;
        session.send(b'B', b"OLD").await;
        session.send(b'A', &[]).await;
        session.quiet().await;
        session.headers("REAL").await;
        session.send(b'B', b"REAL").await;
        assert_eq!(session.finish().await, vec![(b'a', Vec::new())], "{key}");
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn reject_and_completed_mail_leave_no_stray_response_or_macro() {
    let mut session = Session::open(
        test_config(&[("macro_macro_queueid", "^old$", false, "REJECT")]),
        0x1ff,
        0x1fffff,
    )
    .await;
    session.send(b'D', b"Mi\0old\0").await;
    session.headers("first").await;
    session.send(b'B', b"body").await;
    let replies = session.finish().await;
    assert_eq!(
        replies.iter().map(|reply| reply.0).collect::<Vec<_>>(),
        b"my"
    );
    assert!(
        replies[1]
            .1
            .starts_with(b"550 5.7.1 Rejected: 'regression'")
    );
    session.quiet().await;
    for _ in 0..2 {
        session.headers("next").await;
        session.send(b'B', b"body").await;
        assert_eq!(session.finish().await, vec![(b'a', Vec::new())]);
        session.quiet().await;
    }
    session.close().await;
}

#[tokio::test]
async fn retains_connection_macros_and_macro_before_mail() {
    let mut session = Session::open(
        test_config(&[
            ("decode_remote_ip", "^192\\.0\\.2\\.1$", false, "AND"),
            ("macro_macro_queueid", "^new$", false, "REJECT"),
        ]),
        0,
        0x1ffffb,
    )
    .await;
    session.send(b'D', b"C_\0remote [192.0.2.1]\0").await;
    session.send(b'D', b"Mi\0old\0").await;
    session.send(b'A', &[]).await;
    session.quiet().await;
    for _ in 0..2 {
        session.send(b'D', b"Mi\0new\0").await;
        // MAIL is normally omitted; here it arrives after its own macro.
        session.send(b'M', b"<sender@example.com>\0").await;
        session.headers("mail").await;
        let replies = session.finish().await;
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].0, b'y');
        session.quiet().await;
    }
    session.close().await;
}

#[tokio::test]
async fn only_uses_negotiated_header_permissions() {
    for (actions, expected) in [(0x11, b"mha".as_slice()), (0x21, b"ha"), (0, b"a")] {
        let mut session = Session::open(
            test_config(&[("header_subject", "^warning$", false, "WARN")]),
            actions,
            0x1fffff,
        )
        .await;
        session.headers("warning").await;
        session.send(b'B', b"body").await;
        let replies = session.finish().await;
        assert_eq!(
            replies.iter().map(|reply| reply.0).collect::<Vec<_>>(),
            expected
        );
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn excluded_mail_is_accepted_without_filtering() {
    for (target, address) in [(0, "127.0.0.1"), (1, "192.0.2.1")] {
        let mut config = test_config(&[("header_subject", ".*", false, "REJECT")]);
        config.remote_ip_target = target;
        let mut session = Session::open(config, 0x1ff, 0x1fffff).await;
        session
            .send(b'D', format!("C_\0remote [{address}]\0").as_bytes())
            .await;
        session.headers("excluded").await;
        assert_eq!(session.finish().await, vec![(b'a', Vec::new())]);
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn preserves_compound_negated_and_bidi_filters() {
    let mut session = Session::open(
        test_config(&[
            ("header_subject", "^other$", false, "OR"),
            ("decode_text", "forbidden", true, "AND"),
            ("subject_has_bidi", "^true$", false, "REJECT"),
        ]),
        0,
        0x1fffff,
    )
    .await;
    session.headers("案内\u{202E}").await;
    session.send(b'B', b"ordinary").await;
    assert_eq!(session.finish().await[0].0, b'y');
    session.quiet().await;
    session.close().await;
}

#[tokio::test]
async fn parser_failure_gets_one_uninspected_accept() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    );
    let mut client = client.unwrap();
    let (mut server, _) = accepted.unwrap();
    let mut config = test_config(&[("header_subject", ".*", false, "REJECT")]);
    config.spamhaus_report = true;
    let (_shutdown, mut shutdown_rx) = broadcast::channel(1);
    finish_mail(
        &mut server,
        "test",
        &config,
        0x1ff,
        Err(UninspectedReason::ParseFailure),
        &AiService::new(2),
        &mut shutdown_rx,
    )
    .await
    .unwrap();
    let mut response = [0; 5];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, 0, 0, 1, b'a']);
    assert!(timeout(QUIET_TIMEOUT, client.read_u8()).await.is_err());
}

#[tokio::test]
async fn response_write_failure_is_propagated_before_reporting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    );
    let _client = client.unwrap();
    let (mut server, _) = accepted.unwrap();
    // Local write shutdown makes a real TCP write fail deterministically.
    server.shutdown().await.unwrap();
    let mut config = test_config(&[("header_subject", ".*", false, "WARN")]);
    config.spamhaus_report = true;
    let parsed = parse_mail(
        &std::collections::HashMap::from([("Subject".to_string(), vec!["failed".to_string()])]),
        b"",
        &std::collections::HashMap::new(),
        2,
    );
    let (_shutdown, mut shutdown_rx) = broadcast::channel(1);
    assert!(
        finish_mail(
            &mut server,
            "test",
            &config,
            0x1ff,
            parsed,
            &AiService::new(2),
            &mut shutdown_rx
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn preserves_spamhaus_conditions_and_responds_before_report() {
    use tokio::sync::{mpsc, oneshot};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (requests_tx, mut requests_rx) = mpsc::channel(4);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    // Only synthetic requests reach this local server; no Spamhaus endpoint is used.
    let http_server = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted.unwrap(),
                _ = &mut stop_rx => break,
            };
            let (mut stream, _) = accepted;
            let mut request = Vec::new();
            let header_end = loop {
                request.push(
                    timeout(TEST_TIMEOUT, stream.read_u8())
                        .await
                        .unwrap()
                        .unwrap(),
                );
                if request.ends_with(b"\r\n\r\n") {
                    break request.len();
                }
            };
            let headers = String::from_utf8(request[..header_end].to_vec()).unwrap();
            let length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            request.resize(header_end + length, 0);
            stream.read_exact(&mut request[header_end..]).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&request[header_end..]).unwrap();
            let (release_tx, release_rx) = oneshot::channel();
            requests_tx.send((body, release_tx)).await.unwrap();
            // If reporting happened before the Milter final reply, the test would time out.
            timeout(TEST_TIMEOUT, release_rx).await.unwrap().unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    });

    for enabled in [false, true] {
        for action in ["WARN", "REJECT", "ACCEPT", "DROP"] {
            let mut config = test_config(&[("header_subject", ".*", false, action)]);
            config.spamhaus_report = enabled;
            config.spamhaus_api_token = Some("synthetic-test-token".to_string());
            config.spamhaus_api_url = Some(url.clone());
            let mut session = Session::open(config, 0, 0x1fffff).await;
            session.send(b'D', b"C_\0remote [192.0.2.1]\0").await;
            session.headers("report").await;
            assert_eq!(
                session.finish().await[0].0,
                match action {
                    "REJECT" => b'y',
                    "DROP" => b'd',
                    _ => b'a',
                },
            );
            if enabled && matches!(action, "WARN" | "REJECT") {
                let (body, release) = timeout(TEST_TIMEOUT, requests_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(body["source"]["object"], "192.0.2.1");
                assert_eq!(body["reason"], "Spam filtering regression with MilterAgent");
                release.send(()).unwrap();
            }
            session.close().await;
            assert!(
                requests_rx.try_recv().is_err(),
                "unexpected report for {action}"
            );
        }
    }
    stop_tx.send(()).unwrap();
    timeout(TEST_TIMEOUT, http_server).await.unwrap().unwrap();
}

#[tokio::test]
async fn preserves_subject_prefix_modes_missing_subject_and_deduplication() {
    for (mode, action, subject, changes) in [
        (0, "WARN", Some("normal"), false),
        (1, "WARN", Some("normal"), true),
        (1, "REJECT", Some("normal"), false),
        (2, "WARN", Some("normal"), false),
        (2, "REJECT", Some("normal"), true),
        (3, "WARN", Some("[WARN]normal"), false),
        // Preserve the existing decoded "(なし)" fallback when Subject is absent.
        (3, "WARN", None, true),
    ] {
        let mut config = test_config(&[("subject_has_bidi", "^false$", false, action)]);
        config.add_subject_prefix = mode;
        let mut session = Session::open(config, 0x1ff, 0x1fffff).await;
        if let Some(subject) = subject {
            session.headers(subject).await;
        }
        let replies = session.finish().await;
        assert_eq!(replies.iter().any(|reply| reply.0 == b'm'), changes);
        assert_eq!(
            replies.last().unwrap().0,
            if action == "REJECT" { b'y' } else { b'a' }
        );
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn empty_macro_value_does_not_shift_later_mail_fields() {
    let mut session = Session::open(
        test_config(&[
            ("macro_macro_queueid", "^$", false, "AND"),
            (
                "macro_macro_vender(mail_addr)",
                "^sender@example\\.com$",
                false,
                "REJECT",
            ),
        ]),
        0,
        0x1fffff,
    )
    .await;
    session
        .send(b'D', b"Mi\0\0{mail_addr}\0sender@example.com\0")
        .await;
    assert_eq!(session.finish().await[0].0, b'y');
    session.quiet().await;
    session.close().await;
}
