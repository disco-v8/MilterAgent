use super::*;
use crate::test_support::{MockHttp, MockReply, TestDirectory};

fn synthetic_config(rules: &str, mock: &MockHttp) -> Config {
    let dir = TestDirectory::new();
    let path = dir.write(
        "config.conf",
        format!("RemoteIP_Target 2\nAdd_Subject_Prefix 3\n{rules}"),
    );
    let mut config = crate::init::load_config(path);
    config.ai = AiService::test_config(mock.url.clone(), Duration::from_secs(2));
    config
}

#[tokio::test]
async fn queued_shutdown_after_parser_await_prevents_uninspected_and_normal_work() {
    for reason in [
        Some(UninspectedReason::OutsideTarget),
        Some(UninspectedReason::ParseFailure),
        None,
    ] {
        let mock = MockHttp::start(MockReply::classification("spam")).await;
        let mut config = synthetic_config("filter[ai] = ai_said:spam:WARN\n", &mock);
        config.spamhaus_report = true;
        config.spamhaus_api_token = Some("synthetic-report-key".into());
        config.spamhaus_api_url = Some(mock.url.clone());
        let service = AiService::new(2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (shutdown, mut receiver) = broadcast::channel(1);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let handler = tokio::spawn(async move {
            let parsed = tokio::task::spawn_blocking(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                match reason {
                    Some(reason) => Err(reason),
                    None => parse_mail(
                        &std::collections::HashMap::new(),
                        b"",
                        &std::collections::HashMap::new(),
                        2,
                    ),
                }
            })
            .await
            .unwrap();
            finish_mail(
                &mut server,
                "test",
                &config,
                0x1ff,
                parsed,
                &service,
                &mut receiver,
            )
            .await
        });
        entered_rx.await.unwrap();
        shutdown.send(()).unwrap();
        release_tx.send(()).unwrap();
        let outcome = timeout(TEST_TIMEOUT, handler).await.unwrap().unwrap();
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::Interrupted);
        let mut frames = Vec::new();
        client.read_to_end(&mut frames).await.unwrap();
        assert!(
            frames.is_empty(),
            "shutdown must send no CONTINUE/final response"
        );
        assert_eq!(mock.count(), 0, "neither AI nor Spamhaus may be called");
    }
}

#[tokio::test]
async fn uninspected_results_without_notification_still_send_one_accept() {
    for reason in [
        UninspectedReason::OutsideTarget,
        UninspectedReason::ParseFailure,
    ] {
        let mock = MockHttp::start(MockReply::classification("spam")).await;
        let config = synthetic_config("filter[ai] = ai_said:spam:REJECT\n", &mock);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (_sender, mut receiver) = broadcast::channel(1);
        finish_mail(
            &mut server,
            "test",
            &config,
            0x1ff,
            Err(reason),
            &AiService::new(2),
            &mut receiver,
        )
        .await
        .unwrap();
        drop(server);
        let mut frames = Vec::new();
        client.read_to_end(&mut frames).await.unwrap();
        assert_eq!(frames, [0, 0, 0, 1, b'a']);
        assert_eq!(mock.count(), 0);
    }
}

#[tokio::test]
async fn lagged_or_closed_shutdown_receiver_ends_ai_mail_before_any_response() {
    for closed in [false, true] {
        let mock = MockHttp::start(MockReply::classification("spam")).await;
        let config = synthetic_config("filter[ai] = ai_said:spam:REJECT\n", &mock);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (sender, mut receiver) = broadcast::channel(1);
        if !closed {
            sender.send(()).unwrap();
            sender.send(()).unwrap();
        }
        drop(sender);
        let outcome = finish_mail(
            &mut server,
            "test",
            &config,
            0x1ff,
            Err(UninspectedReason::OutsideTarget),
            &AiService::new(2),
            &mut receiver,
        )
        .await;
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::Interrupted);
        drop(server);
        let mut frames = Vec::new();
        client.read_to_end(&mut frames).await.unwrap();
        assert!(frames.is_empty());
        assert_eq!(mock.count(), 0);
    }
}

#[tokio::test]
async fn wire_stages_skip_or_share_exactly_one_post_and_ignore_spoofed_header() {
    for (rules, final_reply, posts) in [
        (
            "filter[local] = header_subject:T:WARN\nfilter[ai] = ai_said:spam:REJECT\n",
            b'a',
            0,
        ),
        (
            "filter[ai] = header_subject:miss:AND, ai_said:spam:REJECT\n",
            b'a',
            0,
        ),
        (
            "filter[ai] = header_subject:T:OR, ai_said:spam:REJECT\n",
            b'y',
            0,
        ),
        (
            "filter[pending] = ai_said:spam:REJECT\nfilter[local_ai] = header_subject:T:OR, ai_said:spam:DROP\n",
            b'd',
            0,
        ),
        (
            "filter[first] = header_subject:T:AND, ai_said:^spam$:AND, ai_said:!^safe$:REJECT\nfilter[second] = ai_said:^warn$:WARN\n",
            b'y',
            1,
        ),
    ] {
        let mock = MockHttp::start(MockReply::classification("spam")).await;
        let mut session = Session::open(synthetic_config(rules, &mock), 0x1ff, 0x1fffff).await;
        session.headers("T").await;
        session.send(b'L', b"ai_said\0safe\0").await;
        session.send(b'B', b"synthetic body").await;
        let replies = session.finish().await;
        assert_eq!(replies.last().unwrap().0, final_reply);
        assert_eq!(mock.count(), posts);
        session.quiet().await;
        session.close().await;
    }
}

#[tokio::test]
async fn api_failure_keeps_negation_false_and_allows_later_local_or_branch() {
    for (rules, final_reply) in [
        ("filter[ai] = ai_said:!^spam$:REJECT\n", b'a'),
        (
            "filter[ai] = ai_said:^spam$:OR, header_subject:T:WARN\n",
            b'a',
        ),
    ] {
        let mut reply = MockReply::classification("spam");
        reply.status = 500;
        let mock = MockHttp::start(reply).await;
        let mut session = Session::open(synthetic_config(rules, &mock), 0x1ff, 0x1fffff).await;
        session.headers("T").await;
        let replies = session.finish().await;
        assert_eq!(replies.last().unwrap().0, final_reply);
        if rules.contains("OR") {
            assert!(replies.iter().any(|r| r.0 == b'h'));
        } else {
            assert_eq!(replies.len(), 1);
        }
        assert_eq!(mock.count(), 1);
        session.close().await;
    }
}

#[tokio::test]
async fn truncated_ai_input_does_not_truncate_normal_filter_data() {
    let mock = MockHttp::start(MockReply::classification("spam")).await;
    let mut session = Session::open(
        synthetic_config(
            "filter[ai] = ai_said:^spam$:AND, decode_text:tail-marker:REJECT\n",
            &mock,
        ),
        0x1ff,
        0x1fffff,
    )
    .await;
    session.headers("T").await;
    let body = format!("{}tail-marker", "normal-body".repeat(20000));
    session.send(b'B', body.as_bytes()).await;
    assert_eq!(session.finish().await.last().unwrap().0, b'y');
    let value: serde_json::Value = {
        let requests = mock.state.requests.lock().unwrap();
        serde_json::from_str(requests[0].1["messages"][1]["content"].as_str().unwrap()).unwrap()
    };
    assert_eq!(value["agent_metadata"]["truncated"], true);
    assert!(!value.to_string().contains("tail-marker"));
    session.close().await;
}

#[tokio::test]
async fn abort_and_consecutive_mail_never_reuse_ai_state() {
    let mock = MockHttp::start(MockReply::classification("spam")).await;
    let mut session = Session::open(
        synthetic_config("filter[ai] = ai_said:^spam$:REJECT\n", &mock),
        0x1ff,
        0x1fffff,
    )
    .await;
    session.headers("aborted").await;
    session.send(b'B', b"aborted body").await;
    session.send(b'A', b"").await;
    session.quiet().await;
    assert_eq!(mock.count(), 0);
    for count in 1..=2 {
        session.headers("T").await;
        assert_eq!(session.finish().await.last().unwrap().0, b'y');
        assert_eq!(mock.count(), count);
        session.quiet().await;
    }
    session.close().await;
}

#[tokio::test]
async fn shutdown_during_ai_http_closes_without_final_response() {
    let mut reply = MockReply::classification("spam");
    reply.body_delay = Duration::from_secs(2);
    let mock = MockHttp::start(reply).await;
    let mut session = Session::open(
        synthetic_config("filter[ai] = ai_said:spam:REJECT\n", &mock),
        0x1ff,
        0x1fffff,
    )
    .await;
    session.headers("T").await;
    session.send(b'E', b"").await;
    mock.wait_requests(1).await;
    session._shutdown.send(()).unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(TEST_TIMEOUT, session.stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    timeout(TEST_TIMEOUT, session.handler)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn multiple_connections_share_the_same_process_gate() {
    let mut reply = MockReply::classification("spam");
    reply.header_delay = Duration::from_millis(40);
    let mock = MockHttp::start(reply).await;
    let config = synthetic_config("filter[ai] = ai_said:spam:REJECT\n", &mock);
    let service = AiService::new(2);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let mut session =
            Session::open_with_service(config.clone(), 0x1ff, 0x1fffff, Arc::clone(&service)).await;
        tasks.spawn(async move {
            session.headers("T").await;
            assert_eq!(session.finish().await.last().unwrap().0, b'y');
            session.close().await;
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    assert_eq!(mock.count(), 6);
    assert!(mock.state.peak.load(std::sync::atomic::Ordering::SeqCst) <= 2);
}
