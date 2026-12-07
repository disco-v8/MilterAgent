use super::*;
use crate::test_support::{MockHttp, MockReply, TestDirectory};
use std::sync::atomic::Ordering;

fn test_config(endpoint: String, timeout: Duration) -> AiConfig {
    AiService::test_config(endpoint, timeout)
}

async fn classify(service: &Arc<AiService>, settings: &AiSettings) -> AiResult {
    let (_sender, mut shutdown) = broadcast::channel(1);
    service
        .classify(settings, "{\"mail\":{}}", &mut shutdown)
        .await
        .unwrap()
}

#[tokio::test]
async fn expired_ready_operation_is_not_polled() {
    use std::{future::poll_fn, task::Poll};
    let polls = std::sync::atomic::AtomicUsize::new(0);
    let operation = poll_fn(|_| {
        polls.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Classification::Spam)
    });
    let result = deadline_first(Instant::now() - Duration::from_secs(1), operation).await;
    assert_eq!(result, Err(AiFailure::Timeout));
    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "an expired deadline must prevent progressing a ready operation"
    );
}

#[test]
fn pending_operation_cannot_resume_at_or_after_deadline() {
    use std::{
        future::poll_fn,
        task::{Context, Poll, Waker},
    };
    let polls = std::sync::atomic::AtomicUsize::new(0);
    let ready = std::sync::atomic::AtomicBool::new(false);
    let mut operation = Box::pin(poll_fn(|_| {
        polls.fetch_add(1, Ordering::SeqCst);
        if ready.load(Ordering::SeqCst) {
            Poll::Ready(Classification::Spam)
        } else {
            Poll::Pending
        }
    }));
    let mut cx = Context::from_waker(Waker::noop());
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(
        poll_before_deadline(
            deadline - Duration::from_millis(1),
            deadline,
            operation.as_mut(),
            &mut cx
        )
        .is_pending()
    );
    ready.store(true, Ordering::SeqCst);
    for now in [deadline, deadline + Duration::from_millis(1)] {
        assert_eq!(
            poll_before_deadline(now, deadline, operation.as_mut(), &mut cx),
            Poll::Ready(Err(AiFailure::Timeout))
        );
    }
    assert_eq!(polls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unstarted_mock_request_is_not_dispatched_on_expired_resume() {
    let mock = MockHttp::start(MockReply::classification("spam")).await;
    let settings = test_config(mock.url.clone(), Duration::from_secs(1))
        .settings
        .unwrap();
    let service = AiService::new(1);
    let proceed = std::sync::atomic::AtomicBool::new(false);
    let operation = async {
        std::future::poll_fn(|_| {
            if proceed.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let lease = service.acquire().await.unwrap();
        let result = service
            .request(&settings, "{}", Instant::now() + Duration::from_secs(1))
            .await;
        drop(lease);
        result
    };
    let mut operation = Box::pin(operation);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(
        poll_before_deadline(
            deadline - Duration::from_millis(1),
            deadline,
            operation.as_mut(),
            &mut cx
        )
        .is_pending()
    );
    proceed.store(true, Ordering::SeqCst);
    assert_eq!(
        poll_before_deadline(deadline, deadline, operation.as_mut(), &mut cx),
        Poll::Ready(Err(AiFailure::Timeout))
    );
    drop(operation);
    assert_eq!(mock.count(), 0);
    assert_eq!(service.state.lock().unwrap().active, 0);
}

#[tokio::test]
async fn ready_response_after_deadline_is_not_adopted_and_active_abort_releases_lease() {
    let mock = MockHttp::start(MockReply::classification("spam")).await;
    let settings = test_config(mock.url.clone(), Duration::from_secs(1))
        .settings
        .unwrap();
    let result = deadline_first(
        Instant::now() - Duration::from_millis(1),
        std::future::ready(AiResult::Classified(Classification::Spam)),
    )
    .await;
    assert_eq!(result, Err(AiFailure::Timeout));
    let mut reply = MockReply::classification("spam");
    reply.body_delay = Duration::from_secs(2);
    let delayed = MockHttp::start(reply).await;
    let config = test_config(delayed.url.clone(), Duration::from_secs(3));
    let service = AiService::new(1);
    let cloned = Arc::clone(&service);
    let task = tokio::spawn(async move { classify(&cloned, &config.settings.unwrap()).await });
    delayed.wait_requests(1).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(service.state.lock().unwrap().active, 0);
    assert_eq!(
        classify(&service, &settings).await,
        AiResult::Classified(Classification::Spam)
    );
}

#[tokio::test]
async fn incomplete_body_connection_failure_and_expired_send_do_not_retry() {
    let mut reply = MockReply::classification("spam");
    reply.body_cutoff = Some(3);
    let mock = MockHttp::start(reply).await;
    let settings = test_config(mock.url.clone(), Duration::from_secs(2))
        .settings
        .unwrap();
    let service = AiService::new(2);
    assert_eq!(
        classify(&service, &settings).await,
        AiResult::Unavailable(AiFailure::Transport)
    );
    assert_eq!(mock.count(), 1);
    assert_eq!(service.state.lock().unwrap().active, 0);
    assert_eq!(
        service
            .request(&settings, "{}", Instant::now() - Duration::from_secs(1))
            .await,
        Err(AiFailure::Timeout)
    );
    assert_eq!(mock.count(), 1);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/chat/completions", listener.local_addr().unwrap());
    drop(listener);
    let settings = test_config(endpoint, Duration::from_secs(2))
        .settings
        .unwrap();
    assert_eq!(
        classify(&service, &settings).await,
        AiResult::Unavailable(AiFailure::Transport)
    );
}

#[tokio::test]
async fn both_providers_send_one_http1_post_and_preserve_prompt() {
    for provider in [Provider::OpenAi, Provider::Gemini] {
        for (text, expected) in [
            ("safe", Classification::Safe),
            ("spam", Classification::Spam),
            ("virus", Classification::Virus),
            ("warn", Classification::Warn),
        ] {
            let mock = MockHttp::start(MockReply::classification(text)).await;
            let config = test_config(mock.url.clone(), Duration::from_secs(2));
            let mut settings = (*config.settings.unwrap()).clone();
            settings.provider = provider;
            assert_eq!(
                classify(&AiService::new(2), &settings).await,
                AiResult::Classified(expected)
            );
            assert_eq!(mock.count(), 1);
            let requests = mock.state.requests.lock().unwrap();
            assert!(
                requests[0]
                    .0
                    .starts_with("POST /chat/completions HTTP/1.1\r\n")
            );
            assert_eq!(requests[0].1["messages"][0]["content"], &*settings.prompt);
            assert_eq!(requests[0].1["messages"][1]["content"], "{\"mail\":{}}");
            assert_eq!(requests[0].1["stream"], false);
        }
    }
}

#[test]
fn rejects_nonexact_nonfinal_refused_multiple_and_tool_responses() {
    for text in [
        "",
        "Spam",
        "spam\n",
        " spam",
        "\"spam\"",
        "This is spam.",
        "unknown",
    ] {
        assert_eq!(
            validate_response(MockReply::classification(text).body.as_bytes()),
            Err(AiFailure::InvalidResponse)
        );
    }
    let normal: Value = serde_json::from_str(&MockReply::classification("spam").body).unwrap();
    for (field, invalid) in [
        ("finish_reason", json!("length")),
        ("role", json!("user")),
        ("refusal", json!("refused")),
        ("tool_calls", json!([{"id":"tool"}])),
        ("function_call", json!({"name":"tool"})),
        ("content", json!(null)),
    ] {
        let mut response = normal.clone();
        if field == "finish_reason" {
            response["choices"][0][field] = invalid;
        } else {
            response["choices"][0]["message"][field] = invalid;
        }
        assert_eq!(
            validate_response(response.to_string().as_bytes()),
            Err(AiFailure::InvalidResponse)
        );
    }
    let mut multiple = normal.clone();
    multiple["choices"]
        .as_array_mut()
        .unwrap()
        .push(normal["choices"][0].clone());
    assert!(validate_response(multiple.to_string().as_bytes()).is_err());
    let mut error_response = normal;
    error_response["error"] = json!({"code": "synthetic_error"});
    assert!(validate_response(error_response.to_string().as_bytes()).is_err());
    assert!(validate_response(b"not-json").is_err());
}

#[tokio::test]
async fn errors_and_redirects_never_retry_or_cache_failure_across_mail() {
    let redirect = MockHttp::start(MockReply::classification("spam")).await;
    for code in [302, 401, 403, 429, 500, 503] {
        let mut reply = MockReply::classification("spam");
        reply.status = code;
        reply.headers = format!("Location: {}\r\n", redirect.url);
        let mock = MockHttp::start(reply).await;
        let settings = test_config(mock.url.clone(), Duration::from_secs(2))
            .settings
            .unwrap();
        let service = AiService::new(2);
        for _ in 0..2 {
            assert_eq!(
                classify(&service, &settings).await,
                AiResult::Unavailable(AiFailure::Http(code))
            );
        }
        assert_eq!(
            mock.count(),
            2,
            "one request for each mail, no retry and no negative cache"
        );
        assert_eq!(service.state.lock().unwrap().active, 0);
    }
    assert_eq!(redirect.count(), 0);
}

#[tokio::test]
async fn rejects_oversized_and_invalid_http_bodies() {
    for (length, expected) in [
        (
            MAX_RESPONSE_BYTES - 1,
            AiResult::Classified(Classification::Safe),
        ),
        (
            MAX_RESPONSE_BYTES,
            AiResult::Classified(Classification::Safe),
        ),
        (
            MAX_RESPONSE_BYTES + 1,
            AiResult::Unavailable(AiFailure::ResponseTooLarge),
        ),
        (0, AiResult::Unavailable(AiFailure::InvalidResponse)),
    ] {
        let mut reply = MockReply::classification("safe");
        reply.body = if length == 0 {
            "not-json".into()
        } else {
            padded_response(length)
        };
        let mock = MockHttp::start(reply).await;
        let settings = test_config(mock.url.clone(), Duration::from_secs(2))
            .settings
            .unwrap();
        let result = classify(&AiService::new(2), &settings).await;
        assert_eq!(result, expected, "actual response length={length}");
        assert_eq!(mock.count(), 1);
    }
}

fn padded_response(length: usize) -> String {
    let mut response: Value =
        serde_json::from_str(&MockReply::classification("safe").body).unwrap();
    response["padding"] = json!("");
    let framing = response.to_string().len();
    response["padding"] = json!("x".repeat(length - framing));
    let body = response.to_string();
    assert_eq!(body.len(), length);
    body
}

#[tokio::test]
async fn response_limit_counts_chunked_body_without_content_length() {
    for (length, expected) in [
        (
            MAX_RESPONSE_BYTES - 1,
            AiResult::Classified(Classification::Safe),
        ),
        (
            MAX_RESPONSE_BYTES,
            AiResult::Classified(Classification::Safe),
        ),
        (
            MAX_RESPONSE_BYTES + 1,
            AiResult::Unavailable(AiFailure::ResponseTooLarge),
        ),
    ] {
        let mut reply = MockReply::classification("safe");
        reply.body = padded_response(length);
        reply.chunk_size = Some(997);
        let mock = MockHttp::start(reply).await;
        let settings = test_config(mock.url.clone(), Duration::from_secs(2))
            .settings
            .unwrap();
        assert_eq!(classify(&AiService::new(2), &settings).await, expected);
        assert_eq!(mock.count(), 1);
    }
}

#[tokio::test]
async fn honors_zero_one_n_with_real_concurrent_http() {
    for limit in [0, 1, 3] {
        let mut reply = MockReply::classification("spam");
        reply.header_delay = Duration::from_millis(40);
        let mock = MockHttp::start(reply).await;
        let settings = test_config(mock.url.clone(), Duration::from_secs(3))
            .settings
            .unwrap();
        let service = AiService::new(limit);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let settings = Arc::clone(&settings);
            let service = Arc::clone(&service);
            tasks.spawn(async move { classify(&service, &settings).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap(), AiResult::Classified(Classification::Spam));
        }
        assert_eq!(mock.count(), 8);
        let peak = mock.state.peak.load(Ordering::SeqCst);
        if limit == 0 {
            assert!(peak > 1);
        } else {
            assert!(peak <= limit);
        }
        assert_eq!(service.state.lock().unwrap().active, 0);
    }
}

#[tokio::test]
async fn gate_wait_expiry_sends_no_post_and_success_does_not_reset_deadline() {
    let mut reply = MockReply::classification("spam");
    reply.body_delay = Duration::from_millis(100);
    let mock = MockHttp::start(reply).await;
    let settings = test_config(mock.url.clone(), Duration::from_millis(120))
        .settings
        .unwrap();
    let service = AiService::new(1);
    let lease = service.acquire().await.unwrap();
    assert_eq!(
        classify(&service, &settings).await,
        AiResult::Unavailable(AiFailure::Timeout)
    );
    assert_eq!(mock.count(), 0);
    drop(lease);
    let lease = service.acquire().await.unwrap();
    let settings_clone = Arc::clone(&settings);
    let service_clone = Arc::clone(&service);
    let task = tokio::spawn(async move { classify(&service_clone, &settings_clone).await });
    tokio::time::sleep(Duration::from_millis(60)).await;
    drop(lease);
    assert_eq!(
        task.await.unwrap(),
        AiResult::Unavailable(AiFailure::Timeout)
    );
    assert_eq!(mock.count(), 1);
    assert_eq!(service.state.lock().unwrap().active, 0);
}

#[tokio::test]
async fn dynamic_limits_preserve_unlimited_active_requests_and_wake_waiters() {
    let service = AiService::new(0);
    let leases = [
        service.acquire().await.unwrap(),
        service.acquire().await.unwrap(),
    ];
    service.update_limit(1).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), service.acquire())
            .await
            .is_err()
    );
    service.update_limit(3).unwrap();
    let third = service.acquire().await.unwrap();
    assert_eq!(service.state.lock().unwrap().active, 3);
    let cloned = Arc::clone(&service);
    let waiting = tokio::spawn(async move { cloned.acquire().await.unwrap() });
    tokio::task::yield_now().await;
    service.update_limit(0).unwrap();
    let fourth = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .unwrap()
        .unwrap();
    drop((leases, third, fourth));
    assert_eq!(service.state.lock().unwrap().active, 0);
}

#[tokio::test]
async fn shutdown_and_future_cancellation_release_active_and_waiting_leases() {
    let mut reply = MockReply::classification("spam");
    reply.body_delay = Duration::from_secs(2);
    let mock = MockHttp::start(reply).await;
    let settings = test_config(mock.url.clone(), Duration::from_secs(3))
        .settings
        .unwrap();
    let service = AiService::new(1);
    let (sender, mut receiver) = broadcast::channel(1);
    let cloned = Arc::clone(&service);
    let settings_clone = Arc::clone(&settings);
    let active =
        tokio::spawn(async move { cloned.classify(&settings_clone, "{}", &mut receiver).await });
    mock.wait_requests(1).await;
    sender.send(()).unwrap();
    assert_eq!(
        active.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(service.state.lock().unwrap().active, 0);
    let lease = service.acquire().await.unwrap();
    let cloned = Arc::clone(&service);
    let waiter = tokio::spawn(async move { cloned.acquire().await });
    tokio::task::yield_now().await;
    waiter.abort();
    assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));
    drop(lease);
    let lease = service.acquire().await.unwrap();
    drop(lease);
    assert_eq!(service.state.lock().unwrap().active, 0);
    assert_eq!(mock.count(), 1);
}

#[test]
fn missing_invalid_utf8_and_empty_prompt_or_credentials_stay_unavailable() {
    let dir = TestDirectory::new();
    let credential = dir.write("credential", "synthetic-only-key");
    let good = dir.write("good", "classify");
    let invalid = dir.write("invalid", [0xff]);
    let empty = dir.write("empty", " \n");
    for path in [dir.path().join("missing"), invalid, empty, good] {
        let mut options = AiOptions::default();
        for (key, value) in [
            ("AI_enabled", "yes".to_string()),
            ("AI_provider", "openai".to_string()),
            ("AI_model", "synthetic".to_string()),
            ("AI_prompt_file", path.display().to_string()),
            (
                "AI_credential",
                if path.ends_with("good") {
                    "env:MILTERAGENT_TEST_ONLY_MISSING_CREDENTIAL_928317".to_string()
                } else {
                    format!("file:{}", credential.display())
                },
            ),
        ] {
            options.set(key, &value);
        }
        let config = options.finish();
        assert!(config.settings.is_none());
        assert_eq!(config.unavailable, AiFailure::Configuration);
    }
}
