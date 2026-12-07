//! Private synthetic fixtures; tests never inspect operator credentials or mail.
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

pub struct TestDirectory(PathBuf);

impl TestDirectory {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "milteragent-v050-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn write(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("synthetic fixture cleanup failed: {error}");
        }
    }
}

use serde_json::Value;
use std::sync::{Arc, Mutex, atomic::AtomicUsize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::{JoinHandle, JoinSet},
    time::{Duration, timeout},
};

#[derive(Clone)]
pub struct MockReply {
    pub status: u16,
    pub body: String,
    pub headers: String,
    pub header_delay: Duration,
    pub body_delay: Duration,
    pub body_cutoff: Option<usize>,
    pub chunk_size: Option<usize>,
}

impl MockReply {
    pub fn classification(value: &str) -> Self {
        Self {
            status: 200,
            body: serde_json::json!({"choices":[{"finish_reason":"stop",
                        "message":{"role":"assistant","content":value}}]})
            .to_string(),
            headers: String::new(),
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            body_cutoff: None,
            chunk_size: None,
        }
    }
}

#[derive(Default)]
pub struct MockRequests {
    pub requests: Mutex<Vec<(String, Value)>>,
    pub active: AtomicUsize,
    pub peak: AtomicUsize,
    changed: Notify,
}

struct ActiveRequest(Arc<MockRequests>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct MockHttp {
    pub url: String,
    pub state: Arc<MockRequests>,
    task: JoinHandle<()>,
}

impl MockHttp {
    pub async fn start(reply: MockReply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/chat/completions", listener.local_addr().unwrap());
        let state = Arc::new(MockRequests::default());
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut socket, _) = accepted.unwrap();
                        let state = Arc::clone(&shared);
                        let reply = reply.clone();
                        workers.spawn(async move {
                            let Some((head, body)) = read_request(&mut socket).await else { return };
                            state.requests.lock().unwrap().push((head, body));
                            let active = state.active.fetch_add(1, Ordering::SeqCst) + 1;
                            state.peak.fetch_max(active, Ordering::SeqCst);
                            let _active = ActiveRequest(Arc::clone(&state));
                            state.changed.notify_waiters();
                            tokio::time::sleep(reply.header_delay).await;
                            let framing = if reply.chunk_size.is_some() {
                                "Transfer-Encoding: chunked".to_string()
                            } else {
                                format!("Content-Length: {}", reply.body.len())
                            };
                            let head = format!(
                                "HTTP/1.1 {} mock\r\nContent-Type: application/json\r\n{}\r\nConnection: close\r\n{}\r\n",
                                reply.status, framing, reply.headers
                            );
                            if socket.write_all(head.as_bytes()).await.is_ok() {
                                tokio::time::sleep(reply.body_delay).await;
                                // Expired clients deliberately close before these synthetic writes.
                                let end = reply.body_cutoff.unwrap_or(reply.body.len());
                                if let Some(size) = reply.chunk_size {
                                    for chunk in reply.body.as_bytes()[..end].chunks(size) {
                                        let frame = format!("{:x}\r\n", chunk.len());
                                        if socket.write_all(frame.as_bytes()).await.is_err()
                                            || socket.write_all(chunk).await.is_err()
                                            || socket.write_all(b"\r\n").await.is_err()
                                        { return; }
                                        tokio::task::yield_now().await;
                                    }
                                    let _ = socket.write_all(b"0\r\n\r\n").await;
                                } else {
                                    let _ = socket.write_all(&reply.body.as_bytes()[..end]).await;
                                }
                            }
                        });
                    }
                    finished = workers.join_next(), if !workers.is_empty() => {
                        finished.unwrap().unwrap();
                    }
                }
            }
        });
        Self { url, state, task }
    }

    pub fn count(&self) -> usize {
        self.state.requests.lock().unwrap().len()
    }

    pub async fn wait_requests(&self, count: usize) {
        timeout(Duration::from_secs(3), async {
            loop {
                let notified = self.state.changed.notified();
                if self.count() >= count {
                    break;
                }
                notified.await;
            }
        })
        .await
        .unwrap();
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        // The listener owns a JoinSet, so cancellation also drops all mock connections.
        self.task.abort();
    }
}

async fn read_request(socket: &mut TcpStream) -> Option<(String, Value)> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    let header_end = loop {
        let size = socket.read(&mut buffer).await.unwrap();
        if size == 0 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..size]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break end + 4;
        }
        assert!(bytes.len() < 4 * 1024 * 1024);
    };
    let header = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let length: usize = header
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while bytes.len() < header_end + length {
        let size = socket.read(&mut buffer).await.unwrap();
        if size == 0 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..size]);
    }
    Some((
        header,
        serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap(),
    ))
}
