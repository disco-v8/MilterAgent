//! Synthetic startup fixtures: no installed configuration, fixed ports, or external services.
use std::{
    path::PathBuf,
    process::{Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{process::Command, time::timeout};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestProcess {
    directory: PathBuf,
    child: Option<tokio::process::Child>,
}

impl TestProcess {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "milteragent-startup-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        Self {
            directory,
            child: None,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_milter_agent"));
        command
            .current_dir(&self.directory)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    async fn run(&mut self, args: &[&str]) -> Output {
        self.child = Some(self.command().args(args).spawn().unwrap());
        timeout(
            Duration::from_secs(10),
            self.child.take().unwrap().wait_with_output(),
        )
        .await
        .expect("command must exit without starting a server")
        .unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }
}

impl Drop for TestProcess {
    fn drop(&mut self) {
        // On failed assertions, stop only this fixture's child before removing its files.
        if let Some(mut child) = self.child.take() {
            child.start_kill().unwrap();
            // Reap the child synchronously so cleanup also works while a test unwinds.
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

#[tokio::test]
async fn help_exits_successfully_without_config_or_server_side_effects() {
    let mut fixture = TestProcess::new();
    for with_config in [false, true] {
        if with_config {
            std::fs::write(
                fixture.path("MilterAgent.conf"),
                "Listen 127.0.0.1:0\nLog_file must-not-exist.log\n",
            )
            .unwrap();
        }
        let missing = format!("--systemdir={}", fixture.path("missing").display());
        let selected = format!("--systemdir={}", fixture.directory.display());
        for args in [
            vec!["--help"],
            vec![missing.as_str(), "--help"],
            vec![selected.as_str(), "--help"],
        ] {
            let output = fixture.run(&args).await;
            assert_eq!(output.status.code(), Some(0));
            assert!(output.stderr.is_empty());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.is_ascii());
            assert!(text.starts_with("MilterAgent - Milter-based email filtering server\n"));
            for expected in [
                "Usage:\n  milter_agent [--systemdir=PATH]\n",
                "--systemdir=PATH  Directory containing MilterAgent.conf.",
                "Default: /etc on Unix systems.",
                "--help            Show this help message.",
                "https://github.com/disco-v8/MilterAgent\n",
            ] {
                assert!(text.contains(expected), "{text}");
            }
            assert!(!text.contains("[main]"), "{text}");
            assert!(!fixture.path("must-not-exist.log").exists());
        }
    }
}

#[tokio::test]
async fn invalid_arguments_and_paths_abort_with_reasons_before_startup() {
    let mut fixture = TestProcess::new();
    let missing_dir = format!("--systemdir={}", fixture.path("missing").display());
    let empty_dir = format!("--systemdir={}", fixture.directory.display());
    let not_dir = fixture.path("file");
    std::fs::write(&not_dir, "").unwrap();
    let not_dir = format!("--systemdir={}", not_dir.display());
    for (args, reason) in [
        (vec!["--systemdir="], "non-empty absolute path"),
        (vec!["--systemdir=relative"], "absolute path"),
        (vec![missing_dir.as_str()], "cannot access --systemdir"),
        (vec![not_dir.as_str()], "not a directory"),
        (vec![empty_dir.as_str()], "MilterAgent.conf"),
        (
            vec!["-f", "missing.conf"],
            "cannot access configuration file",
        ),
        (
            vec!["-f", "custom.conf", empty_dir.as_str()],
            "cannot be used together",
        ),
        (vec!["--unknown"], "unknown argument"),
        (vec!["-f"], "-f requires"),
    ] {
        let output = fixture.run(&args).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("Startup aborted: reason="), "{error}");
        assert!(error.contains(reason), "{error}");
    }
}

#[cfg(unix)]
async fn wait_for_log(
    reader: &mut tokio::io::BufReader<tokio::process::ChildStdout>,
    expected: &str,
) {
    use tokio::io::AsyncBufReadExt;
    timeout(Duration::from_secs(10), async {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                reader.read_line(&mut line).await.unwrap(),
                0,
                "server exited before logging {expected}"
            );
            if line.contains(expected) {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("server did not log {expected}"));
}

#[cfg(unix)]
fn write_config(path: &std::path::Path, log_level: &str) {
    std::fs::write(
        path,
        format!("Listen 127.0.0.1:0\nLog_level {log_level}\nAI_enabled no\n"),
    )
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn systemdir_and_direct_file_reload_the_selected_path_on_sighup() {
    for mode in ["systemdir", "systemdir-trailing-slash", "direct-file"] {
        let mut fixture = TestProcess::new();
        let config_dir = fixture.path("selected");
        std::fs::create_dir(&config_dir).unwrap();
        let config_path = config_dir.join(if mode == "direct-file" {
            "custom.conf"
        } else {
            "MilterAgent.conf"
        });
        write_config(&config_path, "info");
        // A decoy in the working directory detects accidental fallback on reload.
        write_config(&fixture.path("MilterAgent.conf"), "debug");
        let args = if mode == "direct-file" {
            vec!["-f".to_owned(), "selected/custom.conf".to_owned()]
        } else {
            let suffix = if mode == "systemdir" { "" } else { "/" };
            vec![format!("--systemdir={}{suffix}", config_dir.display())]
        };
        let mut child = fixture.command().args(args).spawn().unwrap();
        let pid = child.id().unwrap();
        let mut reader = tokio::io::BufReader::new(child.stdout.take().unwrap());
        fixture.child = Some(child);
        wait_for_log(&mut reader, "Log_level: info").await;
        wait_for_log(&mut reader, "127.0.0.1:0").await;
        write_config(&config_path, "trace");
        let signal = Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .output()
            .await
            .unwrap();
        assert!(signal.status.success(), "{signal:?}");
        wait_for_log(&mut reader, "Log_level: trace").await;
        wait_for_log(&mut reader, "127.0.0.1:0").await;
    }
}
