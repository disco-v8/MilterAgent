// =========================
// main.rs
// MilterAgent メインプログラム（Milterプロトコル受信サーバ）
//
// 【このファイルで使う主なクレート】
// - tokio: 非同期TCPサーバ・シグナル・ブロードキャスト（net::TcpListener, sync::broadcast, signal::unix）
// - std: スレッド安全な参照カウント・ロック（Arc, RwLock）
// - client: クライアント受信処理
// - init: 設定ファイル管理
// - logging: JSTタイムスタンプ付きログ出力
// - milter_command: Milterコマンド定義
//
// 【役割】
// - サーバー起動・設定管理・クライアント接続受付・シグナル処理
// =========================

mod ai;
mod ai_input;
mod client; // クライアント受信処理
mod filter;
mod init; // 設定ファイル管理
mod logging; // JSTタイムスタンプ付きログ出力
mod milter; // Milterコマンドごとのデコード・応答処理
mod milter_command; // Milterコマンド定義
mod parse; // メールパース・出力処理 // フィルター判定ロジック
mod spamhaus; // Spamhausレポート処理
#[cfg(test)]
mod test_support;

use init::{LOG_INFO, LOG_TRACE, load_config};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock}; // スレッド安全な参照カウント・ロック
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal}; // Unix系: シグナル受信
use tokio::{net::TcpListener, sync::broadcast}; // 非同期TCPサーバ・ブロードキャスト

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;

const HELP_TEXT: &str = "\
MilterAgent - Milter-based email filtering server

Usage:
  milter_agent [--systemdir=PATH]

Options:
  --systemdir=PATH  Directory containing MilterAgent.conf.
                    Default: /etc on Unix systems.
  --help            Show this help message.

For other configuration and usage details, see:
https://github.com/disco-v8/MilterAgent
";

#[derive(Debug, PartialEq, Eq)]
enum StartupAction {
    Help,
    Run(PathBuf),
}

/// 標準ライブラリだけで起動先を確定し、include等のパス解決には介入しない。
fn parse_arguments(args: impl IntoIterator<Item = String>) -> Result<StartupAction, String> {
    let mut args = args.into_iter();
    let mut config_file = None;
    let mut system_dir = None;
    let mut help = false;
    while let Some(arg) = args.next() {
        if arg == "--help" {
            help = true;
        } else if arg == "-f" {
            config_file = Some(PathBuf::from(
                args.next()
                    .filter(|path| !path.is_empty() && !path.starts_with('-'))
                    .ok_or("-f requires a configuration file path")?,
            ));
        } else if let Some(path) = arg.strip_prefix("--systemdir=") {
            system_dir = Some(PathBuf::from(path));
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
    }
    if config_file.is_some() && system_dir.is_some() {
        return Err("-f and --systemdir cannot be used together".into());
    }
    // ヘルプでも引数の構文は検証するが、設定やファイルシステムへのアクセスは不要。
    if help {
        return Ok(StartupAction::Help);
    }
    let config_path = if let Some(directory) = system_dir {
        if directory.as_os_str().is_empty() {
            return Err("--systemdir requires a non-empty absolute path".into());
        }
        if !directory.is_absolute() {
            return Err(format!(
                "--systemdir must be an absolute path: {}",
                directory.display()
            ));
        }
        let metadata = std::fs::metadata(&directory).map_err(|error| {
            format!("cannot access --systemdir {}: {error}", directory.display())
        })?;
        if !metadata.is_dir() {
            return Err(format!(
                "--systemdir is not a directory: {}",
                directory.display()
            ));
        }
        directory.join("MilterAgent.conf")
    } else if let Some(path) = config_file {
        path
    } else if cfg!(unix) {
        PathBuf::from("/etc/MilterAgent.conf")
    } else {
        PathBuf::from("MilterAgent.conf")
    };
    Ok(StartupAction::Run(config_path))
}

/// 設定未配置の起動は、ロガー初期化前にパスと原因を標準エラーへ報告する。
fn validate_config_file(path: &Path) -> Result<(), String> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        format!(
            "cannot access configuration file {}: {error}",
            path.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "configuration path is not a file: {}",
            path.display()
        ));
    }
    Ok(())
}

/// 非同期メイン関数（Tokioランタイム）
/// - サーバー起動・設定管理・クライアント接続受付・シグナル処理
#[tokio::main]
async fn main() {
    let config_path = match parse_arguments(env::args().skip(1)) {
        Ok(StartupAction::Help) => {
            print!("{HELP_TEXT}");
            return;
        }
        Ok(StartupAction::Run(path)) => path,
        Err(reason) => {
            eprintln!("[main] Startup aborted: reason={reason}");
            std::process::exit(1);
        }
    };
    if let Err(reason) = validate_config_file(&config_path) {
        eprintln!("[main] Startup aborted: reason={reason}");
        std::process::exit(1);
    }
    let config_path = Arc::new(config_path);
    // 設定をスレッド安全に共有（Arc+RwLock）
    let config = Arc::new(RwLock::new(load_config(&*config_path)));
    let ai_service = ai::AiService::new(
        config
            .read()
            .unwrap()
            .ai
            .max_concurrent_requests
            .unwrap_or(2),
    );
    // グローバルConfigをセット
    logging::set_global_config(Arc::clone(&config));
    // サーバー再起動・終了通知用ブロードキャストチャネル
    let (shutdown_tx, _) = broadcast::channel::<()>(100);

    #[cfg(unix)]
    {
        // SIGHUP/SIGTERM用にクローン
        let config = Arc::clone(&config); // 設定参照用
        let config_path = Arc::clone(&config_path); // 設定ファイルパス参照用
        let shutdown_tx_hup = shutdown_tx.clone(); // SIGHUP用
        let shutdown_tx_term = shutdown_tx.clone(); // SIGTERM用
        let ai_service = Arc::clone(&ai_service);

        // SIGHUP受信: 設定ファイル再読込
        tokio::spawn(async move {
            let mut hup = signal(SignalKind::hangup()).expect("SIGHUP登録失敗");
            while hup.recv().await.is_some() {
                printdaytimeln!(LOG_INFO, "[main] SIGHUP受信: 設定ファイル再読込");
                let new_config = load_config(&*config_path); // 新設定読込
                if let Some(limit) = new_config.ai.max_concurrent_requests
                    && let Err(error) = ai_service.update_limit(limit)
                {
                    printdaytimeln!(LOG_INFO, "[main] AI limit update failed reason={}", error);
                    continue;
                }
                *config.write().unwrap() = new_config; // 設定更新
                let _ = shutdown_tx_hup.send(()); // 全クライアントへ再起動通知
            }
        });
        // SIGTERM受信: サーバー安全終了
        tokio::spawn(async move {
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM登録失敗");
            if term.recv().await.is_some() {
                printdaytimeln!(LOG_INFO, "[main] SIGTERM受信: サーバー安全終了");
                let _ = shutdown_tx_term.send(()); // 全クライアントへ終了通知
                std::process::exit(0); // プロセス終了
            }
        });
    }

    #[cfg(windows)]
    {
        // Windows用のシグナル処理（Ctrl+Cのみ対応）
        let shutdown_tx_ctrl_c = shutdown_tx.clone(); // Ctrl+C用

        // Ctrl+C受信: サーバー安全終了
        tokio::spawn(async move {
            if let Ok(()) = tokio::signal::ctrl_c().await {
                printdaytimeln!(LOG_INFO, "[main] Ctrl+C受信: サーバー安全終了");
                let _ = shutdown_tx_ctrl_c.send(()); // 全クライアントへ終了通知
                std::process::exit(0); // プロセス終了
            }
        });
    }

    loop {
        // サーバー再起動ループ
        let current_config = config.read().unwrap().clone(); // 現在の設定取得
        printdaytimeln!(LOG_INFO, "[main] 設定読込: {}", current_config.address); // バインドアドレス表示
        let log_level_str = match current_config.log_level {
            0 => "info",
            2 => "trace",
            8 => "debug",
            n => &format!("unknown({})", n),
        };
        printdaytimeln!(LOG_INFO, "[main] Log_level: {}", log_level_str); // ログレベル表示

        let bind_result = TcpListener::bind(&current_config.address).await; // TCPバインド
        let listener = match bind_result {
            Ok(listener) => {
                printdaytimeln!(LOG_INFO, "[main] 待受開始: {}", current_config.address); // バインド成功
                listener // リスナー返却
            }
            Err(e) => {
                eprintln!(
                    "[main] ポートバインド失敗: {}\n他プロセスが {} 使用中?",
                    e, current_config.address
                ); // バインド失敗
                std::process::exit(1); // 異常終了
            }
        };
        let mut shutdown_rx = shutdown_tx.subscribe(); // 再起動・終了通知受信
        loop {
            // クライアント受信ループ
            tokio::select! {
                Ok((stream, addr)) = listener.accept() => {
                    printdaytimeln!(LOG_TRACE, "[client] 接続: {}", addr); // クライアント新規接続
                    let shutdown_rx = shutdown_tx.subscribe(); // クライアント用レシーバ
                    let config = Arc::clone(&config);
                    let ai_service = Arc::clone(&ai_service);
                    tokio::spawn(client::handle_client(stream, shutdown_rx, config, ai_service)); // クライアント処理開始
                }
                _ = shutdown_rx.recv() => {
                    printdaytimeln!(LOG_INFO, "[main] 再起動のためリスナー再バインド\n"); // 再起動通知
                    // 設定再読込
                    let new_config = load_config(&*config_path);
                    if let Some(limit) = new_config.ai.max_concurrent_requests
                        && let Err(error) = ai_service.update_limit(limit)
                    {
                        printdaytimeln!(LOG_INFO, "[main] AI limit update failed reason={}", error);
                        continue;
                    }
                    *config.write().unwrap() = new_config;
                    break; // サーバーループ再開
                }
            }
        }
    }
}
