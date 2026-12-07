// =========================
// client.rs
// MilterAgent クライアント接続処理モジュール
//
// 【このファイルで使う主なクレート】
// - tokio: 非同期TCP通信・I/O・ブロードキャスト・タイムアウト等の非同期処理全般（net::TcpStream, io::AsyncReadExt, sync::broadcast）
// - std: 標準ライブラリ（アドレス、コレクション、時間、文字列操作など）
// - super::milter_command: Milterプロトコルのコマンド種別定義・判定用（MilterCommand enum, as_str等）
// - super::milter: Milterコマンドごとのペイロード分解・応答処理（decode_xxx群）
// - crate::filter: フィルタリング処理・判定ロジック（check_mail_filter）
// - crate::printdaytimeln!: JSTタイムスタンプ付きログ出力マクロ
//
// 【役割】
// - クライアント1接続ごとのMilterプロトコル非同期処理
// - ヘッダ受信 → コマンド判定 → ペイロード受信 → コマンド別処理 → 応答送信
// - BODYEOB時にメールパース・出力処理の呼び出し
// - タイムアウト・エラーハンドリング・シャットダウン通知処理
// =========================

use tokio::{
    io::AsyncReadExt, // 非同期I/Oトレイト（read等）
    net::TcpStream,   // 非同期TCPストリーム
    sync::broadcast,  // 非同期ブロードキャストチャンネル
};

use super::milter_command::MilterCommand;
use crate::{
    init::{LOG_DEBUG, LOG_INFO, LOG_TRACE},
    milter::{
        NegotiatedOptions, decode_body, decode_connect, decode_header, decode_helo, decode_macros,
        decode_optneg, send_continue, send_milter_response,
    },
}; // Milterコマンド種別定義・判定 // 各Milterコマンドの分解・応答処理

use crate::ai::{AiFailure, AiResult, AiService};
use crate::filter::filter_check;
use crate::init::Config;
use crate::parse::{ParsedMail, UninspectedReason, parse_mail};
use crate::spamhaus::report_to_spamhaus;
use std::{
    io,
    sync::{Arc, RwLock},
};

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

/// クライアント1接続ごとの非同期処理（Milterプロトコル）
/// 1. ヘッダ受信 → 2. コマンド判定 → 3. ペイロード受信 → 4. コマンド別処理 → 5. 応答送信
///    クライアント1接続ごとのMilterプロトコル非同期処理
pub async fn handle_client(
    mut stream: TcpStream,                    // クライアントTCPストリーム
    mut shutdown_rx: broadcast::Receiver<()>, // サーバーからのシャットダウン通知受信
    config: Arc<RwLock<Config>>,              // サーバー設定
    ai_service: Arc<AiService>,
) {
    // クライアントのIP:Portアドレス取得（接続元識別用）
    let peer_addr = match stream.peer_addr() {
        Ok(addr) => addr.to_string(),    // 正常時はアドレス文字列
        Err(_) => "unknown".to_string(), // 取得失敗時はunknown
    };

    // 設定取得（タイムアウト秒など）
    let config_val = config.read().unwrap().clone(); // 設定をロックしてクローン
    let timeout_duration = std::time::Duration::from_secs(config_val.client_timeout); // タイムアウト値をDuration化

    // 接続マクロはEOB/ABORTを越えて保持し、メールマクロだけを破棄する。
    let mut connection_macros = std::collections::HashMap::new();
    let mut mail_macros = std::collections::HashMap::new();
    // ヘッダ情報（複数値対応）
    let mut header_fields: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new(); // ヘッダ格納用
    // ボディ情報
    let mut body_field = Vec::new(); // ボディ格納用（8bit本文を壊さないよう生バイトで保持）
    let mut negotiated: Option<NegotiatedOptions> = None;
    // メインループ: 切断・エラー・タイムアウト・シャットダウン通知以外は繰り返しコマンド受信・応答
    loop {
        // メインループ: 切断・エラー・タイムアウト・シャットダウン通知以外は繰り返しコマンド受信・応答
        // --- フェーズ1: 5バイトヘッダ受信（4バイト:サイズ + 1バイト:コマンド） ---
        let mut header = [0u8; 5]; // 5バイトのMilterヘッダバッファ
        let mut read_bytes = 0; // 受信済みバイト数カウンタ
        // 5バイト受信するまでループ
        while read_bytes < 5 {
            // 5バイト受信するまでループ
            // タイムアウト付きでヘッダ受信（shutdown通知も同時監視）
            // タイムアウト・シャットダウン通知を同時監視しつつ受信
            match tokio::select! {
                res = tokio::time::timeout(timeout_duration, stream.read(&mut header[read_bytes..])) => res, // ヘッダ受信
                _ = shutdown_rx.recv() => { // サーバー再起動/終了通知（ブロードキャスト）
                    return; // サーバー都合で切断
                }
            } {
                Ok(Ok(0)) => {
                    // クライアント切断（0バイト受信）
                    crate::printdaytimeln!(LOG_TRACE, "[client] 切断(phase1): {}", peer_addr);
                    return; // ループ脱出
                }
                Ok(Ok(n)) => {
                    // 受信バイト数を加算
                    read_bytes += n; // 進捗更新
                }
                Ok(Err(e)) => {
                    // 受信エラー（I/O例外）
                    crate::printdaytimeln!(
                        LOG_INFO,
                        "[client] 受信エラー(phase1): {}: {}",
                        peer_addr,
                        e
                    );
                    return; // ループ脱出
                }
                Err(_) => {
                    // タイムアウト切断
                    crate::printdaytimeln!(
                        LOG_INFO,
                        "[client] タイムアウト(phase1): {} ({}秒間無通信)",
                        peer_addr,
                        config_val.client_timeout
                    );
                    return; // ループ脱出
                }
            }
        }

        // --- フェーズ2: コマンド判定（Milterコマンド種別） ---
        let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]); // 4バイト:コマンド+ペイロードサイズ
        let command = header[4]; // 1バイト:コマンド種別
        let milter_cmd = MilterCommand::from_u8(command); // コマンド種別をenum化
        match milter_cmd {
            // コマンド種別ごとに分岐
            Some(cmd) => {
                crate::printdaytimeln!(
                    LOG_DEBUG,
                    "[client] コマンド受信(phase2): {} (0x{:02X}) size={} from {}",
                    cmd.as_str(),
                    command,
                    size,
                    peer_addr
                );
            }
            None => {
                // 未定義コマンドは切断
                crate::printdaytimeln!(
                    LOG_INFO,
                    "[client] 不正コマンド(phase2): 0x{:02X} (addr: {})",
                    command,
                    peer_addr
                );
                return;
            }
        }

        // --- フェーズ3: ペイロード受信（4KB単位で分割） ---
        let mut remaining = size.saturating_sub(1) as usize; // 残り受信バイト数（コマンド1バイト分除外）
        let mut payload = Vec::with_capacity(remaining); // ペイロード格納バッファ
        // ペイロード全体を受信するまでループ
        while remaining > 0 {
            // ペイロード全体を受信するまでループ
            // 受信するバイト数を決定（最大4KBずつ）
            let chunk_size = std::cmp::min(4096, remaining); // 受信単位（最大4KB）
            let mut chunk = vec![0u8; chunk_size]; // チャンクバッファを確保
            // タイムアウト付きでペイロード受信
            // タイムアウト・シャットダウン通知を同時監視しつつ受信
            match tokio::select! {
                res = tokio::time::timeout(timeout_duration, stream.read(&mut chunk)) => res, // ペイロード受信
                _ = shutdown_rx.recv() => { // サーバー再起動/終了通知（ブロードキャスト）
                    return; // サーバー都合で切断
                }
            } {
                Ok(Ok(0)) => {
                    // クライアント切断（0バイト受信）
                    crate::printdaytimeln!(LOG_INFO, "[client] 切断(phase3): {}", peer_addr);
                    return; // ループ脱出
                }
                Ok(Ok(n)) => {
                    // 受信データをペイロードへ格納
                    payload.extend_from_slice(&chunk[..n]); // バッファに追加
                    // 残りバイト数を減算
                    remaining -= n; // 進捗更新
                }
                Ok(Err(e)) => {
                    // 受信エラー（I/O例外）
                    crate::printdaytimeln!(
                        LOG_INFO,
                        "[client] 受信エラー(phase3): {}: {}",
                        peer_addr,
                        e
                    );
                    return; // ループ脱出
                }
                Err(_) => {
                    // タイムアウト切断
                    crate::printdaytimeln!(
                        LOG_INFO,
                        "[client] タイムアウト(phase3): {} ({}秒間無通信)",
                        peer_addr,
                        config_val.client_timeout
                    );
                    return; // ループ脱出
                }
            }
        }

        // ペイロード受信完了ログ（実際の受信サイズを出力）
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[client] ペイロード受信完了: {} bytes from {}",
            payload.len(),
            peer_addr
        ); // 受信サイズ出力

        // --- 交渉結果に従うコマンド処理 ---
        if let Some(cmd) = milter_cmd {
            if let MilterCommand::OptNeg = cmd {
                match decode_optneg(&mut stream, &payload).await {
                    Ok(options) => negotiated = Some(options),
                    Err(error) => {
                        crate::printdaytimeln!(
                            LOG_INFO,
                            "[client] 接続終了: {} reason=OPTNEG失敗: {}",
                            peer_addr,
                            error
                        );
                        return;
                    }
                }
                continue;
            }
            let Some(options) = negotiated else {
                crate::printdaytimeln!(
                    LOG_INFO,
                    "[client] 接続終了: {} reason=OPTNEG未成立",
                    peer_addr
                );
                return;
            };
            let reply_required = cmd
                .no_reply_flag()
                .is_some_and(|flag| options.protocol & flag == 0);
            let result = match cmd {
                MilterCommand::Connect => {
                    decode_connect(&mut stream, &payload, &peer_addr, reply_required).await
                }
                MilterCommand::HeLO => {
                    decode_helo(&mut stream, &payload, &peer_addr, reply_required).await
                }
                MilterCommand::Macro => {
                    // MACROは省略イベントにも届く。MAIL本体で直前の値を消さない。
                    let fields = if matches!(payload.first(), Some(b'C' | b'H')) {
                        &mut connection_macros
                    } else {
                        &mut mail_macros
                    };
                    decode_macros(&payload, fields)
                }
                MilterCommand::Header => {
                    decode_header(&payload, &mut header_fields);
                    if reply_required {
                        send_continue(&mut stream).await
                    } else {
                        Ok(())
                    }
                }
                MilterCommand::Body => {
                    decode_body(&payload, &mut body_field);
                    if reply_required {
                        send_continue(&mut stream).await
                    } else {
                        Ok(())
                    }
                }
                MilterCommand::BodyEob => {
                    let mut macro_fields = connection_macros.clone();
                    macro_fields.extend(mail_macros.clone());
                    let parsed = if let Some(settings) = config_val
                        .ai
                        .settings
                        .as_ref()
                        .filter(|_| !config_val.ai_filters.is_empty())
                    {
                        let headers = std::mem::take(&mut header_fields);
                        let body = std::mem::take(&mut body_field);
                        let target = config_val.remote_ip_target;
                        let limit = settings.max_text_bytes;
                        match tokio::task::spawn_blocking(move || {
                            crate::parse::parse_mail_with_ai(
                                &headers,
                                &body,
                                &macro_fields,
                                target,
                                Some(limit),
                            )
                        })
                        .await
                        {
                            Ok(parsed) => parsed,
                            Err(error) => {
                                crate::printdaytimeln!(
                                    LOG_INFO,
                                    "[client] connection ended reason=AI MIME worker failed: {}",
                                    error
                                );
                                return;
                            }
                        }
                    } else {
                        parse_mail(
                            &header_fields,
                            &body_field,
                            &macro_fields,
                            config_val.remote_ip_target,
                        )
                    };
                    let result = finish_mail(
                        &mut stream,
                        &peer_addr,
                        &config_val,
                        options.actions,
                        parsed,
                        &ai_service,
                        &mut shutdown_rx,
                    )
                    .await;
                    header_fields.clear();
                    body_field.clear();
                    mail_macros.clear();
                    result
                }
                MilterCommand::Abort => {
                    header_fields.clear();
                    body_field.clear();
                    mail_macros.clear();
                    Ok(())
                }
                MilterCommand::Quit => return,
                MilterCommand::Mail
                | MilterCommand::Rcpt
                | MilterCommand::Data
                | MilterCommand::Eoh
                | MilterCommand::Unknown => {
                    if reply_required {
                        send_continue(&mut stream).await
                    } else {
                        Ok(())
                    }
                }
                MilterCommand::OptNeg => unreachable!("OPTNEG handled above"),
            };
            if let Err(error) = result {
                crate::printdaytimeln!(
                    LOG_INFO,
                    "[client] 接続終了: {} event={} reason={}",
                    peer_addr,
                    cmd.as_str(),
                    error
                );
                return;
            }
        }
    } // メインループ終端
}

/// 解析できないメールも最終応答を返す。応答成功後だけ既存の報告条件を適用する。
async fn finish_mail(
    stream: &mut TcpStream,
    peer_addr: &str,
    config: &Config,
    negotiated_actions: u32,
    parsed: Result<ParsedMail, UninspectedReason>,
    ai_service: &Arc<AiService>,
    shutdown: &mut broadcast::Receiver<()>,
) -> io::Result<()> {
    // The AI parser introduces an await before this branch, including uninspected results.
    if !config.ai_filters.is_empty() {
        check_shutdown(shutdown)?;
    }
    let mut parsed_mail = match parsed {
        Ok(mail) => mail,
        Err(reason) => {
            crate::printdaytimeln!(
                LOG_INFO,
                "[client] 未検査ACCEPT: {} reason={:?}",
                peer_addr,
                reason
            );
            return send_milter_response(
                stream,
                peer_addr,
                config,
                None,
                negotiated_actions,
                Some(("ACCEPT".to_string(), "uninspected".to_string())),
            )
            .await;
        }
    };
    let ai_input = parsed_mail.ai_input.take();
    let mail_values = parsed_mail.into_hash_map();
    let filter_result = if config.ai_filters.is_empty() {
        filter_check(&mail_values, config)
    } else {
        let values = mail_values.clone();
        let snapshot = config.clone();
        let staged = tokio::task::spawn_blocking(move || {
            crate::filter::StagedFilters::prepare(&values, snapshot)
        })
        .await
        .map_err(io::Error::other)??;
        check_shutdown(shutdown)?;
        let result = if staged.result.is_none() && !staged.pending.is_empty() {
            match (&config.ai.settings, ai_input.as_deref()) {
                (Some(settings), Some(input)) => {
                    ai_service.classify(settings, input, shutdown).await?
                }
                (Some(_), None) => AiResult::Unavailable(AiFailure::MissingInput),
                (None, _) => AiResult::Unavailable(config.ai.unavailable),
            }
        } else {
            AiResult::Unavailable(AiFailure::Disabled)
        };
        if staged.result.is_none() && !staged.pending.is_empty() {
            crate::printdaytimeln!(LOG_INFO, "[ai] result={:?}", result);
        }
        let result = tokio::task::spawn_blocking(move || staged.resume(result))
            .await
            .map_err(io::Error::other)??;
        check_shutdown(shutdown)?;
        result
    };
    let Some((action, logname)) = filter_result.as_ref() else {
        crate::printdaytimeln!(LOG_INFO, "[client] 判定失敗: reason=フィルター結果なし");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing filter result",
        ));
    };
    let (action, logname) = (action.clone(), logname.clone());
    crate::printdaytimeln!(LOG_INFO, "[client] フィルター結果={}({})", action, logname);
    let subject = mail_values
        .get("header_subject")
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            mail_values
                .get("decode_subject")
                .filter(|value| !value.trim().is_empty())
        })
        .map(String::as_str);
    send_milter_response(
        stream,
        peer_addr,
        config,
        subject,
        negotiated_actions,
        filter_result,
    )
    .await?;
    if (action == "WARN" || action == "REJECT")
        && config.spamhaus_report
        && let Some(remote_ip) = mail_values.get("decode_remote_ip")
        && let Err(error) = report_to_spamhaus(
            remote_ip,
            &format!("Spam filtering {} with MilterAgent", logname),
            config,
        )
        .await
    {
        crate::printdaytimeln!(LOG_INFO, "[client] Spamhaus設定エラー: {}", error);
    }
    Ok(())
}

fn check_shutdown(shutdown: &mut broadcast::Receiver<()>) -> io::Result<()> {
    match shutdown.try_recv() {
        Err(broadcast::error::TryRecvError::Empty) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "filter connection shutdown",
        )),
    }
}
