// =========================
// milter.rs
// MilterAgent Milterコマンド処理モジュール
//
// 【このファイルで使う主なクレート】
// - tokio: 非同期TCP通信・I/O・応答送信などの非同期処理全般（net::TcpStream, io::AsyncWriteExt）
// - std: 標準ライブラリ（バイト操作、コレクション、エラー処理、フォーマット等）
// - crate::printdaytimeln!: JSTタイムスタンプ付きでログ出力する独自マクロ
// - crate::milter_command: Milterマクロ種別enum（MilterMacro）
//
// 【役割】
// - Milterコマンドごとのデコード・応答処理（OPTNEG, CONNECT, HELO, DATA, HEADER, BODY, EOH/BODYEOB）
// - ネゴシエーション情報の分解・応答送信
// - マクロペイロードの分解・出力
// - ヘッダ・ボディ情報の格納・加工
// =========================

use std::{io, sync::OnceLock};

use tokio::{
    io::AsyncWriteExt, // 非同期I/Oトレイト（write_all等）
    net::TcpStream,    // 非同期TCPストリーム
};

use crate::init::{Config, LOG_DEBUG, LOG_INFO, LOG_TRACE};

const MILTER_ACTION_ADD_HEADERS: u32 = 0x0000_0001;
const MILTER_ACTION_REPLACE_HEADERS: u32 = 0x0000_0010;
const SMFIR_ADDHEADER: u8 = 0x68;
const SMFIR_CHGHEADER: u8 = 0x6d;
const SMFIR_REPLYCODE: u8 = 0x79;

static LOCAL_HOSTNAME: OnceLock<String> = OnceLock::new();

/// 実際に返した交渉結果を接続単位で保持する。
#[derive(Clone, Copy)]
pub struct NegotiatedOptions {
    pub actions: u32,
    pub protocol: u32,
}

/// 送信失敗を呼出側まで伝え、同期が崩れた接続で次の応答を送らない。
async fn send_packet(stream: &mut TcpStream, packet: &[u8]) -> io::Result<()> {
    stream.write_all(packet).await.map_err(|error| {
        crate::printdaytimeln!(LOG_INFO, "[response] 応答送信失敗: reason={}", error);
        error
    })
}

pub async fn send_continue(stream: &mut TcpStream) -> io::Result<()> {
    send_packet(stream, &[0, 0, 0, 1, b'c']).await
}

// X-MilterAgentヘッダーへ載せるホスト名は接続ごとに変わらないため、最初の取得結果をプロセス内で再利用する。
// 取得に失敗した場合でもヘッダー生成を止めないよう、安全側で unknown-host を返す。
fn get_local_hostname() -> &'static str {
    LOCAL_HOSTNAME.get_or_init(|| {
        hostname::get()
            .ok()
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "unknown-host".to_string())
    })
}

/// OPTNEGコマンドのデコード・応答送信処理
///
/// # 引数
/// - `stream`: クライアントTCPストリーム（応答送信用）
/// - `payload`: 受信ペイロード（ネゴシエーション情報のバイト列）
///
/// # 説明
/// Milterプロトコルのネゴシエーション（OPTNEG）コマンドを処理し、
/// クライアントとの機能・プロトコル設定を調整してOPTNEG応答を送信する。
/// OPTNEGはMilter接続開始時の最初のコマンドで、双方の対応機能を交換する。
///
/// # 処理フロー
/// 1. ペイロード長の検証（最低12バイト必要）
/// 2. プロトコルバージョン・アクション・フラグの抽出と詳細ログ出力
/// 3. アクションフラグの分解・個別機能の確認と出力
/// 4. プロトコルフラグの分解・省略機能の確認と出力
/// 5. OPTNEG応答バッファの構築（length=13、フレーム全体17バイト）
/// 6. クライアントへの非同期応答送信とエラーハンドリング
///
/// # 技術詳細
/// - ペイロード構成: プロトコルバージョン(4)+アクション(4)+フラグ(4)=12バイト
/// - 応答構成: サイズ(4)+コマンド(1)+バージョン(4)+アクション(4)+フラグ(4)
/// - NO_BODY/NO_HDRSフラグ制御: ヘッダ・ボディをMilterで受信するため除去
///
/// # 重要な制約
/// - 非同期I/O処理のためawait必須（tokio::io::AsyncWriteExt使用）
/// - 交渉不成立・送信失敗時は呼出側が接続を終了する
pub async fn decode_optneg(
    stream: &mut TcpStream,
    payload: &[u8],
) -> io::Result<NegotiatedOptions> {
    // Step 1: ペイロード長の検証（プロトコルバージョン+アクション+フラグで最低12バイト必要）
    if payload.len() >= 12 {
        // Step 2: プロトコルバージョン・アクション・フラグの抽出と詳細ログ出力
        let protocol_ver = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]); // プロトコルバージョン（4バイト）
        let actions = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]); // アクションフラグ（4バイト）
        let protocol_flags = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]); // プロトコルフラグ（4バイト）

        // 受信したOPTNEG情報を詳細に出力
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] SMFIC_OPTNEG: protocol_ver={} actions=0x{:08X} protocol_flags=0x{:08X}",
            protocol_ver,
            actions,
            protocol_flags
        );

        // Step 3: アクションフラグの分解・個別機能の確認と出力
        let action_flags = [
            (MILTER_ACTION_ADD_HEADERS, "ADD_HEADERS"), // ヘッダ追加
            (0x00000002, "CHANGE_BODY"),                // 本文変更
            (0x00000004, "ADD_RECIPIENTS"),             // 宛先追加
            (0x00000008, "DELETE_RECIPIENTS"),          // 宛先削除
            (MILTER_ACTION_REPLACE_HEADERS, "REPLACE_HEADERS"), // ヘッダ置換
            (0x00000020, "QUARANTINE"),                 // 隔離
            (0x00000040, "CHANGE_FROM"),                // エンベロープ送信元変更
            (0x00000080, "ADD_RECIPIENTS_PAR"),
            (0x00000100, "SET_SYMLIST"),
        ];

        // 各アクションフラグが立っていれば出力
        for (flag, name) in &action_flags {
            if actions & flag != 0 {
                crate::printdaytimeln!(LOG_DEBUG, "[parser] Milterアクション: {}", name);
                // アクションフラグごとに出力
            }
        }

        // Step 4: プロトコルフラグの分解・省略機能の確認と出力
        let proto_flags = [
            (0x00000001, "NO_CONNECT"), // CONNECT省略
            (0x00000002, "NO_HELO"),    // HELO省略
            (0x00000004, "NO_ENVFROM"), // ENVFROM省略
            (0x00000008, "NO_ENVRCPT"), // ENVRCPT省略
            (0x00000010, "NO_BODY"),    // BODY省略
            (0x00000020, "NO_HDRS"),    // HDRS省略
            (0x00000040, "NO_EOH"),
            (0x00000080, "NR_HDR"),
            (0x00000100, "NO_UNKNOWN"),
            (0x00000200, "NO_DATA"),
            (0x00000400, "SKIP"),
            (0x00000800, "RCPT_REJ"),
            (0x00001000, "NR_CONN"),
            (0x00002000, "NR_HELO"),
            (0x00004000, "NR_MAIL"),
            (0x00008000, "NR_RCPT"),
            (0x00010000, "NR_DATA"),
            (0x00020000, "NR_UNKN"),
            (0x00040000, "NR_EOH"),
            (0x00080000, "NR_BODY"),
            (0x00100000, "HDR_LEADSPC"),
        ];

        // 各プロトコルフラグが立っていれば出力
        for (flag, name) in &proto_flags {
            if protocol_flags & flag != 0 {
                crate::printdaytimeln!(LOG_DEBUG, "[parser] Milterプロトコル: {}", name);
                // サポートフラグごとに出力
            }
        }

        // Step 5: length=13、フレーム全体17バイト（サイズ4+コマンド1+ペイロード12）
        let mut resp = Vec::with_capacity(17);
        resp.extend_from_slice(&13u32.to_be_bytes()); // 応答サイズ（4バイト）
        resp.push(0x4f); // コマンド: SMFIR_OPTNEG（応答コマンド1バイト）
        resp.extend_from_slice(&protocol_ver.to_be_bytes()); // プロトコルバージョン（4バイト）

        // クライアントから受信したアクションフラグをそのまま応答にセット
        let resp_actions = actions;
        resp.extend_from_slice(&resp_actions.to_be_bytes()); // アクションフラグ（4バイト）

        // NO_BODY(0x10)とNO_HDRS(0x20)を立てないサポートフラグを生成（ヘッダ・ボディもMilterで渡される）
        let resp_protocol_flags = protocol_flags & !(0x10 | 0x20);
        resp.extend_from_slice(&resp_protocol_flags.to_be_bytes()); // サポートフラグ（4バイト）

        // Step 6: クライアントへの非同期応答送信とエラーハンドリング
        send_packet(stream, &resp).await?;
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] SMFIR_OPTNEG応答: version={} actions=0x{:08X} protocol=0x{:08X}",
            protocol_ver,
            actions,
            resp_protocol_flags
        );
        Ok(NegotiatedOptions {
            actions,
            protocol: resp_protocol_flags,
        })
    } else {
        // ペイロード長不足時のエラー出力
        crate::printdaytimeln!(
            LOG_INFO,
            "[parser] OPTNEG交渉不成立: reason=ペイロード長不足 ({} bytes)",
            payload.len()
        );
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short OPTNEG payload",
        ))
    }
}

/// CONNECTコマンドのデコード・応答送信処理
///
/// # 引数
/// - `stream`: クライアントTCPストリーム（応答送信用）
/// - `payload`: 受信ペイロード（接続情報のバイト列）
/// - `peer_addr`: クライアントアドレス（ログ出力用）
///
/// # 説明
/// SMTPプロトコルのCONNECTコマンドで送信された接続情報を処理し、
/// NR_CONNがなければCONTINUE応答(c / 0x63)を返す。
/// CONNECTはSMTP接続の最初に送信者のホスト情報を通知するコマンド。
///
/// # 処理フロー
/// 1. ペイロードをUTF-8文字列に変換して接続情報を抽出
/// 2. 接続情報をログ出力（デバッグ・監査用）
/// 3. CONTINUE応答バッファの構築（4バイトサイズ + 1バイトコマンド）
/// 4. クライアントへの非同期応答送信とエラーハンドリング
///
/// # 技術詳細
/// - CONTINUE応答（0x63）: 次のMilterコマンド待機を指示
/// - String::from_utf8_lossy(): 無効UTF-8バイトは置換文字で安全に変換
/// - 応答サイズは固定1バイト（コマンドのみのため）
///
/// # 重要な制約
/// - 非同期I/O処理のためawait必須（tokio::io::AsyncWriteExt使用）
/// - 送信失敗は呼出側へ伝え、接続処理を終了する
pub async fn decode_connect(
    stream: &mut TcpStream,
    payload: &[u8],
    peer_addr: &str,
    reply_required: bool,
) -> io::Result<()> {
    // Step 1: ペイロードをUTF-8文字列に変換して接続情報を抽出
    let connect_str = String::from_utf8_lossy(payload); // ペイロードをUTF-8文字列化（無効バイト→置換文字）

    // Step 2: 接続情報をログ出力（デバッグ・監査用）
    crate::printdaytimeln!(LOG_DEBUG, "[parser] 接続情報: {}", connect_str); // 接続情報をJSTタイムスタンプ付きで出力

    if reply_required {
        send_continue(stream).await?;
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] 応答送信(connect): CONTINUE (0x63) to {}",
            peer_addr
        );
    }
    Ok(())
}

/// HELOコマンドのデコード・応答送信処理
///
/// # 引数
/// - `stream`: クライアントTCPストリーム（応答送信用）
/// - `payload`: 受信ペイロード（HELOドメイン名のバイト列）
/// - `peer_addr`: クライアントアドレス（ログ出力用）
///
/// # 説明
/// SMTPプロトコルのHELOコマンドで送信されたドメイン名情報を処理し、
/// NR_HELOがなければCONTINUE応答(c / 0x63)を返す。
/// HELOはSMTP接続の初期段階で送信者のドメイン名を通知するコマンド。
///
/// # 処理フロー
/// 1. ペイロードをUTF-8文字列に変換してHELOドメイン名を抽出
/// 2. HELOドメイン名をログ出力（デバッグ・監査用）
/// 3. CONTINUE応答バッファの構築（4バイトサイズ + 1バイトコマンド）
/// 4. クライアントへの非同期応答送信とエラーハンドリング
///
/// # 技術詳細
/// - CONTINUE応答（0x63）: 次のMilterコマンド待機を指示
/// - String::from_utf8_lossy(): 無効UTF-8バイトは置換文字で安全に変換
/// - 応答サイズは固定1バイト（コマンドのみのため）
///
/// # 重要な制約
/// - 非同期I/O処理のためawait必須（tokio::io::AsyncWriteExt使用）
/// - 送信失敗は呼出側へ伝え、接続処理を終了する
pub async fn decode_helo(
    stream: &mut TcpStream,
    payload: &[u8],
    peer_addr: &str,
    reply_required: bool,
) -> io::Result<()> {
    // Step 1: ペイロードをUTF-8文字列に変換してHELOドメイン名を抽出
    let helo_str = String::from_utf8_lossy(payload); // ペイロードをUTF-8文字列化（無効バイト→置換文字）

    // Step 2: HELOドメイン名をログ出力（デバッグ・監査用）
    crate::printdaytimeln!(LOG_DEBUG, "[parser] HELO: {}", helo_str); // HELOドメイン名をJSTタイムスタンプ付きで出力

    if reply_required {
        send_continue(stream).await?;
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] 応答送信(helo): CONTINUE (0x63) to {}",
            peer_addr
        );
    }
    Ok(())
}

/// MACRO(D)のペイロードを分解する。DATA(T)本体と区別し、返信しない。
///
/// # 引数
/// - `payload`: フェーズ1バイトとNUL区切りの名前・値
/// - `macro_fields`: マクロ情報を格納するHashMap（SMTPセッション情報保存用）
///
/// # 説明
/// Milterプロトコルで受信したMACROコマンドのペイロードを解析し、
/// 各フェーズのマクロ名・値を出力し、macro_fieldsに格納する。
/// 先頭バイトでマクロ種別を判定し、拡張マクロ（{name}形式）にも対応。
///
/// # 処理フロー
/// 1. 先頭バイトをフェーズとして分離
/// 2. 残りをNUL区切りの名前・値のペアとして抽出
/// 4. 先頭マクロ名・値の抽出と出力・格納
/// 5. 残りマクロの順次処理（名前・値のペア単位）
///
/// # 技術詳細
/// - MilterMacroEnum: 標準マクロ（i, j, {auth_author}等）とベンダー拡張マクロに対応
/// - 拡張マクロ形式: {name}で囲まれた独自マクロ名の解析
///
/// # 重要な制約
/// - 不完全な名前・値の組はログを残し、呼出側が接続を終了する
/// - 不正な拡張マクロは"Unknown"として処理継続
/// - インデックス範囲外アクセス防止（bounds check実施）
///
/// 【この関数で使う主なクレート】
/// - crate::milter_command::MilterMacro: マクロ種別enum（Postfix/Sendmail互換）
/// - std: バイトスライス分割・文字列変換
pub fn decode_macros(
    payload: &[u8],
    macro_fields: &mut std::collections::HashMap<String, String>,
) -> io::Result<()> {
    use crate::milter_command::MilterMacro;

    let Some((&phase_macro_val, fields)) = payload.split_first() else {
        crate::printdaytimeln!(LOG_INFO, "[parser] MACRO解析失敗: reason=フェーズなし");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing macro phase",
        ));
    };
    if fields.is_empty() {
        return Ok(());
    }
    let Some(fields) = fields.strip_suffix(&[0]) else {
        crate::printdaytimeln!(LOG_INFO, "[parser] MACRO解析失敗: reason=NUL終端なし");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated macros",
        ));
    };
    // 空の値も保持し、次のマクロ名を値と誤認しない。
    let parts: Vec<&[u8]> = fields.split(|b| *b == 0).collect();
    if parts
        .chunks(2)
        .any(|pair| pair.len() != 2 || pair[0].is_empty())
    {
        crate::printdaytimeln!(
            LOG_INFO,
            "[parser] MACRO解析失敗: reason=名前と値の組が不完全"
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid macro pairs",
        ));
    }

    let phase_macro = MilterMacro::from_u8(phase_macro_val); // マクロenumに変換
    let phase_macro_str = phase_macro.as_str().to_string(); // 文字列表現を取得

    // Step 4: 先頭マクロ名・値の抽出と出力
    if parts.len() > 1 {
        let macro_name_bytes = parts[0];
        let macro_val_bytes = parts[1]; // 先頭マクロ値

        // 拡張マクロ（{name}形式）と標準マクロの判定・解析
        let macro_name = if let Some(&b'{') = macro_name_bytes.first() {
            // {name}形式の拡張マクロの場合
            if let Some(close_idx) = macro_name_bytes[1..].iter().position(|&b| b == b'}') {
                let name = String::from_utf8_lossy(&macro_name_bytes[1..1 + close_idx]);
                format!("{}({})", MilterMacro::Vender.as_str(), name) // ベンダー拡張として処理
            } else {
                format!("{}(Unknown)", MilterMacro::Vender.as_str()) // 不正な拡張マクロ
            }
        } else {
            // 標準マクロの場合（1バイトマクロ名）
            macro_name_bytes
                .first()
                .map(|&b| MilterMacro::from_u8(b).as_str().to_string())
                .unwrap_or(MilterMacro::Unknown(0).as_str().to_string())
        };

        let macro_val = String::from_utf8_lossy(macro_val_bytes).to_string(); // マクロ値をUTF-8変換
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] マクロ[{}][{}]={}",
            phase_macro_str,
            macro_name,
            macro_val
        );
        // 先頭マクロ情報をHashMapに格納（フィルタリング処理で使用）
        macro_fields.insert(macro_name.clone(), macro_val.clone());
    }

    // Step 5: 残りマクロの順次処理（名前・値のペア単位で2つずつ処理）
    let mut idx = 2; // インデックス初期化（先頭マクロをスキップ）
    while idx + 1 < parts.len() {
        let macro_name_bytes = parts[idx]; // マクロ名バイト列
        let macro_val_bytes = parts[idx + 1]; // マクロ値バイト列

        // 拡張マクロ（{name}形式）と標準マクロの判定・解析
        let macro_name = if let Some(&b'{') = macro_name_bytes.first() {
            // {name}形式の拡張マクロの場合
            if let Some(close_idx) = macro_name_bytes[1..].iter().position(|&b| b == b'}') {
                let name = String::from_utf8_lossy(&macro_name_bytes[1..1 + close_idx]);
                format!("{}({})", MilterMacro::Vender.as_str(), name) // ベンダー拡張として処理
            } else {
                format!("{}(Unknown)", MilterMacro::Vender.as_str()) // 不正な拡張マクロ
            }
        } else {
            // 標準マクロの場合（1バイトマクロ名）
            macro_name_bytes
                .first()
                .map(|&b| MilterMacro::from_u8(b).as_str().to_string())
                .unwrap_or(MilterMacro::Unknown(0).as_str().to_string())
        };

        let macro_val = String::from_utf8_lossy(macro_val_bytes).to_string(); // マクロ値をUTF-8変換
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[parser] マクロ[{}][{}]={}",
            phase_macro_str,
            macro_name,
            macro_val
        );
        // 残りマクロ情報をHashMapに格納（フィルタリング処理で使用）
        macro_fields.insert(macro_name.clone(), macro_val.clone());
        idx += 2; // 次のマクロペア（名前・値）へ移動
    }
    Ok(())
}

/// HEADERコマンドのデコード・格納処理
///
/// # 引数
/// - `payload`: HEADERコマンドのペイロード（ヘッダ名+NUL+ヘッダ値のバイト列）
/// - `header_fields`: ヘッダ情報を格納するHashMap（同一ヘッダ名で複数値対応）
///
/// # 説明
/// Milterプロトコルで受信したヘッダペイロードをNUL区切りで分割し、
/// ヘッダ名とヘッダ値を抽出してHashMapに格納する。
/// 同一ヘッダ名（Receivedなど）の複数値にも対応。
///
/// # 処理フロー
/// 1. ペイロードをUTF-8文字列に変換
/// 2. NULバイトを可視化してデバッグ出力
/// 3. NUL区切りでヘッダ名とヘッダ値に分割
/// 4. 前後の空白・末尾NULを除去して正規化
/// 5. HashMapに格納（同一キーは配列で複数値保持）
pub fn decode_header(
    payload: &[u8],
    header_fields: &mut std::collections::HashMap<String, Vec<String>>,
) {
    // Step 1: ペイロードをUTF-8文字列に変換
    let header_str = String::from_utf8_lossy(payload); // ペイロードをUTF-8文字列化

    // Step 2: NULバイトを可視化してデバッグ出力
    let header_str_visible = header_str.replace('\0', "<NUL>"); // NULバイトを可視化（デバッグ用）
    crate::printdaytimeln!(LOG_TRACE, "[parser] ヘッダ内容: {}", header_str_visible); // ヘッダ内容をログ出力

    // Step 3: NUL区切りでヘッダ名とヘッダ値に分割（最大2つに分割）
    let mut parts = header_str.splitn(2, '\0'); // NUL区切りでヘッダ名と値に分割

    // Step 4: ヘッダ名を抽出・正規化
    let key = parts
        .next()
        .unwrap_or("")
        .trim() // 前後の空白を除去
        .trim_end_matches('\0') // 末尾のNULバイトを除去
        .to_string(); // String型に変換

    // Step 5: ヘッダ値を抽出・正規化
    let val = parts
        .next()
        .unwrap_or("")
        .trim() // 前後の空白を除去
        .trim_end_matches('\0') // 末尾のNULバイトを除去
        .to_string(); // String型に変換

    // Step 6: HashMapに格納（同一ヘッダ名は配列で複数値保持）
    header_fields.entry(key).or_default().push(val); // ヘッダ名ごとに値を配列で追加
}

/// BODYコマンドのデコード・格納処理
///
/// # 引数
/// - `payload`: BODYコマンドのペイロード（メール本文の一部分のバイト列）
/// - `body_field`: メール本文を蓄積するためのバイト列（可変参照）
///
/// # 説明
/// Milterプロトコルで受信したBODYコマンドのペイロード（メール本文の断片）を
/// 生バイトのまま既存のbody_fieldに追記して蓄積する。
/// 複数回のBODYコマンドで送信される本文を順次結合し、完全な本文を構築する。
///
/// # 処理フロー
/// 1. ペイロードをそのまま保持する
/// 2. 生バイト列を既存のbody_fieldに追記
///
/// # 注意点
/// - 文字コード変換やデコード処理は行わない（生データのまま蓄積）
/// - BODYコマンドは複数回送信される可能性があるため追記処理を採用
/// - BODYEOB時点で完全なメール本文がbody_fieldに格納される
pub fn decode_body(payload: &[u8], body_field: &mut Vec<u8>) {
    // 本文は8bitや各種文字コードを含み得るため、ここでUTF-8化せず受信バイト列をそのまま保持する。
    body_field.extend_from_slice(payload); // 複数BODYコマンドの断片を順番どおりに連結
}

/// Milter応答送信処理
///
/// # 引数
/// - `stream`: クライアントTCPストリーム
/// - `peer_addr`: クライアントアドレス
///
/// # 説明
/// BODYEOBの最終応答を一度だけ送信する。途中イベントはsend_continue()を使う。
pub async fn send_milter_response(
    stream: &mut TcpStream,
    peer_addr: &str,
    config: &Config,
    subject: Option<&str>,
    negotiated_actions: u32,
    filter_result: Option<(String, String)>,
) -> io::Result<()> {
    let can_add_header = negotiated_actions & MILTER_ACTION_ADD_HEADERS != 0;
    let can_replace_header = negotiated_actions & MILTER_ACTION_REPLACE_HEADERS != 0;

    // actionに応じてレスポンスコマンドを決定
    let (resp_cmd, resp_size) = match &filter_result {
        Some((action, _)) if action == "NONE" => (0x61u8, 1u32), // NONE応答（0x61）
        Some((action, _)) if action == "ACCEPT" => (0x61u8, 1u32), // ACCEPT応答（0x61）
        Some((action, logname)) if action == "WARN" => {
            send_subject_prefix_if_needed(
                stream,
                peer_addr,
                config,
                action,
                subject,
                can_replace_header,
            )
            .await?;
            send_warn_header_if_supported(stream, peer_addr, logname, can_add_header).await?;
            (0x61u8, 1u32) // ACCEPT応答 (0x61)
        }
        Some((action, logname)) if action == "REJECT" => {
            send_subject_prefix_if_needed(
                stream,
                peer_addr,
                config,
                action,
                subject,
                can_replace_header,
            )
            .await?;
            // REPLYCODE自体が最終応答なので、後続のrは送信しない。
            return send_reject_reply(stream, peer_addr, logname).await;
        }
        Some((action, _)) if action == "DROP" => {
            // DISCARD応答（0x64）
            /*
                        // DISCARD応答の場合でもREPLYCODEコマンド(0x79)を送信
                        let reply_packet = build_response_packet(
                            0x79u8, // REPLYCODEコマンド
                            &format!("250 but, Dropped: '{}' by MilterAgent", logname),
                        );
                        if let Err(e) = stream.write_all(&reply_packet).await {
                            crate::printdaytimeln!(LOG_DEBUG, "[response] REPLYCODE送信エラー: {}: {}", peer_addr, e);
                        }
            */
            (0x64u8, 1u32) // DISCARD応答 (0x64)
        }
        _ => {
            crate::printdaytimeln!(LOG_INFO, "[response] 最終応答不能: reason=不正な判定結果");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid filter result",
            ));
        }
    };

    let mut resp = Vec::with_capacity(5); // 応答バッファ（5バイト: サイズ4+コマンド1）
    resp.extend_from_slice(&resp_size.to_be_bytes()); // サイズ（4バイト）
    resp.push(resp_cmd); // コマンド（1バイト）
    // クライアントに応答を送信（非同期）
    send_packet(stream, &resp).await?;
    if let Some((action, logname)) = filter_result.as_ref() {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] 応答送信: (0x{:02X}) to {} | action={} logname={}",
            resp_cmd,
            peer_addr,
            action,
            logname
        );
    } else {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] 応答送信: (0x{:02X}) to {} | action=none",
            resp_cmd,
            peer_addr
        );
    }
    Ok(())
}

// WARN/REJECTごとの設定と実際の判定結果を付き合わせ、今回使うべきプレフィックスだけを返す。
// 対象外の判定結果や無効モードではNoneを返し、上位は既存レスポンスだけを継続する。
fn select_subject_prefix<'a>(config: &'a Config, action: &str) -> Option<&'a str> {
    match (config.add_subject_prefix, action) {
        (1 | 3, "WARN") if !config.warn_subject_prefix.is_empty() => {
            Some(config.warn_subject_prefix.as_str())
        }
        (2 | 3, "REJECT") if !config.reject_subject_prefix.is_empty() => {
            Some(config.reject_subject_prefix.as_str())
        }
        _ => None,
    }
}

// Subject変更は運用上の補助機能なので、交渉未対応・Subject欠落・二重付与のいずれでも安全側に倒して送信しない。
// 送信しなかった理由をログに残し、WARN/REJECTの元の応答動作はそのまま継続させる。
async fn send_subject_prefix_if_needed(
    stream: &mut TcpStream,
    peer_addr: &str,
    config: &Config,
    action: &str,
    subject: Option<&str>,
    can_replace_header: bool,
) -> io::Result<()> {
    let Some(prefix) = select_subject_prefix(config, action) else {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] CHGHEADER送信なし: action={} はAdd_Subject_Prefix対象外",
            action
        );
        return Ok(());
    };

    if !can_replace_header {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] CHGHEADER送信なし: REPLACE_HEADERS未交渉のため action={} を既存動作で継続",
            action
        );
        return Ok(());
    }

    let Some(subject) = subject
        .and_then(normalize_subject_header_value)
        .filter(|value| !value.is_empty())
    else {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] CHGHEADER送信なし: Subject未取得のため action={} を既存動作で継続",
            action
        );
        return Ok(());
    };

    if subject.starts_with(prefix) {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] CHGHEADER送信なし: action={} Subjectに同一プレフィックスが既に付与済み",
            action
        );
        return Ok(());
    }

    // CHGHEADERで渡す値はヘッダ名のコロン直後にそのまま連結されるため、
    // 表示上もRFC上も自然な `Subject: ...` にするため先頭の空白を明示的に付ける。
    let rewritten_subject = format!(" {prefix}{subject}");
    let reply_packet = build_change_header_packet("Subject", 1, &rewritten_subject);
    send_packet(stream, &reply_packet).await?;
    crate::printdaytimeln!(
        LOG_DEBUG,
        "[response] CHGHEADER送信: Subject先頭へプレフィックス付与 action={} to {}",
        action,
        peer_addr
    );
    Ok(())
}

// CHGHEADERへ渡す値は1行ヘッダー前提なので、折り返し改行や制御文字を残すと後続ヘッダー境界を壊し得る。
// ここでは生Subjectの見た目を大きく変えない範囲で、改行系を空白へ畳み込み、NULを含む非表示制御文字を除去する。
fn normalize_subject_header_value(subject: &str) -> Option<String> {
    let mut normalized = String::with_capacity(subject.len());
    let mut previous_was_space = false;

    for ch in subject.chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => Some(' '),
            '\0' => None,
            _ if ch.is_control() => None,
            _ => Some(ch),
        };

        let Some(ch) = mapped else {
            continue;
        };

        if ch == ' ' {
            if previous_was_space {
                continue;
            }
            previous_was_space = true;
            normalized.push(ch);
            continue;
        }

        previous_was_space = false;
        normalized.push(ch);
    }

    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

// WARN時のX-MilterAgentヘッダーは既存運用の可視性に関わるため維持する。
// ADD_HEADERS未交渉時だけはMTAに従って送信を諦め、理由をログに残す。
async fn send_warn_header_if_supported(
    stream: &mut TcpStream,
    peer_addr: &str,
    logname: &str,
    can_add_header: bool,
) -> io::Result<()> {
    if !can_add_header {
        crate::printdaytimeln!(
            LOG_DEBUG,
            "[response] ADDHEADER送信なし: ADD_HEADERS未交渉のためWARNヘッダー追加をスキップ"
        );
        return Ok(());
    }

    let local_hostname = get_local_hostname();
    let reply_packet = build_response_packet(
        SMFIR_ADDHEADER,
        &format!("X-MilterAgent\0 Warning: '{logname}' by MilterAgent on {local_hostname}"),
    );
    send_packet(stream, &reply_packet).await?;
    crate::printdaytimeln!(LOG_DEBUG, "[response] ADDHEADER送信 to {}", peer_addr);
    Ok(())
}

// REJECT時の応答コード変更は既存動作を維持する。
// Subject変更が送信された場合も、このyだけで最終応答を完了する。
async fn send_reject_reply(
    stream: &mut TcpStream,
    peer_addr: &str,
    logname: &str,
) -> io::Result<()> {
    let reply_packet = build_response_packet(
        SMFIR_REPLYCODE,
        &format!("550 5.7.1 Rejected: '{logname}' by MilterAgent"),
    );
    send_packet(stream, &reply_packet).await?;
    crate::printdaytimeln!(LOG_DEBUG, "[response] REPLYCODE送信 to {}", peer_addr);
    Ok(())
}

fn build_response_packet(response_code: u8, response_message: &str) -> Vec<u8> {
    // 応答内容（null終端）
    let payload = format!("{response_message}\0");
    let bytes = payload.as_bytes();

    let mut packet = Vec::with_capacity(4 + 1 + bytes.len());
    packet.extend(&(bytes.len() as u32 + 1).to_be_bytes()); // サイズ
    packet.push(response_code); // コマンド（1バイト）
    packet.extend(bytes); // メッセージ内容
    packet
}

fn build_change_header_packet(header_name: &str, header_index: u32, header_value: &str) -> Vec<u8> {
    // CHGHEADERは index(4バイト) + header_name + NUL + header_value + NUL の並びで送る。
    // Subjectは通常1件だけを想定し、複数存在しても安全側で先頭要素(index=1)だけを置き換える。
    let header_name_bytes = header_name.as_bytes();
    let header_value_bytes = header_value.as_bytes();
    let payload_len = 4 + header_name_bytes.len() + 1 + header_value_bytes.len() + 1;

    let mut packet = Vec::with_capacity(4 + 1 + payload_len);
    packet.extend(&((payload_len as u32) + 1).to_be_bytes()); // サイズ
    packet.push(SMFIR_CHGHEADER); // コマンド（1バイト）
    packet.extend(&header_index.to_be_bytes()); // 1始まりのヘッダインデックス
    packet.extend(header_name_bytes);
    packet.push(0);
    packet.extend(header_value_bytes);
    packet.push(0);
    packet
}
