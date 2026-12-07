// =========================
// parse.rs
// MilterAgent メールパース処理モジュール
//
// 【このファイルで使う主なクレート】
// - mail_parser: MIMEメール構造解析・ヘッダ抽出・エンコーディング処理（Message, MessageParser, MimeHeaders等）
// - std: 標準ライブラリ（コレクション、I/O、文字列操作など）
// - crate::printdaytimeln!: JSTタイムスタンプ付きログ出力マクロ
//
// 【役割】
// - BODYEOB時のヘッダ＋ボディ合体処理
// - mail-parserによるMIME構造パース（マルチパート対応）
// - From/To/Subject/Content-Type/エンコーディング等のメタ情報抽出・出力
// - テキストパート（text/plain, text/html）の本文抽出・出力
// - 非テキストパート（添付ファイル等）の属性情報抽出・出力
// - NULバイト混入の可視化・除去処理
// - フィルター処理用の正規化されたデータ構造への変換
// =========================

use mail_parser::{MessageParser, MimeHeaders}; // メールパース・MIMEヘッダアクセス用
use std::collections::HashMap;

use crate::init::{LOG_DEBUG, LOG_INFO, LOG_TRACE};

/// 未検査の理由を分類結果と区別し、呼出側が明示的にACCEPTできるようにする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninspectedReason {
    OutsideTarget,
    ParseFailure,
}

/// 不可視文字と制御文字を包括的に除去する関数
///
/// # 引数
/// - `s`: 処理対象の文字列
///
/// # 戻り値
/// - String: 不可視文字と制御文字を除去した文字列
///
/// # 説明
/// - C0/C1制御文字（改行・タブ・スペース以外）
/// - ゼロ幅文字（\u200B-\u200F）、BOM（\uFEFF）
/// - BiDi制御文字（\u202A-\u202E）
/// - 結合記号（\u0300-\u036F）
/// - 不可視スペース類（\u2000-\u200A, \u00A0, \u202F）
/// - 異字体セレクタ（\uFE00-\uFE0F）
/// - その他の不可視文字（\u00AD, \u034F, \u180E等）を除去
pub fn remove_invisible_and_bidi_chars(s: &str) -> String {
    s.chars().filter(|&c| !is_invisible_or_bidi(c)).collect()
}

/// 文字が不可視文字またはBiDi制御文字かを判定する関数
///
/// # 引数
/// - `c`: 判定対象の文字
///
/// # 戻り値
/// - bool: 除去対象ならtrue
pub fn is_invisible_or_bidi(c: char) -> bool {
    let code = c as u32;

    // 制御文字（改行・タブ・スペースは除く）
    if c.is_control() && !matches!(c, '\n' | '\r' | '\t' | ' ') {
        return true;
    }

    // 包括的な不可視文字・制御文字の除去
    code == 0xFEFF || // BOM
    (0x0000..=0x001F).contains(&code) || // C0 controls
    code == 0x007F || // DEL
    (0x200B..=0x200F).contains(&code) || // ZWSP, ZWNJ, ZWJ, LRM, RLM
    (0x202A..=0x202E).contains(&code) || // Bidi controls
    (0x2060..=0x206F).contains(&code) || // Word Joiner etc.
    (0x0300..=0x036F).contains(&code) || // Combining diacritics
    (0x2000..=0x200A).contains(&code) || // Invisible spaces
    code == 0x202F || // Narrow NBSP
    code == 0x00A0 || // NBSP
    (0xFE00..=0xFE0F).contains(&code) || // Variation Selectors
    code == 0x180E || // Mongolian Vowel Separator
    code == 0x00AD || // Soft hyphen
    code == 0x034F // Combining grapheme joiner
}

/// FromとSubjectで共通の方向制御文字（埋め込み・上書き・分離）を検出する。
fn contains_bidi_controls(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
}

/// パース済みメール情報の構造体
#[derive(Debug, Clone)]
pub struct ParsedMail {
    pub ai_input: Option<String>,
    pub decode_remote_host: String,
    pub decode_remote_ip: String,
    pub decode_from: String,
    /// デコード後・不可視文字除去前のFromに、方向制御文字が含まれるか。
    pub from_has_bidi: bool,
    pub decode_to: String,
    pub decode_subject: String,
    /// デコード後・不可視文字除去前のSubjectに、方向制御文字が含まれるか。
    pub subject_has_bidi: bool,
    pub decode_text: String,
    pub decode_html: String,
    pub header_fields: HashMap<String, String>,
    pub macro_fields: HashMap<String, String>,
}

impl ParsedMail {
    /// フィルター処理用のHashMapに変換（効率的な一括変換）
    ///
    /// # 戻り値
    /// - HashMap<String, String>: フィルター処理で使用するキー・バリューペア
    ///
    /// # 説明
    /// - デコード済み情報（decode_from, decode_to等）を格納
    /// - 生ヘッダー情報（header_fields）をマージ
    /// - 重複するキーがあれば生ヘッダー情報が優先される（内部予約キーfrom_has_bidi、subject_has_bidiを除く）
    pub fn into_hash_map(self) -> HashMap<String, String> {
        let mut map = HashMap::new();

        // デコード済み情報を格納
        map.insert("decode_remote_host".to_string(), self.decode_remote_host);
        map.insert("decode_remote_ip".to_string(), self.decode_remote_ip);
        map.insert("decode_from".to_string(), self.decode_from);
        map.insert("decode_to".to_string(), self.decode_to);
        map.insert("decode_subject".to_string(), self.decode_subject);
        map.insert("decode_text".to_string(), self.decode_text);
        map.insert("decode_html".to_string(), self.decode_html);

        // マクロ情報をマージ
        map.extend(self.macro_fields);
        // 生ヘッダー情報をマージ（既存のキーがあれば上書き）
        map.extend(self.header_fields);

        // 送信者が同名ヘッダーを追加しても、内部の判定結果を偽装できないよう最後に設定する。
        map.insert("from_has_bidi".to_string(), self.from_has_bidi.to_string());
        map.insert(
            "subject_has_bidi".to_string(),
            self.subject_has_bidi.to_string(),
        );

        map
    }
}

/// BODYEOB時にヘッダ＋ボディを合体してメール全体をパース・出力する関数
///
/// # 引数
/// - `header_fields`: Milterで受信したヘッダ情報（HashMap<String, Vec<String>>）
/// - `body_field`: Milterで受信したボディ情報（文字列）
/// - `macro_fields`: Milterで受信したマクロ情報（HashMap<String, String>）
///
/// # 戻り値
/// - Ok(ParsedMail): パース成功時の構造化データ
/// - Err(UninspectedReason): 検査対象外または解析結果なし
///
/// # 説明
/// 1. ヘッダ＋ボディを合体してメール全体の生データを構築
/// 2. mail-parserでMIME構造をパース
/// 3. From/To/Subject/Content-Type/エンコーディング等の情報を出力（デバッグ用）
/// 4. パートごとのテキスト/非テキスト判定・出力（デバッグ用）
/// 5. 添付ファイル名抽出・属性出力（デバッグ用）
/// 6. NULバイト混入の可視化・除去
/// 7. 構造化されたパース結果を返却
pub fn parse_mail(
    header_fields: &HashMap<String, Vec<String>>,
    body_field: &[u8],
    macro_fields: &HashMap<String, String>,
    remote_ip_target: u8, // 0=外部のみ(ループバック拒否), 1=内部のみ(ループバックのみ許可), 2=全て許可
) -> Result<ParsedMail, UninspectedReason> {
    parse_mail_with_ai(
        header_fields,
        body_field,
        macro_fields,
        remote_ip_target,
        None,
    )
}

pub fn parse_mail_with_ai(
    header_fields: &HashMap<String, Vec<String>>,
    body_field: &[u8],
    macro_fields: &HashMap<String, String>,
    remote_ip_target: u8,
    ai_max_bytes: Option<usize>,
) -> Result<ParsedMail, UninspectedReason> {
    // ヘッダはASCII主体だが本文は8bitのまま来るため、メール全体は最後まで生バイトで組み立てる。
    let mut mail_bytes = Vec::new(); // メール全体のバイト列構築用バッファ

    // Milterで受信した各ヘッダを「ヘッダ名: 値」形式でメール文字列に追加
    for (k, vlist) in header_fields {
        // 同一ヘッダ名で複数値がある場合（Received等）も全て処理
        for v in vlist {
            mail_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes()); // RFC準拠のCRLF改行
        }
    }

    mail_bytes.extend_from_slice(b"\r\n"); // ヘッダ部とボディ部の区切り空行（RFC必須）
    mail_bytes.extend_from_slice(body_field); // 本文は受信したバイト列をそのまま追加

    // NULバイト（\0）を可視化文字に置換してデバッグ出力用に整形
    let mail_string_visible = String::from_utf8_lossy(&mail_bytes).replace('\0', "<NUL>");
    crate::printdaytimeln!(LOG_DEBUG, "[parser] --- BODYEOB時のメール全体 ---");
    crate::printdaytimeln!(LOG_DEBUG, "{}", mail_string_visible); // 生メールデータの可視化出力
    crate::printdaytimeln!(
        LOG_DEBUG,
        "[parser] --- BODYEOB時のメール全体、ここまで ---"
    );

    parse_mail_bytes_with_ai(
        &mail_bytes,
        header_fields,
        macro_fields,
        remote_ip_target,
        ai_max_bytes,
    )
}

// 組み立て・正規化は変えず、パーサーが結果を返さない経路も単独で検証する。
#[cfg(test)]
fn parse_mail_bytes(
    mail_bytes: &[u8],
    header_fields: &HashMap<String, Vec<String>>,
    macro_fields: &HashMap<String, String>,
    remote_ip_target: u8,
) -> Result<ParsedMail, UninspectedReason> {
    parse_mail_bytes_with_ai(
        mail_bytes,
        header_fields,
        macro_fields,
        remote_ip_target,
        None,
    )
}

fn parse_mail_bytes_with_ai(
    mail_bytes: &[u8],
    header_fields: &HashMap<String, Vec<String>>,
    macro_fields: &HashMap<String, String>,
    remote_ip_target: u8,
    ai_max_bytes: Option<usize>,
) -> Result<ParsedMail, UninspectedReason> {
    // mail-parserでメール全体をパース（バイト配列として処理）
    let parser = MessageParser::default(); // パーサーインスタンス生成（デフォルト設定）
    if let Some(msg) = parser.parse(mail_bytes) {
        // === パース成功時の処理開始 ===

        // === マクロ情報から接続情報を抽出 ===
        let (remote_host, remote_ip) = if let Some(macro_space) = macro_fields.get("MACRO_Space") {
            // "unknown [81.30.107.177]" のような形式から情報を抽出
            let mut host = "unknown".to_string();
            let mut ip = "unknown".to_string();

            // IPアドレス部分を抽出 "[xxx.xxx.xxx.xxx]" 形式
            if let Some(start) = macro_space.find('[')
                && let Some(end) = macro_space.find(']')
            {
                ip = macro_space[start + 1..end].to_string();
            }

            // ホスト名部分を抽出（IP部分より前）
            if let Some(bracket_pos) = macro_space.find('[') {
                host = macro_space[..bracket_pos].trim().to_string();
            }

            (host, ip)
        } else {
            ("unknown".to_string(), "unknown".to_string())
        };

        // 対象外でも接続は切断せず、呼出側が未検査ACCEPTを一度返す。
        let is_loopback =
            remote_ip == "127.0.0.1" || remote_ip == "::1" || remote_ip.starts_with("::ffff:127.");
        match remote_ip_target {
            0 => {
                if is_loopback {
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_host: {} (Loopback)",
                        remote_host
                    );
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_ip: {} (Loopback)",
                        remote_ip
                    );
                    return Err(UninspectedReason::OutsideTarget);
                }
            }
            1 => {
                if !is_loopback {
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_host: {} (Not Loopback)",
                        remote_host
                    );
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_ip: {} (Not Loopback)",
                        remote_ip
                    );
                    return Err(UninspectedReason::OutsideTarget);
                }
            }
            2 => {
                // 何もしない（全て許可）
            }
            _ => {
                // 未知の値は安全のため0相当として扱う
                if is_loopback {
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_host: {} (Loopback)",
                        remote_host
                    );
                    crate::printdaytimeln!(
                        LOG_TRACE,
                        "[parser] remote_ip: {} (Loopback)",
                        remote_ip
                    );
                    return Err(UninspectedReason::OutsideTarget);
                }
            }
        }

        // 基本情報の出力1
        let ai_input = ai_max_bytes.and_then(|limit| {
            match crate::ai_input::build_mail_input(&msg, header_fields, limit) {
                Ok(input) => Some(input),
                Err(error) => {
                    crate::printdaytimeln!(LOG_INFO, "[ai] input failed reason={}", error);
                    None
                }
            }
        });
        crate::printdaytimeln!(LOG_INFO, "[parser] remote_host: {}", remote_host);
        crate::printdaytimeln!(LOG_INFO, "[parser] remote_ip: {}", remote_ip);

        // === 差出人（From）情報の抽出・整形 ===
        let from = msg
            .from()
            .map(|addrs| {
                addrs
                    .iter()
                    .map(|addr| {
                        let name = addr.name().unwrap_or(""); // 差出人名（表示名）
                        let address = addr.address().unwrap_or(""); // メールアドレス
                        if !name.is_empty() {
                            format!("{name} <{address}>") // 名前付きフォーマット
                        } else {
                            address.to_string() // アドレスのみ
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ") // 複数アドレスをカンマ区切りで連結
            })
            .unwrap_or_else(|| "(なし)".to_string()); // From無し時のデフォルト値

        // MIMEデコード済みの値で検出し、既存の正規化で証拠が消える前に記録する。
        let from_has_bidi = contains_bidi_controls(&from);
        if from_has_bidi {
            crate::printdaytimeln!(
                LOG_TRACE,
                "[parser] from_has_bidi=true reason=directional control in decoded From"
            );
        }

        // From文字列から不可視文字とBiDi制御文字を除去
        let from = remove_invisible_and_bidi_chars(&from);

        // === 宛先（To）情報の抽出・整形 ===
        let to = msg
            .to()
            .map(|addrs| {
                addrs
                    .iter()
                    .map(|addr| {
                        let name = addr.name().unwrap_or(""); // 宛先名（表示名）
                        let address = addr.address().unwrap_or(""); // 宛先メールアドレス
                        if !name.is_empty() {
                            format!("{name} <{address}>") // 名前付きフォーマット
                        } else {
                            address.to_string() // アドレスのみ
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ") // 複数アドレスをカンマ区切りで連結
            })
            .unwrap_or_else(|| "(なし)".to_string()); // To無し時のデフォルト値

        // === 件名（Subject）情報の抽出 ===
        let subject = msg.subject().unwrap_or("(なし)"); // 件名無し時のデフォルト値

        // Fromと同じ検出範囲で、MIMEデコード後・制御文字除去前の状態を記録する。
        let subject_has_bidi = contains_bidi_controls(subject);
        if subject_has_bidi {
            crate::printdaytimeln!(
                LOG_TRACE,
                "[parser] subject_has_bidi=true reason=directional control in decoded Subject"
            );
        }

        // To文字列から不可視文字とBiDi制御文字を除去して、Fromと同じ正規化規則にそろえる
        let to = remove_invisible_and_bidi_chars(&to);

        // Subject文字列から不可視文字とBiDi制御文字を除去
        let subject = remove_invisible_and_bidi_chars(subject);

        // 基本情報の出力2
        crate::printdaytimeln!(LOG_INFO, "[parser] from: {}", from); // From出力
        crate::printdaytimeln!(LOG_INFO, "[parser] to: {}", to); // To出力
        crate::printdaytimeln!(LOG_INFO, "[parser] subject: {}", subject); // 件名出力

        // === Content-Type（MIMEタイプ）情報の抽出・出力 ===
        if let Some(ct) = msg
            .headers()
            .iter()
            .find(|h| h.name().eq_ignore_ascii_case("Content-Type")) // 大文字小文字無視でヘッダ検索
            .map(|h| h.value())
        {
            crate::printdaytimeln!(LOG_TRACE, "[parser] content-type: {:?}", ct);
            // MIMEタイプ出力
        }

        // === Content-Transfer-Encoding（エンコーディング方式）情報の抽出・出力 ===
        if let Some(enc) = msg
            .headers()
            .iter()
            .find(|h| h.name().eq_ignore_ascii_case("Content-Transfer-Encoding")) // 大文字小文字無視でヘッダ検索
            .map(|h| h.value())
        {
            crate::printdaytimeln!(LOG_TRACE, "[parser] encoding: {:?}", enc); // エンコーディング出力
        }

        // === メール構造（マルチパート/シングルパート）の判定・出力 ===
        if msg.parts.len() > 1 {
            crate::printdaytimeln!(LOG_TRACE, "[parser] このメールはマルチパートです");
        // 複数パート
        } else {
            crate::printdaytimeln!(LOG_TRACE, "[parser] このメールはシングルパートです");
            // 単一パート
        }

        // === パート分類処理（テキスト/非テキスト判定） ===
        let mut text_count = 0; // テキストパート数のカウンタ
        let mut non_text_count = 0; // 非テキストパート数のカウンタ
        let mut text_indices = Vec::new(); // テキストパートのインデックス格納配列

        // 各パートを走査し、テキスト/非テキストを分類
        for (i, part) in msg.parts.iter().enumerate() {
            if part.is_text() {
                // multipart/*は親パートなので除外（実際のテキストではない）
                let is_multipart = part
                    .content_type()
                    .is_some_and(|ct| ct.c_type.eq_ignore_ascii_case("multipart"));
                if !is_multipart {
                    text_count += 1; // テキストパート数カウント
                    text_indices.push(i); // テキストパートのインデックス記録
                }
            } else {
                non_text_count += 1; // 非テキストパート数カウント
            }
        }

        // パート分類結果の出力
        crate::printdaytimeln!(LOG_TRACE, "[parser] テキストパート数: {}", text_count); // テキストパート数出力
        crate::printdaytimeln!(LOG_TRACE, "[parser] 非テキストパート数: {}", non_text_count); // 非テキストパート数出力

        // === テキストパート本文の抽出・出力処理 ===
        let mut all_text = String::new(); // 全テキストパート連結用バッファ
        let mut all_html = String::new(); // 全HTMLパート連結用バッファ

        // テキストパート本文を出力
        for (idx, _) in text_indices.iter().enumerate() {
            let part = &msg.parts[text_indices[idx]]; // 対象テキストパートの取得

            // パートのサブタイプ（text/plain, text/htmlなど）を取得
            let subtype = part
                .content_type()
                .and_then(|ct| ct.c_subtype.as_deref().map(|s| s.to_ascii_lowercase()));

            if let Some(subtype) = subtype {
                // plainまたはhtmlのテキストパートのみ処理
                if subtype == "plain" || subtype == "html" {
                    let text = msg.body_text(idx); // プレーンテキスト本文取得
                    let html = msg.body_html(idx); // HTML本文取得

                    // プレーンテキスト本文があれば出力
                    if let Some(body) = text {
                        crate::printdaytimeln!(
                            LOG_TRACE,
                            "[parser] TEXT本文({}): {}",
                            idx + 1,
                            body
                        ); // テキスト本文出力
                        let sanitized_body = remove_invisible_and_bidi_chars(&body); // フィルター用本文から不可視文字とBiDi制御文字を除去
                        all_text.push_str(&sanitized_body); // 正規化済み本文を連結用バッファに追加
                        all_text.push('\n'); // パート間の区切り改行
                    }

                    // HTML本文があれば出力
                    if let Some(html_body) = html {
                        crate::printdaytimeln!(
                            LOG_TRACE,
                            "[parser] HTML本文({}): {}",
                            idx + 1,
                            html_body
                        ); // HTML本文出力
                        let sanitized_html_body = remove_invisible_and_bidi_chars(&html_body); // フィルター用HTML本文から不可視文字とBiDi制御文字を除去
                        all_html.push_str(&sanitized_html_body); // 正規化済みHTML本文を連結用バッファに追加
                        all_html.push('\n'); // パート間の区切り改行
                    }
                }
            }
        }

        // === 非テキストパート（添付ファイル等）の情報抽出・出力処理 ===
        let mut non_text_idx = 0; // 非テキストパートの出力用インデックス

        // 非テキストパート情報を出力
        for part in msg.parts.iter() {
            if !part.is_text() {
                // Content-Type取得（MIMEタイプ情報）
                let ct = part
                    .headers
                    .iter()
                    .find(|h| h.name().eq_ignore_ascii_case("content-type"))
                    .map(|h| format!("{:?}", h.value()))
                    .unwrap_or("(不明)".to_string());

                // エンコーディング取得（Base64, quoted-printable等）
                let encoding_str = format!("{:?}", part.encoding);

                // ファイル名取得（Content-Disposition優先、なければContent-Typeのname属性）
                let fname = part
                    .content_disposition()
                    .and_then(|cd| {
                        cd.attributes()
                            .unwrap_or(&[])
                            .iter()
                            .find(|attr| attr.name.eq_ignore_ascii_case("filename"))
                            .map(|attr| attr.value.to_string())
                    })
                    .or_else(|| {
                        part.content_type().and_then(|ct| {
                            ct.attributes()
                                .unwrap_or(&[])
                                .iter()
                                .find(|attr| attr.name.eq_ignore_ascii_case("name"))
                                .map(|attr| attr.value.to_string())
                        })
                    })
                    .unwrap_or_else(|| "(ファイル名なし)".to_string());

                let size = part.body.len(); // パートサイズ（バイト数）

                // 非テキストパート詳細情報の出力
                crate::printdaytimeln!(
                    LOG_TRACE,
                    "[parser] 非テキストパート({}): content_type={}, encoding={}, filename={}, size={} bytes",
                    non_text_idx + 1,
                    ct,
                    encoding_str,
                    fname,
                    size
                ); // 非テキストパート情報出力
                non_text_idx += 1; // インデックスを次へ
            }
        }

        // === マクロ情報をフィルター用データに変換・格納 ===
        let mut macro_fields_for_filter = HashMap::new();
        macro_fields_for_filter.insert("macro_remote_host".to_string(), remote_host.clone());
        macro_fields_for_filter.insert("macro_remote_ip".to_string(), remote_ip.clone());

        // その他のマクロ情報も格納
        for (k, v) in macro_fields {
            let key_lower = k.to_ascii_lowercase(); // マクロ名を小文字化
            macro_fields_for_filter.insert(format!("macro_{key_lower}"), v.clone());
        }

        // === 生ヘッダー情報をフィルター用データに変換・格納 ===
        let mut header_fields_for_filter = HashMap::new();
        for (k, vlist) in header_fields {
            let joined = vlist.join(", "); // ヘッダ値をカンマ区切りで連結
            let key_lower = k.to_ascii_lowercase(); // ヘッダ名を小文字化

            // 主要ヘッダ（from, to, subject, etc...）の処理
            match key_lower.as_str() {
                "from" | "to" | "subject" | "reply-to" | "message-id" => {
                    header_fields_for_filter.insert(format!("header_{key_lower}"), joined);
                    // header_接頭辞付きで格納
                }
                "received" => {
                    header_fields_for_filter.insert("header_receiveds".to_string(), joined);
                    // Receivedヘッダは複数あるため、header_receivedsとしてまとめて格納
                    let last = vlist.last().cloned().unwrap_or_default();
                    header_fields_for_filter.insert("header_first_received".to_string(), last);
                    // 追加: 最後のReceived（配列の最後＝最古）を header_first_received として格納
                }
                _ => {
                    header_fields_for_filter.insert(key_lower, joined); // その他ヘッダはそのまま格納
                }
            }
        }

        // パース結果の構造体を構築して返却
        return Ok(ParsedMail {
            ai_input,
            decode_remote_host: remote_host,
            decode_remote_ip: remote_ip,
            decode_from: from,
            from_has_bidi,
            decode_to: to,
            decode_subject: subject.to_string(),
            subject_has_bidi,
            decode_text: all_text,
            decode_html: all_html,
            header_fields: header_fields_for_filter,
            macro_fields: macro_fields_for_filter,
        });
    }

    crate::printdaytimeln!(
        LOG_INFO,
        "[parser] 未検査: reason=mail-parserが解析結果を返さない ({} bytes)",
        mail_bytes.len()
    );
    Err(UninspectedReason::ParseFailure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_empty_mail_parser_failure_and_target_exclusion() {
        let headers = HashMap::new();
        let macros = HashMap::new();
        // TCP経路はCRLFを組み立てるので、空メールも既存の解析結果を使う。
        assert!(parse_mail(&headers, b"", &macros, 2).is_ok());
        assert!(matches!(
            parse_mail_bytes(b"", &headers, &macros, 2),
            Err(UninspectedReason::ParseFailure)
        ));
        let macros = HashMap::from([("MACRO_Space".to_string(), "remote [127.0.0.1]".to_string())]);
        assert!(matches!(
            parse_mail(&headers, b"", &macros, 0),
            Err(UninspectedReason::OutsideTarget)
        ));
    }

    // 本文種別ごとに、任意位置のBOMを除去したフィルター用値を返す。
    fn parse_message_body(content_type: &str, body: &str) -> ParsedMail {
        let mut header_fields = HashMap::new();
        header_fields.insert("From".to_string(), vec!["sender@example.com".to_string()]);
        header_fields.insert("To".to_string(), vec!["recipient@example.com".to_string()]);
        header_fields.insert("Subject".to_string(), vec!["subject".to_string()]);
        header_fields.insert("Content-Type".to_string(), vec![content_type.to_string()]);

        parse_mail(&header_fields, body.as_bytes(), &HashMap::new(), 2)
            .expect("the complete RFC 5322 test message must parse")
    }

    // フィルター本文では、単語の途中に混入した不可視文字も除去する。
    #[test]
    fn sanitizes_invisible_characters_in_plain_text_body() {
        let parsed_mail = parse_message_body("text/plain; charset=utf-8", "Ama\u{FEFF}zon");

        assert_eq!(parsed_mail.decode_text, "Amazon\n");
    }

    // HTML本文もプレーンテキスト本文と同じ不可視文字除去規則に従う。
    #[test]
    fn sanitizes_invisible_characters_in_html_body() {
        let parsed_mail = parse_message_body("text/html; charset=utf-8", "<p>Ama\u{FEFF}zon</p>");

        assert_eq!(parsed_mail.decode_html, "<p>Amazon</p>\n");
    }

    // ToもFromとSubjectと同じく、フィルター用のデコード済み値として正規化する。
    #[test]
    fn sanitizes_invisible_characters_in_recipient() {
        let mut header_fields = HashMap::new();
        header_fields.insert("From".to_string(), vec!["sender@example.com".to_string()]);
        header_fields.insert(
            "To".to_string(),
            vec!["Ama\u{FEFF}zon <recipient@example.com>".to_string()],
        );
        header_fields.insert("Subject".to_string(), vec!["subject".to_string()]);
        header_fields.insert(
            "Content-Type".to_string(),
            vec!["text/plain; charset=utf-8".to_string()],
        );

        let parsed_mail = parse_mail(&header_fields, b"body", &HashMap::new(), 2)
            .expect("the complete RFC 5322 test message must parse");

        assert_eq!(parsed_mail.decode_to, "Amazon <recipient@example.com>");
    }

    fn parse_message_from(from: &str, extra_headers: &[(&str, &str)]) -> ParsedMail {
        let mut header_fields = HashMap::new();
        header_fields.insert("From".to_string(), vec![from.to_string()]);
        header_fields.insert("Subject".to_string(), vec!["subject".to_string()]);
        for (key, value) in extra_headers {
            header_fields.insert(key.to_string(), vec![value.to_string()]);
        }

        parse_mail(&header_fields, b"body", &HashMap::new(), 2)
            .expect("the complete RFC 5322 test message must parse")
    }

    #[test]
    fn detects_bidi_in_decoded_from_before_sanitization() {
        // 各方向制御文字を検出しつつ、既存のdecode_fromの除去動作を維持する。
        for control in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}',
        ] {
            let from = format!("Ama{control}zon <sender@example.com>");
            let parsed_mail = parse_message_from(&from, &[]);

            assert!(parsed_mail.from_has_bidi, "control={control:?}");
            assert_eq!(parsed_mail.decode_from, "Amazon <sender@example.com>");
        }

        // MIMEのQ/Base64エンコードも検出し、BOMや単なる逆綴りは対象にしない。
        for (from, expected) in [
            ("Amazon <sender@example.com>", false),
            ("nozamA <sender@example.com>", false),
            ("Ama\u{FEFF}zon <sender@example.com>", false),
            (
                "=?UTF-8?Q?=E2=80=AEAmazon=E2=80=AC?= <sender@example.com>",
                true,
            ),
            ("=?UTF-8?B?4oCuQW1hem9u4oCs?= <sender@example.com>", true),
        ] {
            let parsed_mail = parse_message_from(from, &[]);

            assert_eq!(parsed_mail.from_has_bidi, expected, "from={from:?}");
            if expected {
                assert_eq!(parsed_mail.decode_from, "Amazon <sender@example.com>");
            }
        }
    }

    #[test]
    fn detects_bidi_in_decoded_subject_before_sanitization() {
        // Fromと同じ9文字を検出し、decode_subjectの正規化は維持する。
        for control in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}',
        ] {
            let subject = format!("Ama{control}zon");
            let parsed_mail = parse_message_from("sender@example.com", &[("Subject", &subject)]);

            assert!(parsed_mail.subject_has_bidi, "control={control:?}");
            assert!(!parsed_mail.from_has_bidi);
            assert_eq!(parsed_mail.decode_subject, "Amazon");
        }

        for (subject, expected) in [
            ("Amazon", false),
            ("nozamA", false),
            ("Ama\u{FEFF}zon", false),
            ("=?UTF-8?Q?=E2=80=AEAmazon=E2=80=AC?=", true),
            ("=?UTF-8?B?4oCuQW1hem9u4oCs?=", true),
        ] {
            let parsed_mail = parse_message_from("sender@example.com", &[("Subject", subject)]);

            assert_eq!(
                parsed_mail.subject_has_bidi, expected,
                "subject={subject:?}"
            );
            assert!(!parsed_mail.from_has_bidi);
            if expected {
                assert_eq!(parsed_mail.decode_subject, "Amazon");
            }
        }

        // 件名無しでも予約キーには明示的なfalseを渡す。
        let parsed_mail = parse_mail(
            &HashMap::from([("From".to_string(), vec!["sender@example.com".to_string()])]),
            b"body",
            &HashMap::new(),
            2,
        )
        .expect("the message without Subject must parse");
        assert!(!parsed_mail.subject_has_bidi);
    }

    #[test]
    fn protects_bidi_flags_from_spoofed_headers() {
        // true/falseのどちらでも、大小文字を混在させた受信ヘッダーより内部値を優先する。
        for (from, spoofed, expected) in [
            ("Ama\u{202E}zon <sender@example.com>", "false", "true"),
            ("Amazon <sender@example.com>", "true", "false"),
        ] {
            let parsed_mail = parse_message_from(from, &[("FrOm_HaS_BiDi", spoofed)]);
            let values = parsed_mail.into_hash_map();

            assert_eq!(
                values.get("from_has_bidi").map(String::as_str),
                Some(expected)
            );
        }

        for (subject, spoofed, expected) in [
            ("Ama\u{202E}zon", "false", "true"),
            ("Amazon", "true", "false"),
        ] {
            let values = parse_message_from(
                "sender@example.com",
                &[("Subject", subject), ("SuBjEcT_HaS_BiDi", spoofed)],
            )
            .into_hash_map();

            assert_eq!(
                values.get("subject_has_bidi").map(String::as_str),
                Some(expected)
            );
            assert_eq!(
                values.get("from_has_bidi").map(String::as_str),
                Some("false")
            );
        }
    }

    #[test]
    fn filters_bidi_with_compound_and_standalone_rules() {
        // 個別のローカル設定ファイルに依存せず、ANDと最終アクションの組合せを検証する。
        let mut config = crate::init::load_config(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/etc/MilterAgent.d/filter.conf"
        ));
        config.filters = vec![(
            "phish_reversal_from".to_string(),
            vec![
                crate::init::FilterRule {
                    key: "from_has_bidi".to_string(),
                    regex: fancy_regex::Regex::new("^true$")
                        .expect("the flag pattern must compile"),
                    negate: false,
                    action: "AND".to_string(),
                },
                crate::init::FilterRule {
                    key: "subject_has_bidi".to_string(),
                    regex: fancy_regex::Regex::new("^true$")
                        .expect("the flag pattern must compile"),
                    negate: false,
                    action: "AND".to_string(),
                },
                crate::init::FilterRule {
                    key: "decode_subject".to_string(),
                    regex: fancy_regex::Regex::new("(?i)(コンプライアンス違反)")
                        .expect("the subject pattern must compile"),
                    negate: false,
                    action: "REJECT".to_string(),
                },
            ],
        )];

        // FromとSubjectのBiDi、および正規化後の件名条件がすべて成立した場合だけ拒否する。
        for (from, subject, spoofed, expected) in [
            (
                "Ama\u{202E}zon <sender@example.com>",
                "コンプライアンス\u{202E}違反",
                "false",
                "REJECT",
            ),
            (
                "Ama\u{202E}zon <sender@example.com>",
                "subject\u{202E}",
                "false",
                "NONE",
            ),
            (
                "Ama\u{202E}zon <sender@example.com>",
                "コンプライアンス違反",
                "false",
                "NONE",
            ),
            (
                "Amazon <sender@example.com>",
                "コンプライアンス\u{202E}違反",
                "true",
                "NONE",
            ),
        ] {
            let values = parse_message_from(
                from,
                &[
                    ("Subject", subject),
                    ("from_has_bidi", spoofed),
                    ("subject_has_bidi", spoofed),
                ],
            )
            .into_hash_map();
            let result = crate::filter::filter_check(&values, &config)
                .expect("filtering must return an action");

            assert_eq!(result.0, expected);
        }

        // 単独条件でも既存のREJECT処理を利用でき、件名条件には依存しない。
        config.filters[0].1[0].action = "REJECT".to_string();
        config.filters[0].1.truncate(1);
        for (from, expected) in [
            ("Ama\u{202E}zon <sender@example.com>", "REJECT"),
            ("Amazon <sender@example.com>", "NONE"),
        ] {
            let values = parse_message_from(from, &[]).into_hash_map();
            let result = crate::filter::filter_check(&values, &config)
                .expect("filtering must return an action");

            assert_eq!(result.0, expected, "from={from:?}");
        }

        config.filters[0].1[0].key = "subject_has_bidi".to_string();
        for (subject, spoofed, expected) in [
            ("Ama\u{202E}zon", "false", "REJECT"),
            ("Amazon", "true", "NONE"),
        ] {
            let values = parse_message_from(
                "sender@example.com",
                &[("Subject", subject), ("subject_has_bidi", spoofed)],
            )
            .into_hash_map();
            let result = crate::filter::filter_check(&values, &config)
                .expect("filtering must return an action");

            assert_eq!(result.0, expected, "subject={subject:?}");
        }
    }
}
