// =========================
// milter_command.rs
// Milterプロトコルのマクロ種別・コマンド種別定義
//
// 【このファイルで使う主なクレート】
// - std: 標準ライブラリ（列挙型・マッチ分岐・デバッグ用）
//
// 【役割】
// - MilterMacro: マクロ種別（Postfix/Sendmail互換）
// - MilterCommand: コマンド種別（mfdef.h互換）
// - 各種変換・用途名取得メソッド
// =========================

/// Milterマクロ識別子（Postfix/Sendmail準拠）
/// 1バイト目でどのタイミングのマクロかを示す（例: Connect, Helo, Mail, ...）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MilterMacro {
    Connect = 0x43, // 接続時マクロ（C）
    Helo = 0x48,    // HELO/EHLO時マクロ（H）
    Mail = 0x4d,    // MAIL FROM時マクロ（M）
    Rcpt = 0x52,    // RCPT TO時マクロ（R）
    Eob = 0x45,     // 本文終了時マクロ（EOB, E）
    Data = 0x54,    // DATAコマンド時マクロ（T）
    Eoh = 0x4e,     // ヘッダ終了時マクロ（N）
    Header = 0x4c,  // ヘッダ受信時マクロ（L）
    Body = 0x42,    // 本文受信時マクロ（B）
    Quit = 0x51,    // セッション終了時マクロ（Q）
    // 1文字マクロ（Postfix/Sendmailでよく使われる伝統的なもの）
    Hostname = 0x6a,   // myhostname（j）
    QueueId = 0x69,    // queue_id（i）
    DaemonName = 0x6e, // daemon_name（n）
    ClientName = 0x73, // client_name（s）
    ClientAddr = 0x72, // client_addr（r）
    BodyType = 0x62,   // body_type（b）
    Version = 0x76,    // $version（v）
    Space = 0x5f,      // 空白（スペース, _）
    Vender = 0x7b,     // Vender拡張（複数文字マクロの開始, {）
    Unknown(u8),       // その他・拡張・未定義（バイト値で保持）
}

impl MilterMacro {
    /// 1バイト識別子からMilterMacroへ変換（Postfix/Sendmail互換）
    /// b'C'などのバイト値からenumへ変換
    pub fn from_u8(b: u8) -> Self {
        match b {
            b'C' => MilterMacro::Connect,
            b'H' => MilterMacro::Helo,
            b'M' => MilterMacro::Mail,
            b'R' => MilterMacro::Rcpt,
            b'E' => MilterMacro::Eob,
            b'T' => MilterMacro::Data,
            b'N' => MilterMacro::Eoh,
            b'L' => MilterMacro::Header,
            b'B' => MilterMacro::Body,
            b'Q' => MilterMacro::Quit,
            b'j' => MilterMacro::Hostname,
            b'i' => MilterMacro::QueueId,
            b'n' => MilterMacro::DaemonName,
            b's' => MilterMacro::ClientName,
            b'r' => MilterMacro::ClientAddr,
            b'b' => MilterMacro::BodyType,
            b'v' => MilterMacro::Version,
            b'_' => MilterMacro::Space,
            b'{' => MilterMacro::Vender,
            other => MilterMacro::Unknown(other),
        }
    }
    /// MilterMacroを説明的な文字列（用途名）に変換
    /// 例: MACRO_Connect, MACRO_Helo ...
    pub fn as_str(&self) -> &'static str {
        match self {
            MilterMacro::Connect => "MACRO_Connect",
            MilterMacro::Helo => "MACRO_Helo",
            MilterMacro::Mail => "MACRO_Mail",
            MilterMacro::Rcpt => "MACRO_Rcpt",
            MilterMacro::Eob => "MACRO_Eob",
            MilterMacro::Data => "MACRO_Data",
            MilterMacro::Eoh => "MACRO_Eoh",
            MilterMacro::Header => "MACRO_Header",
            MilterMacro::Body => "MACRO_Body",
            MilterMacro::Quit => "MACRO_Quit",
            MilterMacro::Hostname => "MACRO_Hostname",
            MilterMacro::QueueId => "MACRO_QueueId",
            MilterMacro::DaemonName => "MACRO_DaemonName",
            MilterMacro::ClientName => "MACRO_ClientName",
            MilterMacro::ClientAddr => "MACRO_ClientAddr",
            MilterMacro::BodyType => "MACRO_BodyType",
            MilterMacro::Version => "MACRO_Version",
            MilterMacro::Space => "MACRO_Space",
            MilterMacro::Vender => "MACRO_Vender",
            MilterMacro::Unknown(_) => "MACRO_Unknown",
        }
    }
}

// =========================
// MTAから受信するコマンドだけを定義する。応答コードと混在させない。
// =========================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MilterCommand {
    Abort = 0x41,   // SMFIC_ABORT ('A'): 処理中メールを中断
    Body = 0x42,    // SMFIC_BODY ('B'): 本文受信
    Connect = 0x43, // SMFIC_CONNECT ('C'): 接続情報
    Macro = 0x44,   // SMFIC_MACRO ('D'): マクロ情報
    Data = 0x54,    // SMFIC_DATA ('T'): DATAコマンド
    Eoh = 0x4e,     // SMFIC_EOH ('N'): ヘッダ終了
    BodyEob = 0x45, // SMFIC_BODYEOB ('E'): メール終了
    Mail = 0x4d,    // SMFIC_MAIL ('M'): MAIL FROM
    Header = 0x4c,  // SMFIC_HEADER ('L'): ヘッダ受信
    HeLO = 0x48,    // SMFIC_HELO ('H'): HELO受信
    OptNeg = 0x4f,  // SMFIC_OPTNEG ('O'): オプション交渉　Postfixからの最初の接続でこれがくる
    Quit = 0x51,    // SMFIC_QUIT ('Q'): セッション終了
    Rcpt = 0x52,    // SMFIC_RCPT ('R'): 宛先受信
    Unknown = 0x55, // SMFIC_UNKNOWN ('U'): 未知のSMTPコマンドの通知
}

impl MilterCommand {
    /// NRは途中イベントだけに適用する。BODYEOB・MACRO・ABORTには流用しない。
    pub fn no_reply_flag(self) -> Option<u32> {
        match self {
            Self::Connect => Some(0x001000),
            Self::HeLO => Some(0x002000),
            Self::Mail => Some(0x004000),
            Self::Rcpt => Some(0x008000),
            Self::Data => Some(0x010000),
            Self::Unknown => Some(0x020000),
            Self::Eoh => Some(0x040000),
            Self::Header => Some(0x000080),
            Self::Body => Some(0x080000),
            _ => None,
        }
    }
    /// MilterCommandをコマンド名文字列（用途名）に変換
    /// 例: SMFIC_ABORT, SMFIC_ACCEPT ...
    pub fn as_str(&self) -> &'static str {
        match self {
            MilterCommand::Abort => "SMFIC_ABORT",
            MilterCommand::Body => "SMFIC_BODY",
            MilterCommand::Connect => "SMFIC_CONNECT",
            MilterCommand::Data => "SMFIC_DATA",
            MilterCommand::Macro => "SMFIC_MACRO",
            MilterCommand::Eoh => "SMFIC_EOH",
            MilterCommand::BodyEob => "SMFIC_BODYEOB",
            MilterCommand::Mail => "SMFIC_MAIL",
            MilterCommand::Header => "SMFIC_HEADER",
            MilterCommand::HeLO => "SMFIC_HELO",
            MilterCommand::OptNeg => "SMFIC_OPTNEG",
            MilterCommand::Quit => "SMFIC_QUIT",
            MilterCommand::Rcpt => "SMFIC_RCPT",
            MilterCommand::Unknown => "SMFIC_UNKNOWN",
        }
    }
    /// 1バイト値からMilterCommandへ変換（Postfix/Sendmail互換）
    /// b'A'などのバイト値からenumへ変換
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            b'A' => Some(MilterCommand::Abort),
            b'B' => Some(MilterCommand::Body),
            b'C' => Some(MilterCommand::Connect),
            b'D' => Some(MilterCommand::Macro),
            b'T' => Some(MilterCommand::Data),
            b'N' => Some(MilterCommand::Eoh),
            b'E' => Some(MilterCommand::BodyEob),
            b'M' => Some(MilterCommand::Mail),
            b'L' => Some(MilterCommand::Header),
            b'H' => Some(MilterCommand::HeLO),
            b'O' => Some(MilterCommand::OptNeg),
            b'Q' => Some(MilterCommand::Quit),
            b'R' => Some(MilterCommand::Rcpt),
            b'U' => Some(MilterCommand::Unknown),
            _ => None,
        }
    }
}
