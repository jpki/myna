use log::{LevelFilter, info};
use myna::jpki::KeyType;
use myna::utils;
use serde::Serialize;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};

mod card;
mod check;
mod eltax;

/// Native Messagingで受け付けるメッセージの最大長
const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// panicの内容をログにも残す。既定のフックはstderrにしか出力しない。
fn setup_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log::error!("{}", info);
        default_hook(info);
    }));
}

#[derive(Serialize)]
struct AuthSuccessResponse {
    mode: String,
    result: String,
    uuid: String,
    signature: String,
    certificate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    combination_code: Option<String>,
}

#[derive(Serialize)]
struct SignSuccessResponse {
    mode: String,
    result: String,
    uuid: String,
    signature: Vec<String>,
    certificate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    combination_code: Option<String>,
}

#[derive(Serialize)]
struct TextSuccessResponse {
    mode: String,
    result: String,
    uuid: String,
    name: String,
    sex: String,
    address: String,
    birthday: String,
    combination_code: Option<String>,
}

#[derive(Serialize)]
struct ErrorResponse {
    result: String,
    message: String,
}

fn generate_combination_code(manufacture_number: &str, uuid_hex: &str) -> io::Result<String> {
    use sha2::{Digest, Sha256};

    let salt = myna::utils::hex_decode("2e71f6620bc654ced494e5ec34fe03c8")
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let uuid_bytes = myna::utils::hex_decode(uuid_hex).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid uuid in config.json (must be hex): {}", e),
        )
    })?;

    let mut hasher = Sha256::new();
    hasher.update(&salt);
    hasher.update(manufacture_number.as_bytes());
    hasher.update(&uuid_bytes);
    Ok(myna::utils::hex_encode(&hasher.finalize()))
}

pub(crate) fn load_config() -> io::Result<Value> {
    let home = std::env::var("HOME").map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    let path = std::path::Path::new(&home).join(".config/mpa/config.json");
    let content = std::fs::read_to_string(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {}", path.display(), e)))?;
    serde_json::from_str(&content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {}", path.display(), e),
        )
    })
}

/// MPA_LOG_LEVELでログレベルを指定する(既定はinfo)
fn log_level() -> LevelFilter {
    match std::env::var("MPA_LOG_LEVEL")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Info,
    }
}

fn setup_logging() -> Result<(), fern::InitError> {
    let mut dispatch = fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "[{}][{}][{}] {}",
                jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S%.3f"),
                record.target(),
                record.level(),
                message
            ))
        })
        .level(log_level());

    #[cfg(debug_assertions)]
    {
        dispatch = dispatch.chain(std::io::stderr());
    }

    if let Some(log_path) = std::env::var_os("MPA_LOG") {
        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        dispatch = dispatch.chain(log_file);
    } else if !cfg!(debug_assertions) {
        return Ok(());
    }

    dispatch.apply()?;
    Ok(())
}

/// stdinからメッセージを1件受信する。
/// ブラウザーがstdinを閉じた場合(正常終了)はOk(None)を返す。
fn recv_message() -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match io::stdin().read_exact(&mut len_buf) {
        Ok(()) => {}
        // 長さの読み込み開始時点でのEOFはブラウザーによる正常なクローズ
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(io::Error::other(format!(
            "message too large: {} bytes",
            len
        )));
    }

    let mut msg_buf = vec![0u8; len];
    io::stdin().read_exact(&mut msg_buf)?;

    let raw = String::from_utf8(msg_buf).map_err(io::Error::other)?;
    let val: Value = serde_json::from_str(&raw).map_err(io::Error::other)?;

    // ログ出力のためPINを削除
    let mut masked = val.clone();
    if let Some(obj) = masked.as_object_mut() {
        obj.remove("pin");
    }
    let masked_raw = serde_json::to_string(&masked)
        .unwrap_or_else(|_| raw.trim_end_matches(['\r', '\n']).to_string());
    info!("recv: {} ({} bytes)", masked_raw, len);

    Ok(Some(val))
}

pub(crate) fn send_message<T: Serialize>(msg: &T) -> io::Result<()> {
    let data = serde_json::to_vec(msg)?;

    let mut stdout = io::stdout().lock();
    stdout.write_all(&(data.len() as u32).to_le_bytes())?;
    stdout.write_all(&data)?;
    stdout.flush()?;

    // 書き込みとflushが成功した後に記録する
    info!(
        "send: {} ({} bytes)",
        String::from_utf8_lossy(&data),
        data.len()
    );
    Ok(())
}

/// 応答の内容をログに残さずに送信する。
/// 証明書など個人を特定できる情報を含む応答に使う。ログには項目名と長さだけを記録する。
pub(crate) fn send_message_redacted<T: Serialize>(msg: &T) -> io::Result<()> {
    let value = serde_json::to_value(msg)?;
    let data = serde_json::to_vec(&value)?;

    let mut stdout = io::stdout().lock();
    stdout.write_all(&(data.len() as u32).to_le_bytes())?;
    stdout.write_all(&data)?;
    stdout.flush()?;

    info!("send: {} ({} bytes)", summarize(&value), data.len());
    Ok(())
}

/// 値を伏せた要約を作る。文字列は長さ、配列は要素ごとの要約にする。
fn summarize(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let items: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}={}", k, summarize(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(summarize).collect();
            format!("[{}]", items.join(", "))
        }
        Value::String(s) if s.len() <= 2 => format!("{:?}", s),
        Value::String(s) => format!("<{} chars>", s.len()),
        other => other.to_string(),
    }
}

fn send_error(message: String) -> io::Result<()> {
    log::error!("{}", message);
    send_message(&ErrorResponse {
        result: "1".to_string(),
        message,
    })
}

pub(crate) fn auth_pin(msg: &Value) -> Option<String> {
    let env_pin = std::env::var("MPA_PIN").ok();
    msg.get("pin")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .or_else(|| env_pin.clone())
}

/// マイナポータルの要求であることを確認する。
/// eLTAXの要求は service_id を持たないため、誤って届いてもここで拒否される。
fn check_service_id(msg: &Value) -> io::Result<()> {
    match msg.get("service_id").and_then(|v| v.as_str()) {
        Some("01") => Ok(()),
        _ => Err(io::Error::other("Unsupported service_id")),
    }
}

fn read_combination_code(reader: &mut myna::reader::MynaReader, uuid: &str) -> io::Result<String> {
    let manufacture_number = reader
        .unknown_ap()
        .and_then(|mut u| u.read_manufacture())
        .map_err(|e| io::Error::other(format!("failed to read manufacture number: {}", e)))?;
    generate_combination_code(&manufacture_number, uuid)
}

fn auth(msg: &Value) -> io::Result<()> {
    check_service_id(msg)?;
    let config = load_config()?;
    let uuid = config["uuid"]
        .as_str()
        .ok_or_else(|| io::Error::other("uuid not found in config"))?;

    let digest_b64 = msg
        .get("digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::other("digest is required"))?;

    let digest = card::decode_digest(digest_b64)?;
    let pin = auth_pin(msg).unwrap_or_default();

    let mut reader = card::connect()?;
    let mut signed = card::jpki_sign(&mut reader, &KeyType::Auth, &pin, &[digest])?;
    let signature = signed
        .signatures
        .pop()
        .ok_or_else(|| io::Error::other("no signature"))?;
    let certificate = signed.certificate;

    let combination_code = read_combination_code(&mut reader, uuid)?;

    let response = AuthSuccessResponse {
        mode: "01".to_string(),
        result: "0".to_string(),
        uuid: uuid.to_string(),
        signature,
        certificate,
        combination_code: Some(combination_code),
    };
    // 証明書や券面情報には個人を特定できる情報が含まれるため、応答の内容はログに残さない
    send_message_redacted(&response)
}

fn sign(msg: &Value) -> io::Result<()> {
    check_service_id(msg)?;
    let config = load_config()?;
    let uuid = config["uuid"]
        .as_str()
        .ok_or_else(|| io::Error::other("uuid not found in config"))?;

    let digests_b64: Vec<&str> = match msg.get("digest") {
        Some(Value::Array(arr)) => {
            let v: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            if v.is_empty() {
                return Err(io::Error::other("digest array is empty"));
            }
            v
        }
        Some(Value::String(s)) => vec![s.as_str()],
        _ => return Err(io::Error::other("digest is required")),
    };

    let digests = digests_b64
        .iter()
        .map(|digest_b64| card::decode_digest(digest_b64))
        .collect::<io::Result<Vec<_>>>()?;
    let pin = auth_pin(msg).unwrap_or_default();

    let mut reader = card::connect()?;
    let signed = card::jpki_sign(&mut reader, &KeyType::Sign, &pin, &digests)?;
    let signatures = signed.signatures;
    let certificate = signed.certificate;

    let combination_code = read_combination_code(&mut reader, uuid)?;

    let response = SignSuccessResponse {
        mode: "02".to_string(),
        result: "0".to_string(),
        uuid: uuid.to_string(),
        signature: signatures,
        certificate,
        combination_code: Some(combination_code),
    };
    // 証明書や券面情報には個人を特定できる情報が含まれるため、応答の内容はログに残さない
    send_message_redacted(&response)
}

fn text(msg: &Value) -> io::Result<()> {
    check_service_id(msg)?;
    let config = load_config()?;
    let uuid = config["uuid"]
        .as_str()
        .ok_or_else(|| io::Error::other("uuid not found in config"))?;

    let pin = auth_pin(msg).unwrap_or_default();
    card::validate_pin(&pin)?;

    let mut reader = card::connect()?;

    let mut text = reader
        .text_ap()
        .map_err(|e| io::Error::other(format!("failed to select Text AP: {}", e)))?;

    let attrs = text
        .attrs(&pin)
        .map_err(|e| io::Error::other(format!("failed to read attrs: {}", e)))?;

    let combination_code = read_combination_code(&mut reader, uuid)?;

    let response = TextSuccessResponse {
        mode: "04".to_string(),
        result: "0".to_string(),
        uuid: uuid.to_string(),
        name: utils::hex_encode(attrs.name.as_bytes()),
        sex: utils::hex_encode(attrs.sex.as_bytes()),
        address: utils::hex_encode(attrs.addr.as_bytes()),
        birthday: utils::hex_encode(attrs.birth.as_bytes()),
        combination_code: Some(combination_code),
    };
    // 証明書や券面情報には個人を特定できる情報が含まれるため、応答の内容はログに残さない
    send_message_redacted(&response)
}

/// 受信したメッセージを処理する。戻り値がfalseの場合はループを終了する。
///
/// マイナポータルとeLTAXは `mode` の値が重なるため、先に `app` で振り分ける。
/// `app` は拡張機能が要求元のホスト名から決める。
fn handle_message(msg: &Value) -> io::Result<bool> {
    match msg.get("app") {
        None => handle_mynaportal(msg),
        Some(Value::String(app)) if app == "eltax" => {
            eltax::handle(msg)?;
            Ok(true)
        }
        Some(app) => Err(io::Error::other(format!("Unsupported app {}", app))),
    }
}

/// マイナポータル(およびe-Tax)の要求と、拡張機能からの動作確認を処理する
fn handle_mynaportal(msg: &Value) -> io::Result<bool> {
    let mode = msg.get("mode").and_then(|v| v.as_str());

    match mode {
        Some("check") => check::check()?,
        // JPKIユーザー認証
        Some("01") => auth(msg)?,
        // JPKIデジタル署名
        Some("02") => sign(msg)?,
        // 券面入力補助
        Some("04") => text(msg)?,
        Some("05") => {
            log::info!("received close request");
            return Ok(false);
        }
        _ => return Err(io::Error::other(format!("Unsupported mode {:?}", mode))),
    }
    Ok(true)
}

/// 起動時の状態をログに残す。
/// 引数はブラウザーによって異なり、Chromeは拡張機能のorigin、
/// Firefoxはmanifestのパスと拡張機能のIDを渡すため、呼び出し元の判別に使える。
fn log_startup() {
    let args: Vec<String> = std::env::args().collect();
    info!(
        "mpa {} started: pid={}, exe={:?}, args={:?}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        std::env::current_exe().ok(),
        args
    );
}

fn main() -> io::Result<()> {
    eprintln!("Host Application started");
    setup_logging().map_err(io::Error::other)?;
    setup_panic_hook();
    log_startup();

    loop {
        let msg = match recv_message() {
            Ok(Some(msg)) => msg,
            Ok(None) => {
                info!("stdin closed, shutting down");
                break;
            }
            Err(e) => {
                send_error(format!("failed to receive message: {}", e))?;
                break;
            }
        };

        // 応答を返さずにプロセスが終了するとブラウザー側では原因が分からない
        // (Firefoxでは "An unexpected error occurred" となる) ため、
        // エラーは必ず応答として返す
        match handle_message(&msg) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => send_error(e.to_string())?,
        }
    }
    info!("exit");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DIGEST: &str = "MDEwDQYJYIZIAWUDBAIBBQAEICy7hojku7o0Gq1mc7MDzQ5wRb+/RY87bNQaFf8OOAEg";

    // 振り分けを誤った場合に、署名せずエラーになることを確認する。
    // いずれもカードや設定ファイルに触れる前に拒否される。

    #[test]
    fn test_eltax_login_without_app_is_rejected() {
        let msg = json!({"mode": "01", "digest": DIGEST, "language": "ja", "pin": "1234"});
        let err = handle_message(&msg).unwrap_err();
        assert_eq!(err.to_string(), "Unsupported service_id");
    }

    #[test]
    fn test_eltax_sign_without_app_is_rejected() {
        let msg = json!({"mode": "07", "ca": "001", "digest": [DIGEST], "pin": "password"});
        let err = handle_message(&msg).unwrap_err();
        assert!(err.to_string().starts_with("Unsupported mode"), "{}", err);
    }

    #[test]
    fn test_mynaportal_sign_with_eltax_app_is_rejected() {
        let request = json!({"mode": "02", "service_id": "01", "digest": [DIGEST]});
        let msg = json!({"app": "eltax", "pin": "password", "request": request});
        let err = handle_message(&msg).unwrap_err();
        assert!(
            err.to_string().starts_with("Unsupported eLTAX mode"),
            "{}",
            err
        );
    }

    #[test]
    fn test_unknown_app_is_rejected() {
        for app in [json!("etax"), json!(""), json!(null), json!(1)] {
            let msg = json!({"app": app, "mode": "01", "service_id": "01", "digest": DIGEST});
            let err = handle_message(&msg).unwrap_err();
            assert!(err.to_string().starts_with("Unsupported app"), "{}", err);
        }
    }

    #[test]
    fn test_eltax_request_is_required() {
        // eLTAXの要求は request の中に入れる。最上位の mode は見ない。
        let msg = json!({"app": "eltax", "mode": "01", "digest": DIGEST, "pin": "1234"});
        let err = handle_message(&msg).unwrap_err();
        assert_eq!(err.to_string(), "request is required");
    }

    #[test]
    fn test_check_service_id() {
        assert!(check_service_id(&json!({"service_id": "01"})).is_ok());
        assert!(check_service_id(&json!({"service_id": "02"})).is_err());
        assert!(check_service_id(&json!({})).is_err());
    }

    #[test]
    fn test_summarize_hides_values() {
        let value = json!({
            "mode": "07",
            "result": "0",
            "signature": ["abcdefgh", "ijkl"],
            "certificate": "MIIG3TCCBcWg",
        });
        assert_eq!(
            summarize(&value),
            r#"{certificate=<12 chars>, mode="07", result="0", signature=[<8 chars>, <4 chars>]}"#
        );
    }
}
