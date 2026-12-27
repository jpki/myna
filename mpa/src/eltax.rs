//! eLTAX PCdesk(WEB版)の要求と応答
//!
//! マイナポータルと `mode` の値が重なるため、処理を分けている。
//! - `"01"`: マイナンバーカードログイン(利用者証明用の鍵)
//! - `"07"`: 電子署名(署名用の鍵)

use crate::card;
use myna::jpki::KeyType;
use myna::reader::MynaReader;
use serde::Serialize;
use serde_json::Value;
use std::io;

/// 認証局サービス名: 公的個人認証サービス(個人番号カード)
const CA_JPKI: &str = "001";

#[derive(Serialize, Debug)]
pub(crate) struct LoginResponse {
    mode: &'static str,
    result: &'static str,
    signature: String,
    certificate: String,
}

#[derive(Serialize, Debug)]
pub(crate) struct SignResponse {
    mode: &'static str,
    result: &'static str,
    signature: Vec<String>,
    certificate: String,
}

/// 検査を済ませた要求
#[derive(Debug, PartialEq)]
enum Request {
    Login { digest: Vec<u8> },
    Sign { digests: Vec<Vec<u8>> },
}

fn decode_digest_info(value: &Value) -> io::Result<Vec<u8>> {
    let digest_b64 = value
        .as_str()
        .ok_or_else(|| io::Error::other("digest must be a string"))?;
    let digest = card::decode_digest(digest_b64)?;
    // 任意のデータに署名させないよう、形式を限定する
    if !card::is_sha256_digest_info(&digest) {
        return Err(io::Error::other("digest must be a SHA-256 DigestInfo"));
    }
    Ok(digest)
}

/// 要求を検査する。カードには触れない。
fn parse_request(request: &Value) -> io::Result<Request> {
    let mode = request.get("mode").and_then(|v| v.as_str());
    match mode {
        Some("01") => {
            let digest = request
                .get("digest")
                .ok_or_else(|| io::Error::other("digest is required"))?;
            Ok(Request::Login {
                digest: decode_digest_info(digest)?,
            })
        }
        Some("07") => {
            // ファイル形式の証明書は ca を持たない
            match request.get("ca").and_then(|v| v.as_str()) {
                Some(CA_JPKI) => {}
                ca => {
                    return Err(io::Error::other(format!(
                        "Unsupported ca {:?} (公的個人認証サービス以外の証明書には対応していません)",
                        ca
                    )));
                }
            }
            let digests = request
                .get("digest")
                .and_then(|v| v.as_array())
                .ok_or_else(|| io::Error::other("digest must be an array"))?;
            if digests.is_empty() {
                return Err(io::Error::other("digest array is empty"));
            }
            let digests = digests
                .iter()
                .map(decode_digest_info)
                .collect::<io::Result<Vec<_>>>()?;
            Ok(Request::Sign { digests })
        }
        _ => Err(io::Error::other(format!(
            "Unsupported eLTAX mode {:?}",
            mode
        ))),
    }
}

fn login(reader: &mut MynaReader, pin: &str, digest: Vec<u8>) -> io::Result<LoginResponse> {
    let mut result = card::jpki_sign(reader, &KeyType::Auth, pin, &[digest])?;
    let signature = result
        .signatures
        .pop()
        .ok_or_else(|| io::Error::other("no signature"))?;
    Ok(LoginResponse {
        mode: "01",
        result: "0",
        signature,
        certificate: result.certificate,
    })
}

fn sign(reader: &mut MynaReader, pin: &str, digests: &[Vec<u8>]) -> io::Result<SignResponse> {
    let result = card::jpki_sign(reader, &KeyType::Sign, pin, digests)?;
    // ページは署名を添字で読むため、件数が合わない応答は返さない
    if result.signatures.len() != digests.len() {
        return Err(io::Error::other("signature count mismatch"));
    }
    Ok(SignResponse {
        mode: "07",
        result: "0",
        signature: result.signatures,
        certificate: result.certificate,
    })
}

/// eLTAXの要求を処理する。
/// 要求の検査はカードに接続する前に済ませる。
pub(crate) fn handle(msg: &Value) -> io::Result<()> {
    let request = msg
        .get("request")
        .ok_or_else(|| io::Error::other("request is required"))?;
    let request = parse_request(request)?;
    let pin = crate::auth_pin(msg).unwrap_or_default();

    let mut reader = card::connect()?;
    // 証明書には個人を特定できる情報が含まれるため、応答の内容はログに残さない
    match request {
        Request::Login { digest } => {
            crate::send_message_redacted(&login(&mut reader, &pin, digest)?)
        }
        Request::Sign { digests } => {
            crate::send_message_redacted(&sign(&mut reader, &pin, &digests)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use myna::utils;
    use serde_json::json;

    fn digest_b64(seed: u8) -> String {
        let mut data = utils::hex_decode("3031300d060960864801650304020105000420").unwrap();
        data.extend([seed; 32]);
        utils::base64_encode(&data)
    }

    #[test]
    fn test_parse_login() {
        // ログイン画面(GAA01010.js)が送る形式
        let request = json!({
            "latest_version": "7",
            "available_version": "7",
            "mode": "01",
            "digest": digest_b64(1),
            "language": "ja",
        });
        assert!(matches!(
            parse_request(&request).unwrap(),
            Request::Login { .. }
        ));
    }

    #[test]
    fn test_parse_sign() {
        // 証明書選択画面(GWD06020.js)が送る形式
        let request = json!({
            "latest_version": "7",
            "available_version": "7",
            "mode": "07",
            "ca": "001",
            "digest": [digest_b64(1), digest_b64(2)],
            "language": "ja",
        });
        match parse_request(&request).unwrap() {
            Request::Sign { digests } => assert_eq!(digests.len(), 2),
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn test_parse_rejects_other_ca() {
        // 日税連 税理士用電子証明書
        let request = json!({"mode": "07", "ca": "010", "digest": [digest_b64(1)]});
        assert!(parse_request(&request).is_err());
    }

    #[test]
    fn test_parse_rejects_file_certificate() {
        // ファイル形式を選ぶと ca がなく file_path が入る
        let request = json!({
            "mode": "07",
            "file_path": "",
            "file_password": "",
            "digest": [digest_b64(1)],
        });
        assert!(parse_request(&request).is_err());
    }

    #[test]
    fn test_parse_rejects_bad_digest() {
        // ログイン: 配列、生のハッシュ値、Base64でない文字列、欠落
        let raw_hash = utils::base64_encode(&[0u8; 32]);
        for digest in [json!([digest_b64(1)]), json!(raw_hash), json!("***")] {
            let request = json!({"mode": "01", "digest": digest});
            assert!(parse_request(&request).is_err(), "{}", request);
        }
        assert!(parse_request(&json!({"mode": "01"})).is_err());

        // 署名: 文字列、空の配列、1件だけ不正
        for digest in [
            json!(digest_b64(1)),
            json!([]),
            json!([digest_b64(1), raw_hash]),
            json!([digest_b64(1), 1]),
        ] {
            let request = json!({"mode": "07", "ca": "001", "digest": digest});
            assert!(parse_request(&request).is_err(), "{}", request);
        }
    }

    #[test]
    fn test_parse_rejects_mynaportal_modes() {
        // マイナポータルの署名(02)と券面入力補助(04)はeLTAXでは受け付けない
        for mode in ["02", "04", "05", "check"] {
            let request = json!({"mode": mode, "service_id": "01", "digest": digest_b64(1)});
            assert!(parse_request(&request).is_err(), "mode {}", mode);
        }
        assert!(parse_request(&json!({})).is_err());
    }
}

#[cfg(all(test, feature = "dummy"))]
mod dummy_tests {
    use super::*;
    use crate::card::testing::{self, Key};
    use myna::utils;

    #[test]
    fn test_login() {
        let mut reader = testing::reader(Key::Auth);
        let digest = testing::digest_info(1);
        let response = login(&mut reader, testing::AUTH_PIN, digest.clone()).unwrap();
        testing::assert_signature(Key::Auth, &response.signature, &digest);

        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["mode"], "01");
        assert_eq!(json["result"], "0");
        assert_eq!(
            json["certificate"],
            utils::base64_encode(testing::AUTH_CERT)
        );
        // マイナポータル用の識別子を含めない
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["certificate", "mode", "result", "signature"]);
    }

    #[test]
    fn test_sign() {
        let mut reader = testing::reader(Key::Sign);
        let digests = vec![testing::digest_info(1), testing::digest_info(2)];
        let response = sign(&mut reader, testing::SIGN_PIN, &digests).unwrap();

        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["mode"], "07");
        assert_eq!(json["result"], "0");
        assert_eq!(
            json["certificate"],
            utils::base64_encode(testing::SIGN_CERT)
        );
        let signatures = json["signature"].as_array().unwrap();
        assert_eq!(signatures.len(), 2);
        for (signature, digest) in signatures.iter().zip(&digests) {
            testing::assert_signature(Key::Sign, signature.as_str().unwrap(), digest);
        }
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["certificate", "mode", "result", "signature"]);
    }

    #[test]
    fn test_empty_pin() {
        let mut reader = testing::reader(Key::Sign);
        assert!(sign(&mut reader, "", &[testing::digest_info(1)]).is_err());
        assert!(login(&mut reader, "", testing::digest_info(1)).is_err());
    }
}
