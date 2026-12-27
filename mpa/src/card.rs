//! マイナポータルとeLTAXで共通のカード操作

use der::Encode;
use myna::jpki::{CertType, KeyType};
use myna::reader::MynaReader;
use myna::utils;
use std::io;

/// SHA-256のDigestInfo(DER)の先頭部分。この後に32バイトのハッシュ値が続く。
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA256_LEN: usize = 32;

/// JPKIの鍵による署名結果。どちらもBase64(パディングあり)。
pub(crate) struct JpkiSignature {
    /// 署名値。入力のダイジェストと同じ順序
    pub signatures: Vec<String>,
    /// 署名に使った鍵の証明書(DER)
    pub certificate: String,
}

/// カードリーダーに接続する
pub(crate) fn connect() -> io::Result<MynaReader> {
    MynaReader::new()
        .and_then(|mut r| {
            r.timeout = Some(std::time::Duration::from_secs(5));
            r.connect()?;
            Ok(r)
        })
        .map_err(|e| io::Error::other(format!("failed to connect: {}", e)))
}

/// SHA-256のDigestInfo(DER)かどうかを判定する
pub(crate) fn is_sha256_digest_info(data: &[u8]) -> bool {
    data.len() == SHA256_DIGEST_INFO_PREFIX.len() + SHA256_LEN
        && data.starts_with(&SHA256_DIGEST_INFO_PREFIX)
}

/// Base64のダイジェストをデコードする
pub(crate) fn decode_digest(digest_b64: &str) -> io::Result<Vec<u8>> {
    utils::base64_decode(digest_b64)
        .map_err(|e| io::Error::other(format!("failed to decode digest: {}", e)))
}

/// 4桁の暗証番号(利用者証明用、券面入力補助用)の形式を検査する
pub(crate) fn validate_pin(pin: &str) -> io::Result<()> {
    utils::validate_4digit_pin(pin).map_err(|e| io::Error::other(e.to_string()))
}

/// 鍵に対応する暗証番号の形式を検査する。
/// 形式が不正な値をカードに送ると試行回数を消費するため、照合の前に確認する。
fn validate_key_pin(key_type: &KeyType, pin: &str) -> io::Result<()> {
    match key_type {
        KeyType::Auth => validate_pin(pin),
        // 署名用パスワードは大文字に変換して照合されるため、小文字の入力も受け付ける
        KeyType::Sign => utils::validate_jpki_sign_password(&pin.to_uppercase())
            .map_err(|e| io::Error::other(e.to_string())),
    }
}

/// 暗証番号を照合し、ダイジェストに順に署名して、鍵に対応する証明書を返す。
///
/// 暗証番号の形式が不正な場合はカードに送らない。1件でも署名に失敗したら全体を失敗とする。
pub(crate) fn jpki_sign(
    reader: &mut MynaReader,
    key_type: &KeyType,
    pin: &str,
    digests: &[Vec<u8>],
) -> io::Result<JpkiSignature> {
    validate_key_pin(key_type, pin)?;
    let cert_type = match key_type {
        KeyType::Auth => CertType::Auth,
        KeyType::Sign => CertType::Sign,
    };

    let mut jpki = reader
        .jpki_ap()
        .map_err(|e| io::Error::other(format!("failed to select JPKI AP: {}", e)))?;
    jpki.verify(key_type, pin)
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut signatures = Vec::with_capacity(digests.len());
    for digest in digests {
        let sig = jpki
            .pkey_sign(key_type, digest)
            .map_err(|e| io::Error::other(format!("failed to sign digest: {}", e)))?;
        signatures.push(utils::base64_encode(&sig));
    }

    let certificate = jpki
        .cert_read(&cert_type)
        .map_err(|e| io::Error::other(format!("failed to load certificate: {}", e)))?
        .to_der()
        .map(|der| utils::base64_encode(der.as_slice()))
        .map_err(|e| io::Error::other(format!("failed to encode certificate: {}", e)))?;

    Ok(JpkiSignature {
        signatures,
        certificate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_sha256_digest_info() {
        let mut data = SHA256_DIGEST_INFO_PREFIX.to_vec();
        data.extend([0u8; 32]);
        assert!(is_sha256_digest_info(&data));

        // 長さが違う
        assert!(!is_sha256_digest_info(&data[..50]));
        data.push(0);
        assert!(!is_sha256_digest_info(&data));
        // 生のハッシュ値
        assert!(!is_sha256_digest_info(&[0u8; 32]));
        // SHA-1のDigestInfo
        let sha1 = utils::hex_decode("3021300906052b0e03021a05000414").unwrap();
        let mut sha1_info = sha1.clone();
        sha1_info.extend([0u8; 20]);
        assert!(!is_sha256_digest_info(&sha1_info));
        assert!(!is_sha256_digest_info(&[]));
    }
}

/// テスト用のダミーカード
#[cfg(all(test, feature = "dummy"))]
pub(crate) mod testing {
    use myna::reader::MynaReader;
    use myna::reader::dummy::JPKI_AID;
    use myna::utils;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey};

    pub(crate) const AUTH_PIN: &str = "1234";
    pub(crate) const SIGN_PIN: &str = "SIGNATURE";
    pub(crate) const AUTH_CERT: &[u8] = include_bytes!("../../tests/fixtures/auth_cert.der");
    pub(crate) const SIGN_CERT: &[u8] = include_bytes!("../../tests/fixtures/sign_cert.der");
    const AUTH_KEY: &str = include_str!("../../tests/fixtures/auth_key.pem");
    const SIGN_KEY: &str = include_str!("../../tests/fixtures/sign_key.pem");

    pub(crate) enum Key {
        Auth,
        Sign,
    }

    fn private_key(key: &Key) -> RsaPrivateKey {
        let pem = match key {
            Key::Auth => AUTH_KEY,
            Key::Sign => SIGN_KEY,
        };
        RsaPrivateKey::from_pkcs8_pem(pem).unwrap()
    }

    /// ダミーカードは鍵を区別せずに署名関数を呼ぶため、使う鍵を指定して作る
    pub(crate) fn reader(key: Key) -> MynaReader {
        let priv_key = private_key(&key);
        let mut reader = MynaReader::new()
            .unwrap()
            .with_file(
                JPKI_AID,
                "0006",
                b"JPKIAPICCTOKEN\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
            )
            .with_file(JPKI_AID, "0001", SIGN_CERT.to_vec())
            .with_file(JPKI_AID, "000a", AUTH_CERT.to_vec())
            .with_file(JPKI_AID, "0017", vec![])
            .with_file(JPKI_AID, "001a", vec![])
            .with_pin(JPKI_AID, "0018", AUTH_PIN, 3)
            .with_pin(JPKI_AID, "001b", SIGN_PIN, 5)
            .with_sign_fn(move |data| {
                use rsa::hazmat::rsa_decrypt_and_check;
                let key_size = priv_key.size();
                let mut em = vec![0x00u8, 0x01];
                em.extend(std::iter::repeat_n(0xffu8, key_size - data.len() - 3));
                em.push(0x00);
                em.extend_from_slice(data);
                let c = rsa_decrypt_and_check(
                    &priv_key,
                    None::<&mut rsa::rand_core::OsRng>,
                    &BigUint::from_bytes_be(&em),
                )
                .unwrap();
                let mut sig = c.to_bytes_be();
                while sig.len() < key_size {
                    sig.insert(0, 0u8);
                }
                sig
            });
        reader.connect().unwrap();
        reader
    }

    /// SHA-256のDigestInfoを作る。seedでハッシュ値を変える。
    pub(crate) fn digest_info(seed: u8) -> Vec<u8> {
        let mut data = super::SHA256_DIGEST_INFO_PREFIX.to_vec();
        data.extend([seed; 32]);
        data
    }

    /// Base64の署名値がDigestInfoに対する正しい署名であることを確認する
    pub(crate) fn assert_signature(key: Key, signature_b64: &str, digest_info: &[u8]) {
        let signature = utils::base64_decode(signature_b64).unwrap();
        private_key(&key)
            .to_public_key()
            .verify(Pkcs1v15Sign::new_unprefixed(), digest_info, &signature)
            .expect("signature must verify");
    }
}

#[cfg(all(test, feature = "dummy"))]
mod dummy_tests {
    use super::testing::{self, Key};
    use super::*;

    #[test]
    fn test_jpki_sign_auth() {
        let mut reader = testing::reader(Key::Auth);
        let digest = testing::digest_info(1);
        let result = jpki_sign(
            &mut reader,
            &KeyType::Auth,
            testing::AUTH_PIN,
            std::slice::from_ref(&digest),
        )
        .unwrap();
        assert_eq!(result.signatures.len(), 1);
        testing::assert_signature(Key::Auth, &result.signatures[0], &digest);
        assert_eq!(result.certificate, utils::base64_encode(testing::AUTH_CERT));
    }

    #[test]
    fn test_jpki_sign_keeps_order() {
        let mut reader = testing::reader(Key::Sign);
        let digests = vec![testing::digest_info(1), testing::digest_info(2)];
        let result = jpki_sign(&mut reader, &KeyType::Sign, testing::SIGN_PIN, &digests).unwrap();
        assert_eq!(result.signatures.len(), 2);
        testing::assert_signature(Key::Sign, &result.signatures[0], &digests[0]);
        testing::assert_signature(Key::Sign, &result.signatures[1], &digests[1]);
        assert_eq!(result.certificate, utils::base64_encode(testing::SIGN_CERT));
    }

    #[test]
    fn test_jpki_sign_rejects_empty_pin_without_using_a_try() {
        let mut reader = testing::reader(Key::Auth);
        let err = jpki_sign(&mut reader, &KeyType::Auth, "", &[testing::digest_info(1)]);
        assert!(err.is_err());
        // カードに照合を送っていないので、残り回数は減っていない
        let mut jpki = reader.jpki_ap().unwrap();
        assert_eq!(jpki.read_pin(&KeyType::Auth).unwrap(), 3);
    }

    #[test]
    fn test_jpki_sign_rejects_malformed_pin_without_using_a_try() {
        // 利用者証明用: 桁数違い、数字以外、署名用パスワードの誤入力
        let mut reader = testing::reader(Key::Auth);
        for pin in ["123", "12345", "12a4", "１２３４", testing::SIGN_PIN] {
            let result = jpki_sign(&mut reader, &KeyType::Auth, pin, &[testing::digest_info(1)]);
            assert!(result.is_err(), "pin {:?}", pin);
        }
        let mut jpki = reader.jpki_ap().unwrap();
        assert_eq!(jpki.read_pin(&KeyType::Auth).unwrap(), 3);

        // 署名用: 短すぎ、長すぎ、記号、4桁の暗証番号の誤入力
        let mut reader = testing::reader(Key::Sign);
        for pin in [
            "",
            "ABC12",
            "ABCDEFGH123456789",
            "PASS-WORD",
            testing::AUTH_PIN,
        ] {
            let result = jpki_sign(&mut reader, &KeyType::Sign, pin, &[testing::digest_info(1)]);
            assert!(result.is_err(), "pin {:?}", pin);
        }
        let mut jpki = reader.jpki_ap().unwrap();
        assert_eq!(jpki.read_pin(&KeyType::Sign).unwrap(), 5);
    }

    #[test]
    fn test_jpki_sign_accepts_lowercase_sign_password() {
        let mut reader = testing::reader(Key::Sign);
        let result = jpki_sign(
            &mut reader,
            &KeyType::Sign,
            "signature",
            &[testing::digest_info(1)],
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_jpki_sign_wrong_pin() {
        let mut reader = testing::reader(Key::Auth);
        let err = jpki_sign(
            &mut reader,
            &KeyType::Auth,
            "0000",
            &[testing::digest_info(1)],
        );
        assert!(err.is_err());
    }
}
