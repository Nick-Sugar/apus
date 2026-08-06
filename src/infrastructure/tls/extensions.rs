//! TLS 拡張 (RFC 8446 §4.2 と関連 RFC)。
//!
//! 共通の形は `型 (2) || 長さ (2) || 内容`。長さフィールドが入れ子になるため、書き出しは
//! 「場所を空けて後から埋める」方式で統一する ([`reserve_length`] / [`backfill_length`])。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// 拡張型 (IANA TLS ExtensionType Values)。
pub mod extension_types {
    /// SNI (RFC 6066)。
    pub const SERVER_NAME: u16 = 0;
    /// 対応する鍵共有グループ。
    pub const SUPPORTED_GROUPS: u16 = 10;
    /// 対応する署名アルゴリズム。
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    /// ALPN (RFC 7301)。
    pub const APPLICATION_LAYER_PROTOCOL_NEGOTIATION: u16 = 16;
    /// 対応する TLS バージョン。
    pub const SUPPORTED_VERSIONS: u16 = 43;
    /// PSK の鍵交換モード。
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    /// 鍵共有。
    pub const KEY_SHARE: u16 = 51;
    /// QUIC トランスポートパラメータ (RFC 9001 §8.2)。
    pub const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
}

/// 鍵共有グループ (IANA TLS Supported Groups)。
pub mod named_groups {
    /// X25519。本実装が対応する唯一のグループ。
    pub const X25519: u16 = 0x001d;
    /// NIST P-256。相手が提示しうるため識別子だけ持つ。
    pub const SECP256R1: u16 = 0x0017;
}

/// 署名アルゴリズム (RFC 8446 §4.2.3)。
pub mod signature_schemes {
    /// ECDSA over P-256 with SHA-256。
    pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
    /// RSASSA-PSS with SHA-256。
    pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    /// RSASSA-PSS with SHA-384。
    pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    /// RSASSA-PSS with SHA-512。
    pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;
    /// Ed25519。
    pub const ED25519: u16 = 0x0807;
}

/// TLS 1.3 のバージョン値。
pub const VERSION_TLS13: u16 = 0x0304;

/// TLS 1.2 のバージョン値。TLS 1.3 では互換のため固定値として書く場所がある。
pub const VERSION_TLS12: u16 = 0x0303;

/// SNI の `host_name` 型。
const NAME_TYPE_HOST: u8 = 0;

/// PSK の `psk_dhe_ke` モード。
const PSK_MODE_DHE: u8 = 1;

/// X25519 の公開鍵長。
pub const X25519_KEY_LEN: usize = 32;

/// 復号したひとつの拡張。内容は入力バッファを借用する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extension<'a> {
    /// 拡張型。
    pub extension_type: u16,
    /// 内容。
    pub data: &'a [u8],
}

/// 2 バイトの長さフィールドの場所を空け、その位置を返す。
pub fn reserve_length(writer: &mut Writer<'_>) -> Result<usize, CodecError> {
    let position = writer.to_position();
    writer.write_u16(0)?;
    Ok(position)
}

/// 空けておいた長さフィールドに、そこから現在位置までの長さを書き込む。
pub fn backfill_length(writer: &mut Writer<'_>, position: usize) -> Result<(), CodecError> {
    let body_len = writer.to_position() - position - 2;
    let body_len = u16::try_from(body_len).map_err(|_| CodecError::MalformedField)?;
    writer.overwrite_at(position, &body_len.to_be_bytes())
}

/// 拡張ひとつを、内容の書き出しを閉包に委ねて書く。
fn write_extension<F>(
    writer: &mut Writer<'_>,
    extension_type: u16,
    write_body: F,
) -> Result<(), CodecError>
where
    F: FnOnce(&mut Writer<'_>) -> Result<(), CodecError>,
{
    writer.write_u16(extension_type)?;
    let length_position = reserve_length(writer)?;
    write_body(writer)?;
    backfill_length(writer, length_position)
}

/// SNI 拡張を書く (RFC 6066 §3)。
pub fn write_server_name(host: &str, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    write_extension(writer, extension_types::SERVER_NAME, |body| {
        let list_position = reserve_length(body)?;
        body.write_u8(NAME_TYPE_HOST)?;
        let name_position = reserve_length(body)?;
        body.write_bytes(host.as_bytes())?;
        backfill_length(body, name_position)?;
        backfill_length(body, list_position)
    })
}

/// クライアント側の supported_versions を書く。TLS 1.3 のみを提示する。
pub fn write_supported_versions(writer: &mut Writer<'_>) -> Result<(), CodecError> {
    write_extension(writer, extension_types::SUPPORTED_VERSIONS, |body| {
        // このリストだけ長さが 1 バイト。
        body.write_u8(2)?;
        body.write_u16(VERSION_TLS13)
    })
}

/// supported_groups を書く。X25519 のみを提示する。
pub fn write_supported_groups(writer: &mut Writer<'_>) -> Result<(), CodecError> {
    write_extension(writer, extension_types::SUPPORTED_GROUPS, |body| {
        let list_position = reserve_length(body)?;
        body.write_u16(named_groups::X25519)?;
        backfill_length(body, list_position)
    })
}

/// signature_algorithms を書く。
///
/// サーバ証明書の署名検証に使えるアルゴリズムだけを提示する。
pub fn write_signature_algorithms(
    schemes: &[u16],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_extension(writer, extension_types::SIGNATURE_ALGORITHMS, |body| {
        let list_position = reserve_length(body)?;
        for scheme in schemes {
            body.write_u16(*scheme)?;
        }
        backfill_length(body, list_position)
    })
}

/// ALPN を書く (RFC 7301)。HTTP/3 では `"h3"` を提示する。
pub fn write_alpn(protocols: &[&str], writer: &mut Writer<'_>) -> Result<(), CodecError> {
    write_extension(
        writer,
        extension_types::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
        |body| {
            let list_position = reserve_length(body)?;
            for protocol in protocols {
                let len = u8::try_from(protocol.len()).map_err(|_| CodecError::MalformedField)?;
                body.write_u8(len)?;
                body.write_bytes(protocol.as_bytes())?;
            }
            backfill_length(body, list_position)
        },
    )
}

/// クライアント側の key_share を書く。X25519 の公開鍵ひとつを載せる。
pub fn write_key_share(
    public_key: &[u8; X25519_KEY_LEN],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_extension(writer, extension_types::KEY_SHARE, |body| {
        let list_position = reserve_length(body)?;
        body.write_u16(named_groups::X25519)?;
        let key_position = reserve_length(body)?;
        body.write_bytes(public_key)?;
        backfill_length(body, key_position)?;
        backfill_length(body, list_position)
    })
}

/// psk_key_exchange_modes を書く。
///
/// TLS 1.3 のサーバは PSK を使わない場合でもこの拡張を要求することがある。
pub fn write_psk_key_exchange_modes(writer: &mut Writer<'_>) -> Result<(), CodecError> {
    write_extension(writer, extension_types::PSK_KEY_EXCHANGE_MODES, |body| {
        body.write_u8(1)?;
        body.write_u8(PSK_MODE_DHE)
    })
}

/// QUIC トランスポートパラメータ拡張を書く (RFC 9001 §8.2)。
pub fn write_quic_transport_parameters(
    encoded: &[u8],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_extension(writer, extension_types::QUIC_TRANSPORT_PARAMETERS, |body| {
        body.write_bytes(encoded)
    })
}

/// 拡張リストを順に取り出す走査子。
#[derive(Clone, Debug)]
pub struct ExtensionIterator<'a> {
    reader: Reader<'a>,
}

impl<'a> ExtensionIterator<'a> {
    /// 全体長フィールドを読んでから走査を始める。
    pub fn new(reader: &mut Reader<'a>) -> Result<Self, CodecError> {
        let total_len = usize::from(reader.read_u16()?);
        Ok(Self { reader: Reader::new(reader.read_bytes(total_len)?) })
    }

    /// 全体長フィールドを持たないバイト列をそのまま走査する。
    pub const fn from_body(body: &'a [u8]) -> Self {
        Self { reader: Reader::new(body) }
    }
}

impl<'a> Iterator for ExtensionIterator<'a> {
    type Item = Result<Extension<'a>, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(self.read_extension())
    }
}

impl<'a> ExtensionIterator<'a> {
    /// 拡張ひとつを読む。
    fn read_extension(&mut self) -> Result<Extension<'a>, CodecError> {
        let extension_type = self.reader.read_u16()?;
        let len = usize::from(self.reader.read_u16()?);
        Ok(Extension { extension_type, data: self.reader.read_bytes(len)? })
    }
}

/// 拡張リストから指定した型を探す。
pub fn find_extension<'a>(
    extensions: ExtensionIterator<'a>,
    extension_type: u16,
) -> Result<Option<&'a [u8]>, CodecError> {
    for extension in extensions {
        let extension = extension?;
        if extension.extension_type == extension_type {
            return Ok(Some(extension.data));
        }
    }
    Ok(None)
}

/// ServerHello の supported_versions から選ばれたバージョンを読む。
pub fn read_selected_version(data: &[u8]) -> Result<u16, CodecError> {
    let mut reader = Reader::new(data);
    let version = reader.read_u16()?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(version)
}

/// ServerHello の key_share からグループと公開鍵を読む。
pub fn read_server_key_share(data: &[u8]) -> Result<(u16, &[u8]), CodecError> {
    let mut reader = Reader::new(data);
    let group = reader.read_u16()?;
    let len = usize::from(reader.read_u16()?);
    let key = reader.read_bytes(len)?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok((group, key))
}

/// HelloRetryRequest の key_share から、サーバが要求するグループを読む。
pub fn read_requested_group(data: &[u8]) -> Result<u16, CodecError> {
    let mut reader = Reader::new(data);
    let group = reader.read_u16()?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(group)
}

/// EncryptedExtensions の ALPN から、選ばれたプロトコルを読む。
pub fn read_selected_protocol(data: &[u8]) -> Result<&[u8], CodecError> {
    let mut reader = Reader::new(data);
    let list_len = usize::from(reader.read_u16()?);
    let mut list = Reader::new(reader.read_bytes(list_len)?);
    let protocol_len = usize::from(list.read_u8()?);
    let protocol = list.read_bytes(protocol_len)?;
    if !list.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ひとつの拡張を書き、型と内容を取り出す。
    fn write_and_read<F>(write: F) -> (u16, Vec<u8>)
    where
        F: FnOnce(&mut Writer<'_>) -> Result<(), CodecError>,
    {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write(&mut writer).expect("room");
        let written = writer.to_position();

        let mut extensions = ExtensionIterator::from_body(&buffer[..written]);
        let extension = extensions.next().expect("one extension").expect("valid");
        assert!(extensions.next().is_none());
        (extension.extension_type, extension.data.to_vec())
    }

    #[test]
    fn writes_the_server_name_in_the_nested_list_form() {
        let (extension_type, data) = write_and_read(|writer| write_server_name("example.com", writer));
        assert_eq!(extension_type, extension_types::SERVER_NAME);
        // list_len(2) || type(1) || name_len(2) || "example.com"
        assert_eq!(data[0..2], [0x00, 0x0e]);
        assert_eq!(data[2], NAME_TYPE_HOST);
        assert_eq!(data[3..5], [0x00, 0x0b]);
        assert_eq!(&data[5..], b"example.com");
    }

    #[test]
    fn offers_only_tls13_in_supported_versions() {
        let (extension_type, data) = write_and_read(write_supported_versions);
        assert_eq!(extension_type, extension_types::SUPPORTED_VERSIONS);
        assert_eq!(data, vec![0x02, 0x03, 0x04]);
    }

    #[test]
    fn offers_only_x25519_in_supported_groups() {
        let (extension_type, data) = write_and_read(write_supported_groups);
        assert_eq!(extension_type, extension_types::SUPPORTED_GROUPS);
        assert_eq!(data, vec![0x00, 0x02, 0x00, 0x1d]);
    }

    #[test]
    fn round_trips_a_key_share_through_the_server_form() {
        let public_key = [0x42u8; X25519_KEY_LEN];
        let (extension_type, data) = write_and_read(|writer| write_key_share(&public_key, writer));
        assert_eq!(extension_type, extension_types::KEY_SHARE);

        // クライアント形式はリスト。中身ひとつを取り出すとサーバ形式と同じ並びになる。
        let (group, key) = read_server_key_share(&data[2..]).expect("valid entry");
        assert_eq!(group, named_groups::X25519);
        assert_eq!(key, public_key);
    }

    #[test]
    fn writes_each_alpn_protocol_with_its_own_length() {
        let (extension_type, data) = write_and_read(|writer| write_alpn(&["h3", "h3-29"], writer));
        assert_eq!(extension_type, extension_types::APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
        assert_eq!(data, vec![0x00, 0x09, 0x02, b'h', b'3', 0x05, b'h', b'3', b'-', b'2', b'9']);
    }

    #[test]
    fn reads_the_protocol_the_server_selected() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        write_alpn(&["h3"], &mut writer).expect("room");
        let written = writer.to_position();

        let mut extensions = ExtensionIterator::from_body(&buffer[..written]);
        let extension = extensions.next().expect("one").expect("valid");
        assert_eq!(read_selected_protocol(extension.data).expect("valid"), b"h3");
    }

    #[test]
    fn carries_the_quic_transport_parameters_verbatim() {
        let encoded = [0x01u8, 0x02, 0x03, 0x04];
        let (extension_type, data) =
            write_and_read(|writer| write_quic_transport_parameters(&encoded, writer));
        assert_eq!(extension_type, extension_types::QUIC_TRANSPORT_PARAMETERS);
        assert_eq!(data, encoded);
    }

    #[test]
    fn walks_a_list_of_several_extensions() {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_supported_versions(&mut writer).expect("room");
        write_supported_groups(&mut writer).expect("room");
        write_psk_key_exchange_modes(&mut writer).expect("room");
        let written = writer.to_position();

        let types: Vec<u16> = ExtensionIterator::from_body(&buffer[..written])
            .map(|extension| extension.expect("valid").extension_type)
            .collect();
        assert_eq!(
            types,
            vec![
                extension_types::SUPPORTED_VERSIONS,
                extension_types::SUPPORTED_GROUPS,
                extension_types::PSK_KEY_EXCHANGE_MODES,
            ]
        );
    }

    #[test]
    fn finds_an_extension_by_type() {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_supported_groups(&mut writer).expect("room");
        write_supported_versions(&mut writer).expect("room");
        let written = writer.to_position();

        let found = find_extension(
            ExtensionIterator::from_body(&buffer[..written]),
            extension_types::SUPPORTED_VERSIONS,
        )
        .expect("valid")
        .expect("present");
        assert_eq!(read_selected_version(&found[1..]).expect("valid"), VERSION_TLS13);

        let missing =
            find_extension(ExtensionIterator::from_body(&buffer[..written]), extension_types::KEY_SHARE)
                .expect("valid");
        assert_eq!(missing, None);
    }

    #[test]
    fn reports_a_selected_version_with_trailing_bytes() {
        assert_eq!(read_selected_version(&[0x03, 0x04, 0x00]), Err(CodecError::MalformedField));
    }

    #[test]
    fn reports_a_key_share_whose_length_overruns_the_extension() {
        assert_eq!(
            read_server_key_share(&[0x00, 0x1d, 0x00, 0x20, 0x01]),
            Err(CodecError::UnexpectedEnd)
        );
    }

    #[test]
    fn reports_a_truncated_extension_header() {
        let mut extensions = ExtensionIterator::from_body(&[0x00, 0x2b, 0x00]);
        assert_eq!(extensions.next(), Some(Err(CodecError::UnexpectedEnd)));
    }
}
