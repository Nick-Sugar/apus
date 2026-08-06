//! QUIC パケットヘッダ (RFC 9000 §17)。
//!
//! ヘッダ保護 (RFC 9001 §5.4) によりパケット番号長は保護解除まで読めない。そのため
//! 復号は 2 段階に分かれる。
//!
//! 1. [`decode_protected_header`] で不変部分とパケット番号フィールドの位置を得る。
//! 2. 保護を外してから [`decode_packet_number`] でパケット番号を確定する。

use crate::domain::errors::CodecError;
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::packet_numbers::PacketNumber;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// QUIC バージョン 1 (RFC 9000)。
pub const VERSION_1: u32 = 0x0000_0001;

/// バージョンネゴシエーションを示す予約値。
pub const VERSION_NEGOTIATION: u32 = 0x0000_0000;

/// ヘッダ形式ビット。1 なら Long ヘッダ。
const BIT_LONG_HEADER: u8 = 0x80;

/// 固定ビット。QUIC v1 では常に 1 (RFC 9000 §17.2)。
const BIT_FIXED: u8 = 0x40;

/// Short ヘッダの鍵フェーズビット。
const BIT_KEY_PHASE: u8 = 0x04;

/// Short ヘッダのスピンビット。
const BIT_SPIN: u8 = 0x20;

/// パケット番号長を表す下位 2 ビット。
const MASK_PACKET_NUMBER_LEN: u8 = 0x03;

/// Long ヘッダのパケット種別を表す 2 ビット。
const MASK_LONG_PACKET_TYPE: u8 = 0x30;

/// Retry 完全性タグの長さ。
pub const RETRY_INTEGRITY_TAG_LEN: usize = 16;

/// Long ヘッダの Length フィールドに使う固定幅。
///
/// 仕様は最短形を要求しない (RFC 9000 §16)。幅を固定するとペイロードを書く前に
/// ヘッダ長が確定するため、パディング量を正確に計算でき、書き直しも不要になる。
/// 4 バイトあれば 2^30 - 1 まで表現でき、UDP データグラムの上限を十分に上回る。
pub const LENGTH_FIELD_LEN: usize = 4;

/// パケット種別。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PacketType {
    /// Initial (Long ヘッダ 0x00)。
    Initial,
    /// 0-RTT (Long ヘッダ 0x01)。
    ZeroRtt,
    /// Handshake (Long ヘッダ 0x02)。
    Handshake,
    /// Retry (Long ヘッダ 0x03)。
    Retry,
    /// Version Negotiation (バージョン 0)。
    VersionNegotiation,
    /// 1-RTT (Short ヘッダ)。
    OneRtt,
}

impl PacketType {
    /// パケット番号フィールドを持つ種別かを判定する。
    pub const fn carries_packet_number(self) -> bool {
        !matches!(self, Self::Retry | Self::VersionNegotiation)
    }

    /// Long ヘッダの 2 ビット種別値へ変換する。
    const fn to_long_bits(self) -> Option<u8> {
        let bits = match self {
            Self::Initial => 0x00,
            Self::ZeroRtt => 0x10,
            Self::Handshake => 0x20,
            Self::Retry => 0x30,
            _ => return None,
        };
        Some(bits)
    }

    /// Long ヘッダの 2 ビット種別値から復元する。
    const fn from_long_bits(first_byte: u8) -> Self {
        match first_byte & MASK_LONG_PACKET_TYPE {
            0x00 => Self::Initial,
            0x10 => Self::ZeroRtt,
            0x20 => Self::Handshake,
            _ => Self::Retry,
        }
    }
}

/// ヘッダ保護を外す前に確定できる情報。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProtectedHeader<'a> {
    /// パケット種別。
    pub packet_type: PacketType,
    /// QUIC バージョン。Short ヘッダでは [`VERSION_1`] を仮定する。
    pub version: u32,
    /// 宛先コネクション ID。
    pub destination_connection_id: ConnectionId,
    /// 送信元コネクション ID。Short ヘッダでは空。
    pub source_connection_id: ConnectionId,
    /// Initial のアドレス検証トークン。
    pub token: &'a [u8],
    /// パケット番号フィールドの開始位置 (パケット先頭からのオフセット)。
    pub packet_number_offset: usize,
    /// パケット番号とペイロードを合わせた長さ。
    pub remainder_len: usize,
}

impl ProtectedHeader<'_> {
    /// パケット番号を含むペイロード部分の終端位置を返す。
    pub const fn to_packet_end(&self) -> usize {
        self.packet_number_offset + self.remainder_len
    }
}

/// パケット先頭からヘッダを読み、保護解除に必要な位置情報を返す。
///
/// `local_connection_id_len` は自分が使っているコネクション ID の長さ。Short ヘッダは
/// 長さフィールドを持たないため、受信側がこの値を知っている必要がある。
pub fn decode_protected_header(
    packet: &[u8],
    local_connection_id_len: usize,
) -> Result<ProtectedHeader<'_>, CodecError> {
    let first_byte = *packet.first().ok_or(CodecError::UnexpectedEnd)?;
    if first_byte & BIT_LONG_HEADER == 0 {
        return decode_short_header(packet, local_connection_id_len);
    }
    decode_long_header(packet)
}

/// Short ヘッダ (1-RTT) を読む。
fn decode_short_header(
    packet: &[u8],
    local_connection_id_len: usize,
) -> Result<ProtectedHeader<'_>, CodecError> {
    let mut reader = Reader::new(packet);
    let first_byte = reader.read_u8()?;
    if first_byte & BIT_FIXED == 0 {
        return Err(CodecError::MalformedField);
    }
    let destination_connection_id =
        ConnectionId::try_from_slice(reader.read_bytes(local_connection_id_len)?)?;
    let packet_number_offset = reader.to_position();
    Ok(ProtectedHeader {
        packet_type: PacketType::OneRtt,
        version: VERSION_1,
        destination_connection_id,
        source_connection_id: ConnectionId::EMPTY,
        token: &[],
        packet_number_offset,
        remainder_len: reader.measure_remaining(),
    })
}

/// Long ヘッダを読む。
fn decode_long_header(packet: &[u8]) -> Result<ProtectedHeader<'_>, CodecError> {
    let mut reader = Reader::new(packet);
    let first_byte = reader.read_u8()?;
    let version = reader.read_u32()?;
    let destination_connection_id = read_connection_id(&mut reader)?;
    let source_connection_id = read_connection_id(&mut reader)?;

    if version == VERSION_NEGOTIATION {
        return Ok(ProtectedHeader {
            packet_type: PacketType::VersionNegotiation,
            version,
            destination_connection_id,
            source_connection_id,
            token: &[],
            packet_number_offset: reader.to_position(),
            remainder_len: reader.measure_remaining(),
        });
    }

    if first_byte & BIT_FIXED == 0 {
        return Err(CodecError::MalformedField);
    }
    let packet_type = PacketType::from_long_bits(first_byte);
    let token = if packet_type == PacketType::Initial {
        reader.read_length_prefixed()?
    } else {
        &[]
    };
    finish_long_header(
        reader,
        packet_type,
        version,
        destination_connection_id,
        source_connection_id,
        token,
    )
}

/// Long ヘッダの末尾 (Length フィールド、または Retry のトークン) を読み切る。
fn finish_long_header<'a>(
    mut reader: Reader<'a>,
    packet_type: PacketType,
    version: u32,
    destination_connection_id: ConnectionId,
    source_connection_id: ConnectionId,
    token: &'a [u8],
) -> Result<ProtectedHeader<'a>, CodecError> {
    // Retry は Length もパケット番号も持たない。残り全体がトークンとタグ。
    let remainder_len = if packet_type == PacketType::Retry {
        reader.measure_remaining()
    } else {
        let declared = reader.read_var_int()?.to_u64();
        let declared = usize::try_from(declared).map_err(|_| CodecError::MalformedField)?;
        if declared > reader.measure_remaining() {
            return Err(CodecError::UnexpectedEnd);
        }
        declared
    };
    Ok(ProtectedHeader {
        packet_type,
        version,
        destination_connection_id,
        source_connection_id,
        token,
        packet_number_offset: reader.to_position(),
        remainder_len,
    })
}

/// 1 バイトの長さフィールドが前置されたコネクション ID を読む。
fn read_connection_id(reader: &mut Reader<'_>) -> Result<ConnectionId, CodecError> {
    let len = usize::from(reader.read_u8()?);
    ConnectionId::try_from_slice(reader.read_bytes(len)?)
}

/// 保護解除済みの先頭バイトからパケット番号長を求める。
pub const fn measure_packet_number_len(first_byte: u8) -> usize {
    (first_byte & MASK_PACKET_NUMBER_LEN) as usize + 1
}

/// 保護解除済みのパケット番号フィールドを完全な番号へ復元する。
pub fn decode_packet_number(
    first_byte: u8,
    field: &[u8],
    largest_acknowledged: Option<PacketNumber>,
) -> Result<PacketNumber, CodecError> {
    let len = measure_packet_number_len(first_byte);
    let bytes = field.get(..len).ok_or(CodecError::UnexpectedEnd)?;
    let truncated = bytes.iter().fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
    Ok(PacketNumber::decode_from_truncated(largest_acknowledged, truncated, len))
}

/// Retry パケット (RFC 9000 §17.2.5)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RetryPacket<'a> {
    /// サーバが発行したアドレス検証トークン。
    pub token: &'a [u8],
    /// 完全性タグ。
    pub integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
    /// タグを除いたパケット全体。タグ検証の入力になる。
    pub without_tag: &'a [u8],
}

/// Retry パケットの本体を読む。
pub fn decode_retry_packet<'a>(
    packet: &'a [u8],
    header: &ProtectedHeader<'a>,
) -> Result<RetryPacket<'a>, CodecError> {
    if header.packet_type != PacketType::Retry {
        return Err(CodecError::MalformedField);
    }
    let split = packet.len().checked_sub(RETRY_INTEGRITY_TAG_LEN).ok_or(CodecError::UnexpectedEnd)?;
    if split < header.packet_number_offset {
        return Err(CodecError::UnexpectedEnd);
    }
    let mut integrity_tag = [0u8; RETRY_INTEGRITY_TAG_LEN];
    integrity_tag.copy_from_slice(&packet[split..]);
    Ok(RetryPacket {
        token: &packet[header.packet_number_offset..split],
        integrity_tag,
        without_tag: &packet[..split],
    })
}

/// Version Negotiation パケットが提示するバージョン一覧を走査する。
pub fn iterate_offered_versions<'a>(
    packet: &'a [u8],
    header: &ProtectedHeader<'_>,
) -> VersionIterator<'a> {
    VersionIterator { reader: Reader::new(&packet[header.packet_number_offset..]) }
}

/// [`iterate_offered_versions`] の走査子。
#[derive(Clone, Debug)]
pub struct VersionIterator<'a> {
    reader: Reader<'a>,
}

impl Iterator for VersionIterator<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        self.reader.read_u32().ok()
    }
}

/// Long ヘッダの可変部分。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LongHeaderFields<'a> {
    /// パケット種別。
    pub packet_type: PacketType,
    /// QUIC バージョン。
    pub version: u32,
    /// 宛先コネクション ID。
    pub destination_connection_id: ConnectionId,
    /// 送信元コネクション ID。
    pub source_connection_id: ConnectionId,
    /// Initial のアドレス検証トークン。
    pub token: &'a [u8],
}

/// Long ヘッダを書き出し、パケット番号フィールドの開始位置を返す。
///
/// `payload_len` は AEAD タグを含めた保護後のペイロード長。
pub fn encode_long_header(
    fields: &LongHeaderFields<'_>,
    packet_number: PacketNumber,
    packet_number_len: usize,
    payload_len: usize,
    writer: &mut Writer<'_>,
) -> Result<usize, CodecError> {
    let type_bits = fields.packet_type.to_long_bits().ok_or(CodecError::MalformedField)?;
    if !(1..=4).contains(&packet_number_len) {
        return Err(CodecError::MalformedField);
    }
    writer.write_u8(BIT_LONG_HEADER | BIT_FIXED | type_bits | (packet_number_len as u8 - 1))?;
    writer.write_u32(fields.version)?;
    write_connection_id(writer, &fields.destination_connection_id)?;
    write_connection_id(writer, &fields.source_connection_id)?;
    if fields.packet_type == PacketType::Initial {
        writer.write_length_prefixed(fields.token)?;
    }
    writer.write_var_int_padded((packet_number_len + payload_len) as u64, LENGTH_FIELD_LEN)?;

    let packet_number_offset = writer.to_position();
    writer.write_truncated_u32(packet_number.truncate_to(packet_number_len), packet_number_len)?;
    Ok(packet_number_offset)
}

/// Short ヘッダを書き出し、パケット番号フィールドの開始位置を返す。
pub fn encode_short_header(
    destination_connection_id: &ConnectionId,
    key_phase: bool,
    spin: bool,
    packet_number: PacketNumber,
    packet_number_len: usize,
    writer: &mut Writer<'_>,
) -> Result<usize, CodecError> {
    if !(1..=4).contains(&packet_number_len) {
        return Err(CodecError::MalformedField);
    }
    let mut first_byte = BIT_FIXED | (packet_number_len as u8 - 1);
    if key_phase {
        first_byte |= BIT_KEY_PHASE;
    }
    if spin {
        first_byte |= BIT_SPIN;
    }
    writer.write_u8(first_byte)?;
    writer.write_bytes(destination_connection_id.as_slice())?;

    let packet_number_offset = writer.to_position();
    writer.write_truncated_u32(packet_number.truncate_to(packet_number_len), packet_number_len)?;
    Ok(packet_number_offset)
}

/// 1 バイトの長さフィールドを前置してコネクション ID を書く。
fn write_connection_id(
    writer: &mut Writer<'_>,
    connection_id: &ConnectionId,
) -> Result<(), CodecError> {
    writer.write_u8(connection_id.measure_len() as u8)?;
    writer.write_bytes(connection_id.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_connection_id(bytes: &[u8]) -> ConnectionId {
        ConnectionId::try_from_slice(bytes).expect("valid length")
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn reads_the_rfc_9001_client_initial_header() {
        // RFC 9001 A.2 の保護前ヘッダ。DCID=8394c8f03e515708, SCID 長 0, トークンなし,
        // Length=0x449e (1182), パケット番号 2 (2 バイト)。
        let header = decode_hex("c300000001088394c8f03e5157080000449e00000002");
        let mut packet = header.clone();
        packet.resize(header.len() + 1182 - 4, 0);

        let parsed = decode_protected_header(&packet, 0).expect("valid header");
        assert_eq!(parsed.packet_type, PacketType::Initial);
        assert_eq!(parsed.version, VERSION_1);
        assert_eq!(parsed.destination_connection_id.as_slice(), &decode_hex("8394c8f03e515708"));
        assert!(parsed.source_connection_id.is_empty());
        assert!(parsed.token.is_empty());
        assert_eq!(parsed.remainder_len, 1182);
        // 先頭バイト + バージョン 4 + DCID 長 1 + DCID 8 + SCID 長 1 + トークン長 1 + Length 2
        assert_eq!(parsed.packet_number_offset, 18);
    }

    #[test]
    fn round_trips_a_long_header() {
        let fields = LongHeaderFields {
            packet_type: PacketType::Handshake,
            version: VERSION_1,
            destination_connection_id: make_connection_id(&[1, 2, 3, 4]),
            source_connection_id: make_connection_id(&[5, 6]),
            token: &[],
        };
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        let number = PacketNumber::try_from_u64(0x1234).expect("in range");
        let offset = encode_long_header(&fields, number, 2, 20, &mut writer)
            .expect("buffer is large enough");
        // Length フィールドが宣言した 20 バイトのペイロードを実際に置く。
        writer.write_repeated(0xaa, 20).expect("room");
        let written = writer.to_position();

        let parsed = decode_protected_header(&buffer[..written], 0).expect("valid header");
        assert_eq!(parsed.packet_type, PacketType::Handshake);
        assert_eq!(parsed.destination_connection_id, fields.destination_connection_id);
        assert_eq!(parsed.source_connection_id, fields.source_connection_id);
        assert_eq!(parsed.packet_number_offset, offset);
        assert_eq!(parsed.remainder_len, 22);
    }

    #[test]
    fn round_trips_a_short_header() {
        let connection_id = make_connection_id(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        let number = PacketNumber::try_from_u64(7).expect("in range");
        let offset = encode_short_header(&connection_id, true, false, number, 1, &mut writer)
            .expect("room");
        writer.write_bytes(&[0u8; 10]).expect("room");
        let written = writer.to_position();

        let parsed = decode_protected_header(&buffer[..written], 4).expect("valid header");
        assert_eq!(parsed.packet_type, PacketType::OneRtt);
        assert_eq!(parsed.destination_connection_id, connection_id);
        assert_eq!(parsed.packet_number_offset, offset);
        assert_eq!(parsed.remainder_len, 11);
    }

    #[test]
    fn recovers_the_packet_number_from_the_header_field() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        let number = PacketNumber::try_from_u64(0xabcd).expect("in range");
        encode_short_header(&ConnectionId::EMPTY, false, false, number, 2, &mut writer)
            .expect("room");
        let written = writer.to_position();

        let first_byte = buffer[0];
        assert_eq!(measure_packet_number_len(first_byte), 2);
        let largest = PacketNumber::try_from_u64(0xab00).expect("in range");
        let decoded = decode_packet_number(first_byte, &buffer[1..written], Some(largest))
            .expect("field is long enough");
        assert_eq!(decoded, number);
    }

    #[test]
    fn rejects_a_header_with_the_fixed_bit_cleared() {
        // 固定ビットが 0 のパケットは QUIC v1 では不正 (RFC 9000 §17.2)。
        let packet = [0x00u8, 0, 0, 0, 1, 0, 0];
        assert_eq!(decode_protected_header(&packet, 0), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_length_field_longer_than_the_packet() {
        // Length=100 だが残りは 2 バイトしかない。
        let packet = decode_hex("c00000000100004064aabb");
        assert_eq!(decode_protected_header(&packet, 0), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn reads_a_version_negotiation_packet() {
        let mut packet = vec![0x80u8, 0, 0, 0, 0, 0x02, 0xaa, 0xbb, 0x00];
        packet.extend_from_slice(&VERSION_1.to_be_bytes());
        packet.extend_from_slice(&0x5a6a_7a8au32.to_be_bytes());

        let header = decode_protected_header(&packet, 0).expect("valid header");
        assert_eq!(header.packet_type, PacketType::VersionNegotiation);
        assert_eq!(header.destination_connection_id.as_slice(), &[0xaa, 0xbb]);
        let offered: Vec<u32> = iterate_offered_versions(&packet, &header).collect();
        assert_eq!(offered, vec![VERSION_1, 0x5a6a_7a8a]);
    }

    #[test]
    fn splits_a_retry_packet_from_its_integrity_tag() {
        // RFC 9001 A.4 の Retry パケット。
        let packet = decode_hex(
            "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
        );
        let header = decode_protected_header(&packet, 0).expect("valid header");
        assert_eq!(header.packet_type, PacketType::Retry);

        let retry = decode_retry_packet(&packet, &header).expect("valid retry");
        assert_eq!(retry.token, b"token");
        assert_eq!(
            retry.integrity_tag.to_vec(),
            decode_hex("04a265ba2eff4d829058fb3f0f2496ba")
        );
        assert_eq!(retry.without_tag, &packet[..packet.len() - RETRY_INTEGRITY_TAG_LEN]);
    }

    #[test]
    fn rejects_a_packet_number_length_outside_one_to_four() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        let number = PacketNumber::ZERO;
        assert_eq!(
            encode_short_header(&ConnectionId::EMPTY, false, false, number, 5, &mut writer),
            Err(CodecError::MalformedField)
        );
    }
}
