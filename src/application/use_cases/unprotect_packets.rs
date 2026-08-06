//! ユースケース: 受信した QUIC パケットの保護を外す。
//!
//! [`protect_packets`] の逆順で処理する。
//!
//! 1. 保護されたままのヘッダを読み、パケット番号フィールドの位置を得る。
//! 2. 暗号文から標本を取ってヘッダ保護を外し、パケット番号長を確定する。
//! 3. パケット番号を復元する。
//! 4. ヘッダを AAD として AEAD を検証・復号する。
//!
//! バッファはその場で書き換わる。復号後の平文はバッファ内の範囲として返す。
//!
//! [`protect_packets`]: super::protect_packets

use crate::domain::errors::{CodecError, Error, Result};
use crate::domain::values::packet_numbers::PacketNumber;
use crate::infrastructure::codecs::packets::{
    PacketType, decode_packet_number, decode_protected_header, measure_packet_number_len,
};
use crate::infrastructure::crypto::packet_keys::{
    MASK_LEN, PacketKeys, SAMPLE_LEN, toggle_header_protection,
};

/// 保護を外した結果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnprotectedPacket {
    /// 復元したパケット番号。
    pub packet_number: PacketNumber,
    /// 平文ペイロードの開始位置 (パケット先頭からのオフセット)。
    pub payload_start: usize,
    /// 平文ペイロードの長さ。
    pub payload_len: usize,
    /// このパケット全体の長さ。1 つの UDP データグラムに複数のパケットが
    /// 詰め込まれている場合 (コアレス)、次のパケットはここから始まる。
    pub packet_len: usize,
}

impl UnprotectedPacket {
    /// 平文ペイロードを借用する。
    pub fn peek_payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_start..self.payload_start + self.payload_len]
    }
}

/// 1 つの QUIC パケットの保護を外す。
///
/// `packet` はデータグラムの先頭 (またはコアレスされた次のパケットの先頭) を指す。
/// `local_connection_id_len` は自分が使っているコネクション ID の長さ。
pub fn unprotect_packet(
    keys: &PacketKeys,
    packet: &mut [u8],
    local_connection_id_len: usize,
    largest_acknowledged: Option<PacketNumber>,
) -> Result<UnprotectedPacket> {
    let (packet_number_offset, packet_end) =
        locate_protected_fields(packet, local_connection_id_len)?;
    let packet_number_len = remove_header_protection(keys, packet, packet_number_offset)?;

    let header_len = packet_number_offset + packet_number_len;
    let packet_number = decode_packet_number(
        packet[0],
        &packet[packet_number_offset..],
        largest_acknowledged,
    )?;

    let (header, remainder) = packet.split_at_mut(header_len);
    let ciphertext_len = packet_end - header_len;
    let ciphertext =
        remainder.get_mut(..ciphertext_len).ok_or(Error::Codec(CodecError::UnexpectedEnd))?;
    let payload_len = keys.unprotect_payload(packet_number, header, ciphertext)?;

    Ok(UnprotectedPacket {
        packet_number,
        payload_start: header_len,
        payload_len,
        packet_len: packet_end,
    })
}

/// ヘッダを読み、パケット番号フィールドの位置とパケット終端を求める。
fn locate_protected_fields(
    packet: &[u8],
    local_connection_id_len: usize,
) -> Result<(usize, usize)> {
    let header = decode_protected_header(packet, local_connection_id_len)?;
    if !header.packet_type.carries_packet_number() {
        return Err(Error::Codec(CodecError::MalformedField));
    }
    if header.packet_type == PacketType::OneRtt {
        // Short ヘッダには Length フィールドがないため、残り全体が 1 パケット。
        return Ok((header.packet_number_offset, packet.len()));
    }
    Ok((header.packet_number_offset, header.to_packet_end()))
}

/// ヘッダ保護を外し、確定したパケット番号長を返す。
fn remove_header_protection(
    keys: &PacketKeys,
    packet: &mut [u8],
    packet_number_offset: usize,
) -> Result<usize> {
    let sample_start = packet_number_offset + 4;
    let sample = packet
        .get(sample_start..sample_start + SAMPLE_LEN)
        .ok_or(Error::Codec(CodecError::UnexpectedEnd))?;
    let mask: [u8; MASK_LEN] = keys.derive_header_mask(sample)?;

    // 先頭バイトを先に戻さないとパケット番号長が分からない。
    let mut first_byte = packet[0];
    let mut empty: [u8; 0] = [];
    toggle_header_protection(&mask, &mut first_byte, &mut empty);
    let packet_number_len = measure_packet_number_len(first_byte);

    packet[0] = first_byte;
    let field = packet
        .get_mut(packet_number_offset..packet_number_offset + packet_number_len)
        .ok_or(Error::Codec(CodecError::UnexpectedEnd))?;
    for (slot, byte) in field.iter_mut().zip(&mask[1..]) {
        *slot ^= byte;
    }
    Ok(packet_number_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::protect_packets::{
        protect_long_packet, protect_short_packet,
    };
    use crate::domain::errors::CryptoError;
    use crate::domain::values::connection_ids::ConnectionId;
    use crate::infrastructure::codecs::frames::{Frame, FrameIterator, StreamFrame};
    use crate::infrastructure::codecs::packets::{LongHeaderFields, VERSION_1};
    use crate::domain::values::stream_ids::StreamId;
    use crate::infrastructure::crypto::aeads::AeadAlgorithm;
    use crate::infrastructure::crypto::packet_keys::derive_initial_secrets;

    const SAMPLE_CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn make_keys() -> PacketKeys {
        let secrets = derive_initial_secrets(&SAMPLE_CONNECTION_ID).expect("valid labels");
        PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels")
    }

    fn make_initial_fields() -> LongHeaderFields<'static> {
        LongHeaderFields {
            packet_type: PacketType::Initial,
            version: VERSION_1,
            destination_connection_id: ConnectionId::try_from_slice(&SAMPLE_CONNECTION_ID)
                .expect("valid length"),
            source_connection_id: ConnectionId::EMPTY,
            token: &[],
        }
    }

    #[test]
    fn round_trips_a_client_initial_packet() {
        let keys = make_keys();
        let fields = make_initial_fields();
        let packet_number = PacketNumber::try_from_u64(2).expect("in range");
        let frames = [Frame::Crypto { offset: 0, data: b"client hello bytes" }];

        let mut buffer = [0u8; 1500];
        let written = protect_long_packet(
            &fields,
            &keys,
            packet_number,
            None,
            &frames,
            Some(1200),
            &mut buffer,
        )
        .expect("room");

        let opened = unprotect_packet(&keys, &mut buffer[..written], 0, None).expect("valid tag");
        assert_eq!(opened.packet_number, packet_number);
        assert_eq!(opened.packet_len, 1200);

        let payload = opened.peek_payload(&buffer);
        let decoded: Vec<Frame<'_>> =
            FrameIterator::new(payload).map(|frame| frame.expect("valid frame")).collect();
        assert_eq!(decoded[0], frames[0]);
        // 残りは 1200 バイトまでのパディング。
        assert!(matches!(decoded[1], Frame::Padding(_)));
    }

    #[test]
    fn round_trips_a_one_rtt_packet() {
        let keys = make_keys();
        let connection_id = ConnectionId::try_from_slice(&[9, 8, 7, 6]).expect("valid length");
        let packet_number = PacketNumber::try_from_u64(1234).expect("in range");
        let stream_id = StreamId::try_from_u64(4).expect("in range");
        let frames = [Frame::Stream(StreamFrame {
            stream_id,
            offset: 0,
            data: b"webtransport payload",
            fin: true,
        })];

        let mut buffer = [0u8; 256];
        let written = protect_short_packet(
            &connection_id,
            true,
            &keys,
            packet_number,
            Some(PacketNumber::try_from_u64(1200).expect("in range")),
            &frames,
            &mut buffer,
        )
        .expect("room");

        let opened = unprotect_packet(
            &keys,
            &mut buffer[..written],
            connection_id.measure_len(),
            Some(PacketNumber::try_from_u64(1200).expect("in range")),
        )
        .expect("valid tag");
        assert_eq!(opened.packet_number, packet_number);

        let payload = opened.peek_payload(&buffer);
        let decoded: Vec<Frame<'_>> =
            FrameIterator::new(payload).map(|frame| frame.expect("valid frame")).collect();
        assert_eq!(decoded[0], frames[0]);
    }

    #[test]
    fn rejects_a_packet_whose_payload_was_altered() {
        let keys = make_keys();
        let fields = make_initial_fields();
        let mut buffer = [0u8; 1500];
        let written = protect_long_packet(
            &fields,
            &keys,
            PacketNumber::ZERO,
            None,
            &[Frame::Ping],
            Some(1200),
            &mut buffer,
        )
        .expect("room");

        buffer[written - 1] ^= 0x01;
        assert_eq!(
            unprotect_packet(&keys, &mut buffer[..written], 0, None),
            Err(Error::Crypto(CryptoError::AuthenticationFailed))
        );
    }

    #[test]
    fn rejects_a_packet_whose_header_was_altered() {
        let keys = make_keys();
        let fields = make_initial_fields();
        let mut buffer = [0u8; 1500];
        let written = protect_long_packet(
            &fields,
            &keys,
            PacketNumber::ZERO,
            None,
            &[Frame::Ping],
            Some(1200),
            &mut buffer,
        )
        .expect("room");

        // 送信元コネクション ID 長のバイトは AAD に含まれるため改変を検出できる。
        buffer[13] ^= 0x01;
        assert!(unprotect_packet(&keys, &mut buffer[..written], 0, None).is_err());
    }

    #[test]
    fn refuses_to_unprotect_a_retry_packet() {
        // Retry はパケット番号を持たず、保護もされない。
        let packet = b"\xff\x00\x00\x00\x01\x00\x00token0123456789abcdef";
        let mut buffer = packet.to_vec();
        let keys = make_keys();
        assert_eq!(
            unprotect_packet(&keys, &mut buffer, 0, None),
            Err(Error::Codec(CodecError::MalformedField))
        );
    }
}
