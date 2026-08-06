//! ユースケース: 送信するフレーム列を 1 つの保護済み QUIC パケットに組み立てる。
//!
//! 手順は RFC 9001 §5.3, §5.4.1 のとおり。
//!
//! 1. ヘッダ長を先に確定させ、その後ろにフレーム列を書く。
//! 2. ヘッダを書く (Length フィールドは AEAD タグ込みの長さ)。
//! 3. AEAD でペイロードを保護する。ヘッダがそのまま AAD になる。
//! 4. 暗号文から標本を取り、ヘッダ保護マスクを適用する。
//!
//! 中間バッファを持たず、渡された 1 枚のバッファだけで完結する。ヘッダ長を先に
//! 確定できるのは Length フィールドを固定幅で書くため
//! ([`LENGTH_FIELD_LEN`])。

use crate::domain::errors::{CodecError, Error, Result};
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::packet_numbers::PacketNumber;
use crate::domain::values::var_ints::VarInt;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::frames::{Frame, encode_frame};
use crate::infrastructure::codecs::packets::{
    LENGTH_FIELD_LEN, LongHeaderFields, PacketType, encode_long_header, encode_short_header,
};
use crate::infrastructure::crypto::aeads::TAG_LEN;
use crate::infrastructure::crypto::packet_keys::{
    MASK_LEN, PacketKeys, SAMPLE_LEN, toggle_header_protection,
};

/// ヘッダ保護に必要な、パケット番号フィールド以降の最小バイト数 (RFC 9001 §5.4.2)。
const MINIMUM_SAMPLED_LEN: usize = 4 + SAMPLE_LEN;

/// Long ヘッダのパケットを組み立てて保護する。書き込んだ総バイト数を返す。
///
/// `pad_to` を指定すると PADDING フレームでその長さちょうどまで埋める。クライアントの
/// Initial パケットは 1200 バイト以上でなければならない (RFC 9000 §14.1)。
pub fn protect_long_packet(
    fields: &LongHeaderFields<'_>,
    keys: &PacketKeys,
    packet_number: PacketNumber,
    largest_acknowledged: Option<PacketNumber>,
    frames: &[Frame<'_>],
    pad_to: Option<usize>,
    destination: &mut [u8],
) -> Result<usize> {
    let packet_number_len = packet_number.measure_encoded_len(largest_acknowledged);
    let header_len = measure_long_header_len(fields, packet_number_len)?;
    let plaintext_len =
        write_payload(frames, header_len, pad_to, packet_number_len, destination)?;

    let mut writer = Writer::new(destination);
    let packet_number_offset = encode_long_header(
        fields,
        packet_number,
        packet_number_len,
        plaintext_len + TAG_LEN,
        &mut writer,
    )?;
    debug_assert_eq!(writer.to_position(), header_len);
    seal_and_mask(keys, packet_number, packet_number_offset, header_len, plaintext_len, destination)
}

/// Short ヘッダ (1-RTT) のパケットを組み立てて保護する。
pub fn protect_short_packet(
    destination_connection_id: &ConnectionId,
    key_phase: bool,
    keys: &PacketKeys,
    packet_number: PacketNumber,
    largest_acknowledged: Option<PacketNumber>,
    frames: &[Frame<'_>],
    destination: &mut [u8],
) -> Result<usize> {
    let packet_number_len = packet_number.measure_encoded_len(largest_acknowledged);
    let header_len = 1 + destination_connection_id.measure_len() + packet_number_len;
    let plaintext_len = write_payload(frames, header_len, None, packet_number_len, destination)?;

    let mut writer = Writer::new(destination);
    let packet_number_offset = encode_short_header(
        destination_connection_id,
        key_phase,
        false,
        packet_number,
        packet_number_len,
        &mut writer,
    )?;
    debug_assert_eq!(writer.to_position(), header_len);
    seal_and_mask(keys, packet_number, packet_number_offset, header_len, plaintext_len, destination)
}

/// ヘッダ領域の後ろにフレーム列を書き、平文の長さを返す。
fn write_payload(
    frames: &[Frame<'_>],
    header_len: usize,
    pad_to: Option<usize>,
    packet_number_len: usize,
    destination: &mut [u8],
) -> Result<usize> {
    let tail = destination.get_mut(header_len..).ok_or(Error::Codec(CodecError::BufferTooSmall))?;
    let mut writer = Writer::new(tail);
    for frame in frames {
        encode_frame(frame, &mut writer)?;
    }
    let written = writer.to_position();
    let padding = measure_padding(written, header_len, pad_to, packet_number_len);
    writer.write_repeated(0x00, padding)?;
    Ok(written + padding)
}

/// 最小サイズとヘッダ保護の要件を満たすための PADDING 量を求める。
fn measure_padding(
    written: usize,
    header_len: usize,
    pad_to: Option<usize>,
    packet_number_len: usize,
) -> usize {
    // まずヘッダ保護の標本を取れるだけの長さを確保する。
    let sampled = packet_number_len + written + TAG_LEN;
    let for_sampling = MINIMUM_SAMPLED_LEN.saturating_sub(sampled);

    let Some(target) = pad_to else {
        return for_sampling;
    };
    let projected = header_len + written + TAG_LEN;
    for_sampling.max(target.saturating_sub(projected))
}

/// AEAD とヘッダ保護を適用し、パケット全長を返す。
fn seal_and_mask(
    keys: &PacketKeys,
    packet_number: PacketNumber,
    packet_number_offset: usize,
    header_len: usize,
    plaintext_len: usize,
    destination: &mut [u8],
) -> Result<usize> {
    let (header, payload) = destination.split_at_mut(header_len);
    let sealed_len = keys.protect_payload(packet_number, header, payload, plaintext_len)?;
    let packet_len = header_len + sealed_len;

    let packet_number_len = header_len - packet_number_offset;
    apply_header_protection(keys, packet_number_offset, packet_number_len, destination)?;
    Ok(packet_len)
}

/// 暗号文から標本を取り、先頭バイトとパケット番号にマスクを適用する。
fn apply_header_protection(
    keys: &PacketKeys,
    packet_number_offset: usize,
    packet_number_len: usize,
    destination: &mut [u8],
) -> Result<()> {
    let sample_start = packet_number_offset + 4;
    let sample = destination
        .get(sample_start..sample_start + SAMPLE_LEN)
        .ok_or(Error::Codec(CodecError::BufferTooSmall))?;
    let mask: [u8; MASK_LEN] = keys.derive_header_mask(sample)?;

    let (first_byte_slot, rest) = destination.split_at_mut(1);
    let field_start = packet_number_offset - 1;
    let field = &mut rest[field_start..field_start + packet_number_len];
    toggle_header_protection(&mask, &mut first_byte_slot[0], field);
    Ok(())
}

/// Long ヘッダの長さを求める。Length フィールドが固定幅なので事前に確定できる。
fn measure_long_header_len(
    fields: &LongHeaderFields<'_>,
    packet_number_len: usize,
) -> Result<usize> {
    let token_len = if fields.packet_type == PacketType::Initial {
        let prefix = VarInt::measure_len_of(fields.token.len() as u64)
            .ok_or(Error::Codec(CodecError::VarIntOverflow))?;
        prefix + fields.token.len()
    } else {
        0
    };
    Ok(1 + 4
        + 1
        + fields.destination_connection_id.measure_len()
        + 1
        + fields.source_connection_id.measure_len()
        + token_len
        + LENGTH_FIELD_LEN
        + packet_number_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::codecs::packets::{VERSION_1, decode_protected_header};
    use crate::infrastructure::crypto::aeads::AeadAlgorithm;
    use crate::infrastructure::crypto::packet_keys::derive_initial_secrets;

    const SAMPLE_CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn make_initial_keys() -> PacketKeys {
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
    fn pads_a_client_initial_to_exactly_the_requested_size() {
        let keys = make_initial_keys();
        let fields = make_initial_fields();
        let frames = [Frame::Crypto { offset: 0, data: b"client hello" }];

        let mut buffer = [0u8; 1500];
        let written = protect_long_packet(
            &fields,
            &keys,
            PacketNumber::try_from_u64(2).expect("in range"),
            None,
            &frames,
            Some(1200),
            &mut buffer,
        )
        .expect("buffer is large enough");
        assert_eq!(written, 1200);
    }

    #[test]
    fn keeps_the_header_readable_after_protection_except_for_the_masked_bits() {
        let keys = make_initial_keys();
        let fields = make_initial_fields();
        let frames = [Frame::Ping];

        let mut buffer = [0u8; 1500];
        let written = protect_long_packet(
            &fields,
            &keys,
            PacketNumber::ZERO,
            None,
            &frames,
            Some(1200),
            &mut buffer,
        )
        .expect("room");

        // 保護されるのは先頭バイトの下位 4 ビットとパケット番号だけ。
        // コネクション ID や Length フィールドはそのまま読める。
        let header = decode_protected_header(&buffer[..written], 0).expect("valid header");
        assert_eq!(header.packet_type, PacketType::Initial);
        assert_eq!(header.destination_connection_id.as_slice(), &SAMPLE_CONNECTION_ID);
        assert_eq!(header.to_packet_end(), written);
    }

    #[test]
    fn pads_a_tiny_packet_up_to_the_header_protection_sample() {
        let keys = make_initial_keys();
        let frames = [Frame::Ping];
        let connection_id = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("valid length");

        let mut buffer = [0u8; 128];
        let written = protect_short_packet(
            &connection_id,
            false,
            &keys,
            PacketNumber::ZERO,
            None,
            &frames,
            &mut buffer,
        )
        .expect("buffer is large enough");

        let packet_number_offset = 1 + connection_id.measure_len();
        assert!(written >= packet_number_offset + MINIMUM_SAMPLED_LEN);
    }

    #[test]
    fn masks_the_header_exactly_as_rfc_9001_appendix_a2_does() {
        // RFC 9001 A.2 の保護前ヘッダ末尾 c3 ... 00000002 に、同 A.2 が示す
        // マスク 437b9aec36 を当てると c0 ... 7b9aec34 になる。
        let mask = [0x43u8, 0x7b, 0x9a, 0xec, 0x36];
        let mut first_byte = 0xc3u8;
        let mut packet_number = [0x00u8, 0x00, 0x00, 0x02];
        toggle_header_protection(&mask, &mut first_byte, &mut packet_number);
        assert_eq!(first_byte, 0xc0);
        assert_eq!(packet_number, [0x7b, 0x9a, 0xec, 0x34]);
    }

    #[test]
    fn reports_a_destination_that_cannot_hold_the_packet() {
        let keys = make_initial_keys();
        let fields = make_initial_fields();
        let frames = [Frame::Crypto { offset: 0, data: b"client hello" }];

        let mut buffer = [0u8; 32];
        let result = protect_long_packet(
            &fields,
            &keys,
            PacketNumber::ZERO,
            None,
            &frames,
            Some(1200),
            &mut buffer,
        );
        assert_eq!(result, Err(Error::Codec(CodecError::BufferTooSmall)));
    }
}
