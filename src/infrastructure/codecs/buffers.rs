//! 読み書きカーソル。
//!
//! [`Reader`] は入力を借用してゼロコピーで切り出す。[`Writer`] は呼び出し側が渡した
//! バッファへ直接書く。どちらもヒープを使わない。

use crate::domain::errors::CodecError;
use crate::domain::values::var_ints::VarInt;
use crate::infrastructure::codecs::var_ints::{
    decode_var_int, encode_var_int, encode_var_int_with_len,
};

/// 読み取りカーソル。
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// バイト列の先頭から読み始める。
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// 現在位置を返す。
    pub const fn to_position(&self) -> usize {
        self.position
    }

    /// 未読バイト数を返す。
    pub const fn measure_remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// 未読部分をまとめて借用する。カーソルは動かさない。
    pub fn peek_remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    /// すべて読み終えたかを判定する。
    pub const fn is_empty(&self) -> bool {
        self.measure_remaining() == 0
    }

    /// 1 バイト読む。
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        let byte = *self.bytes.get(self.position).ok_or(CodecError::UnexpectedEnd)?;
        self.position += 1;
        Ok(byte)
    }

    /// カーソルを進めずに 1 バイト覗く。
    pub fn peek_u8(&self) -> Result<u8, CodecError> {
        self.bytes.get(self.position).copied().ok_or(CodecError::UnexpectedEnd)
    }

    /// ビッグエンディアンで 2 バイト読む。
    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    /// ビッグエンディアンで 3 バイト読む。HTTP/2 系の長さフィールドで使う。
    pub fn read_u24(&mut self) -> Result<u32, CodecError> {
        let bytes = self.read_array::<3>()?;
        Ok(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
    }

    /// ビッグエンディアンで 4 バイト読む。
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    /// ビッグエンディアンで `len` バイトを整数として読む。`len` は 1〜4。
    pub fn read_truncated_u32(&mut self, len: usize) -> Result<u32, CodecError> {
        if !(1..=4).contains(&len) {
            return Err(CodecError::MalformedField);
        }
        let bytes = self.read_bytes(len)?;
        Ok(bytes.iter().fold(0u32, |value, byte| (value << 8) | u32::from(*byte)))
    }

    /// `len` バイトを借用する。
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.position.checked_add(len).ok_or(CodecError::UnexpectedEnd)?;
        let slice = self.bytes.get(self.position..end).ok_or(CodecError::UnexpectedEnd)?;
        self.position = end;
        Ok(slice)
    }

    /// 固定長の配列として読む。
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let slice = self.read_bytes(N)?;
        let mut array = [0u8; N];
        array.copy_from_slice(slice);
        Ok(array)
    }

    /// 可変長整数を 1 つ読む。
    pub fn read_var_int(&mut self) -> Result<VarInt, CodecError> {
        let (value, consumed) = decode_var_int(self.peek_remaining())?;
        self.position += consumed;
        Ok(value)
    }

    /// 可変長整数を長さとして読み、その長さぶんのバイト列を借用する。
    pub fn read_length_prefixed(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.read_var_int()?.to_u64();
        let len = usize::try_from(len).map_err(|_| CodecError::UnexpectedEnd)?;
        self.read_bytes(len)
    }

    /// `len` バイト読み飛ばす。
    pub fn skip(&mut self, len: usize) -> Result<(), CodecError> {
        self.read_bytes(len).map(|_| ())
    }
}

/// 書き込みカーソル。
#[derive(Debug)]
pub struct Writer<'a> {
    bytes: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    /// バッファの先頭から書き始める。
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// 書き込み済みバイト数を返す。
    pub const fn to_position(&self) -> usize {
        self.position
    }

    /// 残り容量を返す。
    pub const fn measure_remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// 書き込み済み部分を借用する。
    pub fn peek_written(&self) -> &[u8] {
        &self.bytes[..self.position]
    }

    /// 1 バイト書く。
    pub fn write_u8(&mut self, value: u8) -> Result<(), CodecError> {
        let slot = self.bytes.get_mut(self.position).ok_or(CodecError::BufferTooSmall)?;
        *slot = value;
        self.position += 1;
        Ok(())
    }

    /// ビッグエンディアンで 2 バイト書く。
    pub fn write_u16(&mut self, value: u16) -> Result<(), CodecError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// ビッグエンディアンで 3 バイト書く。TLS の 24 ビット長フィールドで使う。
    pub fn write_u24(&mut self, value: u32) -> Result<(), CodecError> {
        if value > 0x00ff_ffff {
            return Err(CodecError::MalformedField);
        }
        self.write_bytes(&value.to_be_bytes()[1..])
    }

    /// ビッグエンディアンで 4 バイト書く。
    pub fn write_u32(&mut self, value: u32) -> Result<(), CodecError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// ビッグエンディアンで下位 `len` バイトだけ書く。`len` は 1〜4。
    pub fn write_truncated_u32(&mut self, value: u32, len: usize) -> Result<(), CodecError> {
        if !(1..=4).contains(&len) {
            return Err(CodecError::MalformedField);
        }
        let bytes = value.to_be_bytes();
        self.write_bytes(&bytes[4 - len..])
    }

    /// バイト列をそのまま書く。
    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), CodecError> {
        let end = self.position.checked_add(data.len()).ok_or(CodecError::BufferTooSmall)?;
        let slot = self.bytes.get_mut(self.position..end).ok_or(CodecError::BufferTooSmall)?;
        slot.copy_from_slice(data);
        self.position = end;
        Ok(())
    }

    /// 可変長整数を 1 つ書く。
    pub fn write_var_int(&mut self, value: VarInt) -> Result<(), CodecError> {
        let written = encode_var_int(value, &mut self.bytes[self.position..])?;
        self.position += written;
        Ok(())
    }

    /// `u64` を可変長整数として書く。値域外なら [`CodecError::VarIntOverflow`]。
    pub fn write_var_int_from(&mut self, value: u64) -> Result<(), CodecError> {
        self.write_var_int(VarInt::try_from_u64(value)?)
    }

    /// 可変長整数を指定した幅ちょうどで書く。
    ///
    /// 書く前にフィールド幅を確定させたいときに使う。詳細は
    /// [`encode_var_int_with_len`] を参照。
    pub fn write_var_int_padded(&mut self, value: u64, len: usize) -> Result<(), CodecError> {
        let value = VarInt::try_from_u64(value)?;
        let written = encode_var_int_with_len(value, len, &mut self.bytes[self.position..])?;
        self.position += written;
        Ok(())
    }

    /// 長さを可変長整数で前置してからバイト列を書く。
    pub fn write_length_prefixed(&mut self, data: &[u8]) -> Result<(), CodecError> {
        self.write_var_int_from(data.len() as u64)?;
        self.write_bytes(data)
    }

    /// `len` バイトを指定した値で埋める。PADDING フレームの生成に使う。
    pub fn write_repeated(&mut self, value: u8, len: usize) -> Result<(), CodecError> {
        let end = self.position.checked_add(len).ok_or(CodecError::BufferTooSmall)?;
        let slot = self.bytes.get_mut(self.position..end).ok_or(CodecError::BufferTooSmall)?;
        slot.fill(value);
        self.position = end;
        Ok(())
    }

    /// 既に書いた位置を上書きする。長さフィールドの後埋めに使う。
    pub fn overwrite_at(&mut self, position: usize, data: &[u8]) -> Result<(), CodecError> {
        let end = position.checked_add(data.len()).ok_or(CodecError::BufferTooSmall)?;
        if end > self.position {
            return Err(CodecError::BufferTooSmall);
        }
        self.bytes[position..end].copy_from_slice(data);
        Ok(())
    }

    /// 書き込み済み範囲を可変で借用する。ヘッダ保護の適用に使う。
    pub fn peek_written_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.position]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields_in_order_and_tracks_the_position() {
        let source = [0x01u8, 0x02, 0x03, 0x04, 0x05];
        let mut reader = Reader::new(&source);
        assert_eq!(reader.read_u8().expect("in range"), 0x01);
        assert_eq!(reader.read_u16().expect("in range"), 0x0203);
        assert_eq!(reader.to_position(), 3);
        assert_eq!(reader.measure_remaining(), 2);
        assert_eq!(reader.read_bytes(2).expect("in range"), &[0x04, 0x05]);
        assert!(reader.is_empty());
    }

    #[test]
    fn reports_reads_past_the_end() {
        let source = [0x01u8];
        let mut reader = Reader::new(&source);
        reader.read_u8().expect("in range");
        assert_eq!(reader.read_u8(), Err(CodecError::UnexpectedEnd));
        assert_eq!(reader.read_bytes(1), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn borrows_a_length_prefixed_slice_without_copying() {
        let source = [0x03u8, 0xaa, 0xbb, 0xcc, 0xdd];
        let mut reader = Reader::new(&source);
        assert_eq!(reader.read_length_prefixed().expect("in range"), &[0xaa, 0xbb, 0xcc]);
        assert_eq!(reader.measure_remaining(), 1);
    }

    #[test]
    fn reads_a_truncated_integer_of_each_supported_width() {
        let source = [0x12u8, 0x34, 0x56, 0x78];
        for len in 1..=4usize {
            let mut reader = Reader::new(&source);
            let value = reader.read_truncated_u32(len).expect("in range");
            let expected = source[..len].iter().fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte));
            assert_eq!(value, expected, "len={len}");
        }
    }

    #[test]
    fn rejects_a_truncated_integer_width_outside_one_to_four() {
        let source = [0u8; 8];
        let mut reader = Reader::new(&source);
        assert_eq!(reader.read_truncated_u32(0), Err(CodecError::MalformedField));
        assert_eq!(reader.read_truncated_u32(5), Err(CodecError::MalformedField));
    }

    #[test]
    fn writes_fields_in_order() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u8(0xff).expect("room");
        writer.write_u16(0x1234).expect("room");
        writer.write_var_int_from(15_293).expect("room");
        assert_eq!(writer.peek_written(), &[0xff, 0x12, 0x34, 0x7b, 0xbd]);
    }

    #[test]
    fn reports_writes_past_the_end() {
        let mut buffer = [0u8; 2];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u16(0x1234).expect("room");
        assert_eq!(writer.write_u8(0), Err(CodecError::BufferTooSmall));
    }

    #[test]
    fn backfills_a_reserved_length_field() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        let length_position = writer.to_position();
        writer.write_u16(0).expect("room");
        writer.write_bytes(&[0xaa, 0xbb, 0xcc]).expect("room");
        writer.overwrite_at(length_position, &3u16.to_be_bytes()).expect("already written");
        assert_eq!(writer.peek_written(), &[0x00, 0x03, 0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn refuses_to_backfill_past_the_write_cursor() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u8(0).expect("room");
        assert_eq!(writer.overwrite_at(0, &[0, 0]), Err(CodecError::BufferTooSmall));
    }

    #[test]
    fn round_trips_a_twenty_four_bit_length() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u24(0x0a_bcde).expect("room");
        assert_eq!(writer.peek_written(), &[0x0a, 0xbc, 0xde]);

        let mut reader = Reader::new(&buffer[..3]);
        assert_eq!(reader.read_u24().expect("in range"), 0x0a_bcde);
    }

    #[test]
    fn refuses_a_twenty_four_bit_value_that_does_not_fit() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        assert_eq!(writer.write_u24(0x0100_0000), Err(CodecError::MalformedField));
    }

    #[test]
    fn round_trips_a_var_int_through_both_cursors() {
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(494_878_333).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(reader.read_var_int().expect("valid").to_u64(), 494_878_333);
    }
}
