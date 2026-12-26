namespace Apus.Sample.Codecs;

/// <summary>
/// QUIC の可変長整数 (RFC 9000 §16)。
/// </summary>
/// <remarks>
/// 先頭 2 ビットが長さを表し、残りが値になる。HTTP/3 のフレーム型・長さ・
/// 設定識別子・ストリーム型・カプセル型が全部この形なので、ここが崩れると
/// 以降のバイト境界がすべてずれる。
/// </remarks>
internal static class VarInts
{
    /// <summary>可変長整数で表せる最大値。</summary>
    internal const ulong Max = (1UL << 62) - 1;

    /// <summary>符号化に要るバイト数を返す。</summary>
    internal static int MeasureLength(ulong value) => value switch
    {
        < 1UL << 6 => 1,
        < 1UL << 14 => 2,
        < 1UL << 30 => 4,
        <= Max => 8,
        _ => throw new ArgumentOutOfRangeException(nameof(value), value, "62 ビットに収まらない"),
    };

    /// <summary>可変長整数を書き、書いたバイト数を返す。</summary>
    internal static int Write(Span<byte> destination, ulong value)
    {
        var length = MeasureLength(value);
        // 長さの印は先頭バイトの上位 2 ビット。1・2・4・8 バイトで 0・1・2・3。
        var marker = (byte)(length switch { 1 => 0x00, 2 => 0x40, 4 => 0x80, _ => 0xc0 });
        for (var index = length - 1; index >= 0; index -= 1)
        {
            destination[index] = (byte)(value & 0xff);
            value >>= 8;
        }
        destination[0] |= marker;
        return length;
    }

    /// <summary>読み終えたバイト列から可変長整数を 1 つ取り出す。</summary>
    internal static ulong Read(ReadOnlySpan<byte> source, out int consumed)
    {
        if (source.IsEmpty)
        {
            throw new EndOfStreamException("可変長整数の先頭が無い");
        }
        var length = 1 << (source[0] >> 6);
        if (source.Length < length)
        {
            throw new EndOfStreamException($"可変長整数が {length} バイトに満たない");
        }
        ulong value = (ulong)(source[0] & 0x3f);
        for (var index = 1; index < length; index += 1)
        {
            value = (value << 8) | source[index];
        }
        consumed = length;
        return value;
    }

    /// <summary>ストリームから可変長整数を 1 つ読む。</summary>
    /// <remarks>
    /// 先に 1 バイト読んで長さを決め、足りないぶんだけ読み足す。長さが分かる前に
    /// 8 バイト読むと、1 バイトの整数しか来ないストリームで待ち続ける。
    /// </remarks>
    internal static async ValueTask<ulong> ReadAsync(Stream stream, CancellationToken token)
    {
        var buffer = new byte[8];
        await stream.ReadExactlyAsync(buffer.AsMemory(0, 1), token).ConfigureAwait(false);
        var length = 1 << (buffer[0] >> 6);
        if (length > 1)
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(1, length - 1), token).ConfigureAwait(false);
        }
        return Read(buffer.AsSpan(0, length), out _);
    }
}
