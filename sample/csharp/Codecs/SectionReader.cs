using System.Text;

namespace Apus.Sample.Codecs;

/// <summary>
/// QPACK のフィールドセクションを 1 行ずつ解く。
/// </summary>
/// <remarks>
/// <para>
/// 動的テーブルを参照する表現 (post-base の 2 つ) は受け付けない。
/// <c>QPACK_MAX_TABLE_CAPACITY: 0</c> を通知しているので、相手はそもそも
/// 挿入命令を送れず、これらを組み立てられない (RFC 9204 §3.2.2)。
/// </para>
/// <para>
/// **名前を引けない静的索引は誤りにしない。** 表現は自己完結しているので、
/// 名前を知らなくても読み飛ばせる。空の名前で返すのがその印で、ワイヤに空の
/// 名前が載っていたわけではない。
/// </para>
/// </remarks>
internal ref struct SectionReader
{
    /// <summary>この見本が名前を引ける静的テーブルの項目。</summary>
    /// <remarks>
    /// 全 99 件は持たない。サーバが応答に載せるのは <c>:status</c> だけで、
    /// それ以外は上のとおり読み飛ばせる。
    /// </remarks>
    private static readonly (ulong Index, string Name, string Value)[] StaticTable =
    [
        (25, ":status", "200"),
        (63, ":status", "100"),
        (64, ":status", "204"),
        (65, ":status", "206"),
        (66, ":status", "302"),
        (67, ":status", "400"),
        (68, ":status", "403"),
        (69, ":status", "421"),
        (70, ":status", "425"),
        (71, ":status", "500"),
    ];

    private ReadOnlySpan<byte> _remaining;

    internal SectionReader(ReadOnlySpan<byte> block)
    {
        _remaining = block;
        // 必須挿入数は 0 でなければならない。0 でないブロックは動的テーブルを
        // 要求するので、受け取った時点で解けない。
        if (ReadPrefixedInteger(8) != 0)
        {
            throw new InvalidDataException("動的テーブルを要求するフィールドセクションは受けない");
        }
        _ = ReadPrefixedInteger(7);
    }

    /// <summary>次のフィールド行を取り出す。</summary>
    /// <param name="name">フィールド名。引けない静的索引なら空。</param>
    /// <param name="value">フィールド値。</param>
    /// <returns>行があれば <see langword="true"/>。</returns>
    internal bool TryReadField(out string name, out string value)
    {
        name = string.Empty;
        value = string.Empty;
        if (_remaining.IsEmpty)
        {
            return false;
        }
        var pattern = _remaining[0];
        if ((pattern & 0b1000_0000) != 0)
        {
            ReadIndexedField(pattern, out name, out value);
            return true;
        }
        if ((pattern & 0b0100_0000) != 0)
        {
            ReadNamedField(pattern, out name, out value);
            return true;
        }
        if ((pattern & 0b0010_0000) != 0)
        {
            ReadLiteralField(pattern, out name, out value);
            return true;
        }
        throw new InvalidDataException("動的テーブルを参照するフィールド行は受けない");
    }

    /// <summary>静的テーブルを索引で参照する行。</summary>
    private void ReadIndexedField(byte pattern, out string name, out string value)
    {
        var isStatic = (pattern & 0b0100_0000) != 0;
        var index = ReadPrefixedInteger(6);
        if (!isStatic)
        {
            throw new InvalidDataException("動的テーブルを参照するフィールド行は受けない");
        }
        var entry = FindStaticEntry(index);
        name = entry?.Name ?? string.Empty;
        value = entry?.Value ?? string.Empty;
    }

    /// <summary>静的テーブルの名前を参照し、値がリテラルの行。</summary>
    private void ReadNamedField(byte pattern, out string name, out string value)
    {
        var isStatic = (pattern & 0b0001_0000) != 0;
        var index = ReadPrefixedInteger(4);
        if (!isStatic)
        {
            throw new InvalidDataException("動的テーブルを参照するフィールド行は受けない");
        }
        name = FindStaticEntry(index)?.Name ?? string.Empty;
        value = ReadString(7);
    }

    /// <summary>名前も値もリテラルの行。</summary>
    private void ReadLiteralField(byte pattern, out string name, out string value)
    {
        var isHuffman = (pattern & 0b0000_1000) != 0;
        var length = (int)ReadPrefixedInteger(3);
        name = DecodeText(Take(length), isHuffman);
        value = ReadString(7);
    }

    /// <summary>文字列リテラルを 1 つ読む。</summary>
    private string ReadString(int prefixBits)
    {
        if (_remaining.IsEmpty)
        {
            throw new EndOfStreamException("文字列リテラルの先頭が無い");
        }
        var isHuffman = (_remaining[0] & 0b1000_0000) != 0;
        var length = (int)ReadPrefixedInteger(prefixBits);
        return DecodeText(Take(length), isHuffman);
    }

    /// <summary>ハフマンかそのままかを見て文字列にする。</summary>
    private static string DecodeText(ReadOnlySpan<byte> raw, bool isHuffman) =>
        isHuffman ? HuffmanDigits.Decode(raw) : Encoding.UTF8.GetString(raw);

    /// <summary>前置整数を読む (RFC 7541 §5.1)。</summary>
    private ulong ReadPrefixedInteger(int prefixBits)
    {
        var mask = (ulong)((1 << prefixBits) - 1);
        var value = (ulong)(TakeByte() & (byte)mask);
        if (value < mask)
        {
            return value;
        }
        var shift = 0;
        while (true)
        {
            var next = TakeByte();
            value += (ulong)(next & 0x7f) << shift;
            shift += 7;
            if ((next & 0x80) == 0)
            {
                return value;
            }
            if (shift > 62)
            {
                throw new InvalidDataException("前置整数が 62 ビットに収まらない");
            }
        }
    }

    private byte TakeByte()
    {
        if (_remaining.IsEmpty)
        {
            throw new EndOfStreamException("フィールドセクションが途中で終わった");
        }
        var value = _remaining[0];
        _remaining = _remaining[1..];
        return value;
    }

    private ReadOnlySpan<byte> Take(int length)
    {
        if (_remaining.Length < length)
        {
            throw new EndOfStreamException($"{length} バイトの文字列が途中で終わった");
        }
        var taken = _remaining[..length];
        _remaining = _remaining[length..];
        return taken;
    }

    private static (ulong Index, string Name, string Value)? FindStaticEntry(ulong index)
    {
        foreach (var entry in StaticTable)
        {
            if (entry.Index == index)
            {
                return entry;
            }
        }
        return null;
    }
}
