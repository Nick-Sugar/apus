using System.Text;

namespace Apus.Sample.Codecs;

/// <summary>QPACK 静的テーブルの索引 (RFC 9204 Appendix A)。</summary>
internal static class StaticIndexes
{
    internal const ulong Authority = 0;
    internal const ulong PathRoot = 1;
    internal const ulong MethodConnect = 15;
    internal const ulong SchemeHttps = 23;
    internal const ulong Status200 = 25;
}

/// <summary>
/// QPACK のフィールドセクション (RFC 9204)。動的テーブルは使わない。
/// </summary>
/// <remarks>
/// <para>
/// 動的テーブルを持たないので、前置部の必須挿入数もデルタベースも 0 で固定に
/// なる。WebTransport では拡張 CONNECT がセッションにつき 1 回しか流れず、
/// 償却する相手がいない。
/// </para>
/// <para>
/// **ハフマンは符号化しない。復号も数字しか解かない。** 全 257 件の表は手で
/// 写すと必ず壊れるので、要る範囲だけを持つ。詳細は <see cref="HuffmanDigits"/>。
/// </para>
/// </remarks>
internal static class Qpack
{
    /// <summary>フィールドセクションの前置部を書く。</summary>
    internal static int WriteSectionPrefix(Span<byte> destination)
    {
        destination[0] = 0;
        destination[1] = 0;
        return 2;
    }

    /// <summary>静的テーブルを索引で参照するフィールド行を書く。</summary>
    internal static int WriteIndexedField(Span<byte> destination, ulong index) =>
        // パターン `1` + T=1 (静的) + 6 ビット前置整数。
        WritePrefixedInteger(destination, 0b1100_0000, 6, index);

    /// <summary>静的テーブルの名前を参照し、値をリテラルで書く。</summary>
    internal static int WriteNamedField(Span<byte> destination, ulong nameIndex, string value)
    {
        // パターン `01` + N=0 + T=1 (静的) + 4 ビット前置整数。
        var written = WritePrefixedInteger(destination, 0b0101_0000, 4, nameIndex);
        return written + WriteString(destination[written..], value);
    }

    /// <summary>名前も値もリテラルで書く。</summary>
    internal static int WriteLiteralField(Span<byte> destination, string name, string value)
    {
        VerifyFieldName(name);
        // パターン `001` + N=0 + H=0 + 3 ビット前置整数 (名前長)。
        var bytes = Encoding.ASCII.GetBytes(name);
        var written = WritePrefixedInteger(destination, 0b0010_0000, 3, (ulong)bytes.Length);
        bytes.CopyTo(destination[written..]);
        written += bytes.Length;
        return written + WriteString(destination[written..], value);
    }

    /// <summary>文字列リテラルをハフマンなしで書く。</summary>
    /// <remarks>
    /// **読む側で弾く値は書けないようにする。** ここに渡る <c>:path</c> や
    /// <c>origin</c> は相手から受けた値の転記でありうるので、制御文字の載った値を
    /// こちらから送り出せる形にしない。
    /// </remarks>
    private static int WriteString(Span<byte> destination, string value)
    {
        VerifyFieldValue(value);
        var bytes = Encoding.UTF8.GetBytes(value);
        // パターン H=0 + 7 ビット前置整数。
        var written = WritePrefixedInteger(destination, 0b0000_0000, 7, (ulong)bytes.Length);
        bytes.CopyTo(destination[written..]);
        return written + bytes.Length;
    }

    /// <summary>前置整数を書く (RFC 7541 §5.1)。</summary>
    private static int WritePrefixedInteger(Span<byte> destination, byte pattern, int prefixBits, ulong value)
    {
        var limit = (ulong)((1 << prefixBits) - 1);
        if (value < limit)
        {
            destination[0] = (byte)(pattern | (byte)value);
            return 1;
        }
        destination[0] = (byte)(pattern | (byte)limit);
        var written = 1;
        var remainder = value - limit;
        while (remainder >= 128)
        {
            destination[written] = (byte)((remainder % 128) + 128);
            written += 1;
            remainder /= 128;
        }
        destination[written] = (byte)remainder;
        return written + 1;
    }

    /// <summary>
    /// 応答のフィールドセクションから <c>:status</c> を取り出す。
    /// </summary>
    /// <remarks>
    /// <para>
    /// **判定は要求と同じだけ当てる。** <c>:status</c> を拾うだけにすると、
    /// 厳密に解く中継とこちらで同じバイト列の意味が変わる。ここで見るのは
    /// RFC 9114 の 3 つ。
    /// </para>
    /// <list type="bullet">
    /// <item>疑似ヘッダは通常フィールドより前 (§4.3.4)。</item>
    /// <item>定義されていない疑似ヘッダを受け取らない (§4.3.3)。応答に載ってよい
    /// 疑似ヘッダは <c>:status</c> だけ。</item>
    /// <item>疑似ヘッダは 1 つずつ (§4.3.1)。**後勝ちで上書きしない。**
    /// <c>:status: 200</c> の後ろに拒否を載せた応答で、こちらだけがセッションを
    /// 確立したと考えることになる。</item>
    /// </list>
    /// </remarks>
    internal static int ReadStatus(ReadOnlySpan<byte> block)
    {
        var reader = new SectionReader(block);
        var status = -1;
        var seenRegular = false;
        while (reader.TryReadField(out var name, out var value))
        {
            if (name.Length == 0)
            {
                // 名前を引けない静的索引。通常フィールドとして数え、中身は見ない。
                seenRegular = true;
                continue;
            }
            if (!name.StartsWith(':'))
            {
                seenRegular = true;
                continue;
            }
            if (seenRegular)
            {
                throw new InvalidDataException("疑似ヘッダが通常フィールドより後にある (RFC 9114 §4.3.4)");
            }
            if (name != ":status")
            {
                throw new InvalidDataException($"応答に載ってよい疑似ヘッダは :status だけ: {name}");
            }
            if (status >= 0)
            {
                throw new InvalidDataException(":status が 2 つある (RFC 9114 §4.3.1)");
            }
            if (value.Length != 3 || !int.TryParse(value, out status))
            {
                throw new InvalidDataException($":status が 3 桁の数字でない: {value}");
            }
        }
        if (status < 0)
        {
            throw new InvalidDataException("応答に :status が無い");
        }
        return status;
    }

    /// <summary>フィールド名が <c>tchar</c> だけかを確かめる。</summary>
    /// <remarks>
    /// 判定は RFC 9110 §5.6.2 の <c>tchar</c>。大文字は RFC 9114 §4.2.2 が禁じる。
    /// 「制御文字でなければよい」では緩く、空白や <c>(),/;&lt;=&gt;?@[\]{}"</c> が通る。
    /// 先頭の <c>:</c> だけは疑似ヘッダの印として別扱い。
    /// </remarks>
    private static void VerifyFieldName(string name)
    {
        const string Punctuation = "!#$%&'*+-.^_`|~";
        var body = name.StartsWith(':') ? name[1..] : name;
        if (body.Length == 0)
        {
            throw new ArgumentException("フィールド名が空", nameof(name));
        }
        foreach (var character in body)
        {
            var accepted = character is >= 'a' and <= 'z'
                || character is >= '0' and <= '9'
                || Punctuation.Contains(character, StringComparison.Ordinal);
            if (!accepted)
            {
                throw new ArgumentException($"フィールド名に使えない文字: {name}", nameof(name));
            }
        }
    }

    /// <summary>フィールド値として送ってよい中身かを確かめる。</summary>
    /// <remarks>
    /// 制御文字は載せられない。前後の空白も許さない (RFC 9110 §5.5 の ABNF)。
    /// 同節は解析側に「評価の前に取り除く」ことを求めるが、取り除く実装と
    /// 取り除かない実装で同じバイト列の意味が変わるので、弾く側に倒す。
    /// </remarks>
    private static void VerifyFieldValue(string value)
    {
        foreach (var character in value)
        {
            if (character is < ' ' or (char)0x7f)
            {
                throw new ArgumentException("フィールド値に制御文字が入っている", nameof(value));
            }
        }
        if (value.Length > 0 && (value[0] is ' ' or '\t' || value[^1] is ' ' or '\t'))
        {
            throw new ArgumentException("フィールド値の前後に空白がある", nameof(value));
        }
    }
}
