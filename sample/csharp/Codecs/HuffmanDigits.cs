using System.Text;

namespace Apus.Sample.Codecs;

/// <summary>
/// RFC 7541 Appendix B のハフマン符号のうち、**数字 10 文字だけ**を解く。
/// </summary>
/// <remarks>
/// <para>
/// **全 257 件の表を写さない。** 手で写すと必ず間違う類の表で、本体
/// (<c>src/infrastructure/codecs/huffman_codes.rs</c>) は符号長と符号の両方を持ち、
/// 長さから符号を導出して照合することで入れ替わりを検出している。同じ検証の
/// 仕掛けを持たない写しをここに置くと、壊れていても気づけない。
/// </para>
/// <para>
/// このクライアントがハフマンで受け取る値は 1 つしかない。サーバは応答に
/// <c>:status</c> しか載せず、200 は静的索引 25 で 1 バイトになる。それ以外は
/// 名前だけ索引を参照して 3 桁をリテラルで書き、**符号化して短くなるときだけ**
/// ハフマンにする。3 桁が 2 バイトに収まるのは合計 16 ビット以下のとき、
/// つまり 5 ビットの <c>0</c>・<c>1</c>・<c>2</c> が多く含まれる場合だけで、
/// 実際に来るのは 421 のような値。
/// </para>
/// <para>
/// 数字以外が来たら例外にする。**黙って別の文字に化けさせない。**
/// </para>
/// </remarks>
internal static class HuffmanDigits
{
    /// <summary>
    /// <c>'0'</c> から <c>'9'</c> の符号長と符号 (RFC 7541 Appendix B の 48〜57 行)。
    /// </summary>
    /// <remarks>
    /// <c>0</c>・<c>1</c>・<c>2</c> だけが 5 ビットで、残る 7 文字は 6 ビット。
    /// **記憶で「数字は全部 5 ビット」と書かない** — 本体の表と突き合わせてある。
    /// </remarks>
    private static readonly (int Length, uint Code)[] Codes =
    [
        (5, 0x00), (5, 0x01), (5, 0x02), (6, 0x19), (6, 0x1a),
        (6, 0x1b), (6, 0x1c), (6, 0x1d), (6, 0x1e), (6, 0x1f),
    ];

    /// <summary>ハフマン符号化されたバイト列を文字列にする。</summary>
    internal static string Decode(ReadOnlySpan<byte> encoded)
    {
        var text = new StringBuilder(encoded.Length * 2);
        var available = encoded.Length * 8;
        var offset = 0;
        while (available - offset >= 5)
        {
            if (TryMatch(encoded, offset, 5, out var digit))
            {
                text.Append(digit);
                offset += 5;
                continue;
            }
            if (available - offset >= 6 && TryMatch(encoded, offset, 6, out digit))
            {
                text.Append(digit);
                offset += 6;
                continue;
            }
            break;
        }
        VerifyPadding(encoded, offset, available);
        return text.ToString();
    }

    /// <summary>指定の長さで 1 文字読めるかを見る。</summary>
    private static bool TryMatch(ReadOnlySpan<byte> encoded, int offset, int length, out char digit)
    {
        var bits = PeekBits(encoded, offset, length);
        for (var index = 0; index < Codes.Length; index += 1)
        {
            if (Codes[index].Length == length && Codes[index].Code == bits)
            {
                digit = (char)('0' + index);
                return true;
            }
        }
        digit = '\0';
        return false;
    }

    /// <summary>末尾の埋めを確かめる (RFC 7541 §5.2)。</summary>
    /// <remarks>
    /// 埋めは EOS 符号の上位ビット、つまり 1 が並んだ 8 ビット未満でなければ
    /// ならない。ここが緩いと、解けなかった残りを埋めとして黙って捨てることに
    /// なる。
    /// </remarks>
    private static void VerifyPadding(ReadOnlySpan<byte> encoded, int offset, int available)
    {
        var left = available - offset;
        if (left >= 8)
        {
            throw new InvalidDataException("ハフマン符号に数字以外が入っている");
        }
        if (left > 0 && PeekBits(encoded, offset, left) != (1u << left) - 1)
        {
            throw new InvalidDataException("ハフマン符号の埋めが 1 で終わっていない");
        }
    }

    /// <summary>先頭から <paramref name="offset"/> ビット目を先頭に、指定ビット読む。</summary>
    private static uint PeekBits(ReadOnlySpan<byte> encoded, int offset, int length)
    {
        var bits = 0u;
        for (var index = 0; index < length; index += 1)
        {
            var position = offset + index;
            var bit = (encoded[position / 8] >> (7 - (position % 8))) & 1;
            bits = (bits << 1) | (uint)bit;
        }
        return bits;
    }
}
