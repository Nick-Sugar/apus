using Apus.Sample.Codecs;

namespace Apus.Sample.Http3;

/// <summary>
/// 拡張 CONNECT (RFC 9220) の組み立て。
/// </summary>
/// <remarks>
/// WebTransport のセッションは、クライアントが開いた双方向ストリーム上の
/// <c>:method = CONNECT</c> / <c>:protocol = webtransport</c> から始まる
/// (draft-ietf-webtrans-http3-16 §3.2)。そのストリーム ID がセッション ID になり、
/// ストリームはセッションが終わるまで開いたままになる。
/// </remarks>
internal static class ConnectRequests
{
    /// <summary><c>:protocol</c> に載せる値。</summary>
    private const string Protocol = "webtransport";

    /// <summary>フィールドセクションの作業バッファ。</summary>
    private const int BlockBufferLength = 1024;

    /// <summary>拡張 CONNECT の HEADERS フレームを組み立てる。</summary>
    internal static byte[] Build(string authority, string path, string? origin)
    {
        VerifyAuthority(authority);
        VerifyPath(path);

        var block = new byte[BlockBufferLength];
        var written = Qpack.WriteSectionPrefix(block);
        written += Qpack.WriteIndexedField(block.AsSpan(written), StaticIndexes.MethodConnect);
        written += Qpack.WriteIndexedField(block.AsSpan(written), StaticIndexes.SchemeHttps);
        written += Qpack.WriteNamedField(block.AsSpan(written), StaticIndexes.Authority, authority);
        written += Qpack.WriteNamedField(block.AsSpan(written), StaticIndexes.PathRoot, path);
        written += Qpack.WriteLiteralField(block.AsSpan(written), ":protocol", Protocol);
        if (origin is not null)
        {
            written += Qpack.WriteLiteralField(block.AsSpan(written), "origin", origin);
        }

        var frame = new byte[written + 16];
        var length = Http3Frames.WriteFrame(frame, FrameTypes.Headers, block.AsSpan(0, written));
        return frame[..length];
    }

    /// <summary><c>:authority</c> が素の権限要素かを確かめる。</summary>
    /// <remarks>
    /// <para>
    /// **読む側で弾く形は書けないようにする。** サーバはこの 6 バイトを含む値を
    /// <c>H3_MESSAGE_ERROR</c> で断るので、書ける形にしておくと自分が送った要求を
    /// 自分のサーバが 400 で断ることになる。渡す値が相手から受けた値の転記なら、
    /// 「権限に見えて権限でない」値をこちらから送り出す側になる。
    /// </para>
    /// <list type="bullet">
    /// <item><c>@</c> は userinfo の区切り (RFC 3986 §3.2.1)。RFC 9114 §4.3.1 が
    /// http・https について禁じる。</item>
    /// <item><c>/</c>・<c>?</c>・<c>#</c> は権限要素を終わらせる (RFC 3986 §3.2)。</item>
    /// <item>空白と水平タブは URI に含まれない。</item>
    /// </list>
    /// </remarks>
    private static void VerifyAuthority(string authority)
    {
        foreach (var character in authority)
        {
            if (character is '@' or '/' or '?' or '#' or ' ' or '\t')
            {
                throw new ArgumentException(
                    $":authority が権限要素の形をしていない: {authority}", nameof(authority));
            }
        }
    }

    /// <summary><c>:path</c> が絶対経路かを確かめる。</summary>
    /// <remarks>
    /// http・https の URI の経路要素は必ず <c>/</c> で始まる (RFC 9110 §4.2.1)。
    /// <c>:authority</c> と同じ理由で書く側にも当てる。
    /// </remarks>
    private static void VerifyPath(string path)
    {
        if (path.Length == 0 || !path.StartsWith('/'))
        {
            throw new ArgumentException($":path が絶対経路でない: {path}", nameof(path));
        }
    }
}
