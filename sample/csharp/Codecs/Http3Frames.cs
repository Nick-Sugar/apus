namespace Apus.Sample.Codecs;

/// <summary>HTTP/3 フレーム型 (RFC 9114 §11.2.1)。</summary>
internal static class FrameTypes
{
    internal const ulong Data = 0x00;
    internal const ulong Headers = 0x01;
    internal const ulong CancelPush = 0x03;
    internal const ulong Settings = 0x04;
    internal const ulong PushPromise = 0x05;
    internal const ulong GoAway = 0x07;
    internal const ulong MaxPushId = 0x0d;
}

/// <summary>HTTP/3 設定識別子 (RFC 9114 §11.2.2 と各拡張)。</summary>
internal static class SettingIdentifiers
{
    internal const ulong QpackMaxTableCapacity = 0x01;
    internal const ulong MaxFieldSectionSize = 0x06;
    internal const ulong QpackBlockedStreams = 0x07;

    /// <summary>拡張 CONNECT の有効化 (RFC 9220)。</summary>
    /// <remarks>
    /// **クライアントからは出さない。** RFC 8441 §3 は「サーバがこの設定を受け
    /// 取っても何の効果もない」と述べる。出す側はサーバで、ブラウザも出さない。
    /// 読むために名前だけ置いてある。
    /// </remarks>
    internal const ulong EnableConnectProtocol = 0x08;

    /// <summary>HTTP Datagram の有効化 (RFC 9297 §2.1.1)。</summary>
    internal const ulong H3Datagram = 0x33;

    /// <summary>受け入れる WebTransport セッション数 (draft の途中の版)。</summary>
    internal const ulong WebTransportMaxSessions = 0xc671_706a;

    /// <summary>WebTransport の有効化 (draft-ietf-webtrans-http3-02 §3.1)。</summary>
    /// <remarks>現行のブラウザはこちらしか読まない。両方受けること。</remarks>
    internal const ulong EnableWebTransport = 0x2b60_3742;
}

/// <summary>単方向ストリームの種別 (RFC 9114 §6.2 と各拡張)。</summary>
internal static class StreamTypes
{
    internal const ulong Control = 0x00;
    internal const ulong Push = 0x01;
    internal const ulong QpackEncoder = 0x02;
    internal const ulong QpackDecoder = 0x03;

    /// <summary>WebTransport の単方向ストリーム (draft-ietf-webtrans-http3 §4.2)。</summary>
    internal const ulong WebTransportUnidirectional = 0x54;
}

/// <summary>
/// HTTP/3 のフレームとストリーム見出しの読み書き。
/// </summary>
internal static class Http3Frames
{
    /// <summary>
    /// WebTransport の双方向ストリームを示す信号値 (draft-ietf-webtrans-http3 §4.2)。
    /// </summary>
    internal const ulong WebTransportBidirectionalSignal = 0x41;

    /// <summary>
    /// HTTP/2 から予約されたフレーム型 (RFC 9114 §7.2.8)。
    /// </summary>
    /// <remarks>
    /// 順に PRIORITY・PING・WINDOW_UPDATE・CONTINUATION。「受け取ったら
    /// <c>H3_FRAME_UNEXPECTED</c> の接続エラー」であって、知らないフレームとして
    /// 読み飛ばしてはならない。**書く側にも当てる** — 読む側だけ厳しくすると、
    /// 自分が送ったもので相手に落とされる形が残る。
    /// </remarks>
    internal static ReadOnlySpan<ulong> ReservedFrameTypes => [0x02, 0x06, 0x08, 0x09];

    /// <summary>
    /// HTTP/2 から予約された SETTINGS 識別子 (RFC 9114 §7.2.4.1)。
    /// </summary>
    /// <remarks>
    /// 順に ENABLE_PUSH・MAX_CONCURRENT_STREAMS・INITIAL_WINDOW_SIZE・MAX_FRAME_SIZE。
    /// フレーム型と同じ理由で並べて置く。片方だけ見ていると HTTP/2 の残りが通る。
    /// </remarks>
    internal static ReadOnlySpan<ulong> ReservedSettings => [0x02, 0x03, 0x04, 0x05];

    /// <summary>1 つのフレームとして受け入れる最大長。</summary>
    /// <remarks>
    /// **相手が長さを決める確保には上限が要る。** 上限が無いと、大きな長さを
    /// 申告するだけでこちらのメモリを掴ませられる。
    /// </remarks>
    internal const int MaxFrameLength = 1024 * 1024;

    /// <summary>ヘッダブロックとして受け入れる最大長。</summary>
    /// <remarks>
    /// <c>MAX_FIELD_SECTION_SIZE</c> として SETTINGS で通知する値と同じにする。
    /// **通知した数字が片方でしか効かない形を残さない。**
    /// </remarks>
    internal const int MaxHeaderBlockLength = 16 * 1024;

    /// <summary>フレームを 1 つ書く。</summary>
    internal static int WriteFrame(Span<byte> destination, ulong frameType, ReadOnlySpan<byte> payload)
    {
        VerifyFrameType(frameType);
        var written = VarInts.Write(destination, frameType);
        written += VarInts.Write(destination[written..], (ulong)payload.Length);
        payload.CopyTo(destination[written..]);
        return written + payload.Length;
    }

    /// <summary>設定の並びを書く。</summary>
    internal static int WriteSettings(Span<byte> destination, ReadOnlySpan<(ulong Identifier, ulong Value)> entries)
    {
        var written = 0;
        foreach (var (identifier, value) in entries)
        {
            if (ReservedSettings.Contains(identifier))
            {
                throw new InvalidOperationException($"予約された設定識別子は送れない: 0x{identifier:x}");
            }
            written += VarInts.Write(destination[written..], identifier);
            written += VarInts.Write(destination[written..], value);
        }
        return written;
    }

    /// <summary>フレームを 1 つ読む。</summary>
    /// <param name="stream">読み元。</param>
    /// <param name="limit">本体として受け入れる最大長。</param>
    /// <param name="token">取り消し。</param>
    /// <remarks>
    /// 予約フレーム型はここで弾く。**読む場所ごとに書くと必ず漏れる。**
    /// </remarks>
    internal static async Task<(ulong FrameType, byte[] Payload)> ReadFrameAsync(
        Stream stream,
        int limit,
        CancellationToken token)
    {
        var frameType = await VarInts.ReadAsync(stream, token).ConfigureAwait(false);
        VerifyFrameType(frameType);
        var payload = await ReadFrameBodyAsync(stream, limit, token).ConfigureAwait(false);
        return (frameType, payload);
    }

    /// <summary>フレームの長さと本体を読む。型は読み終えている前提。</summary>
    internal static async Task<byte[]> ReadFrameBodyAsync(Stream stream, int limit, CancellationToken token)
    {
        var declared = await VarInts.ReadAsync(stream, token).ConfigureAwait(false);
        if (declared > (ulong)limit)
        {
            throw new InvalidDataException($"フレームが長すぎる: {declared} > {limit}");
        }
        return await Buffers.ReadExactlyGrowingAsync(stream, (int)declared, token).ConfigureAwait(false);
    }

    /// <summary>設定の並びを走査する。</summary>
    internal static IEnumerable<(ulong Identifier, ulong Value)> IterateSettings(byte[] payload)
    {
        var offset = 0;
        while (offset < payload.Length)
        {
            var identifier = VarInts.Read(payload.AsSpan(offset), out var read);
            offset += read;
            var value = VarInts.Read(payload.AsSpan(offset), out read);
            offset += read;
            yield return (identifier, value);
        }
    }

    /// <summary>送っても受け取ってもよいフレーム型かを確かめる。</summary>
    private static void VerifyFrameType(ulong frameType)
    {
        if (ReservedFrameTypes.Contains(frameType))
        {
            throw new InvalidDataException(
                $"HTTP/2 から予約されたフレーム型は接続エラー (RFC 9114 §7.2.8): 0x{frameType:x}");
        }
    }
}
