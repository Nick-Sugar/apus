using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Apus.Sample.Codecs;

namespace Apus.Sample.Http3;

/// <summary>相手が SETTINGS で通知した対応状況。</summary>
/// <param name="AcceptsExtendedConnect">拡張 CONNECT を受けるか (RFC 9220)。</param>
/// <param name="AcceptsDatagrams">HTTP Datagram を受けるか (RFC 9297 §2.1.1)。</param>
/// <param name="MaxSessions">受け入れる WebTransport セッション数。</param>
internal sealed record PeerCapabilities(
    bool AcceptsExtendedConnect,
    bool AcceptsDatagrams,
    ulong MaxSessions)
{
    /// <summary>WebTransport を張れる相手かどうか。</summary>
    internal bool SupportsWebTransport =>
        AcceptsExtendedConnect && AcceptsDatagrams && MaxSessions > 0;
}

/// <summary>サーバが拡張 CONNECT を 2xx 以外で断ったときに投げる。</summary>
internal sealed class SessionRefusedException(int status)
    : Exception($"サーバがセッションを断った: :status {status}")
{
    /// <summary>返ってきた <c>:status</c>。</summary>
    internal int Status { get; } = status;
}

/// <summary>
/// QUIC の上に HTTP/3 を敷き、WebTransport セッションを開く。
/// </summary>
/// <remarks>
/// <para>
/// **受信口は接続に 1 つしかない。** <see cref="QuicConnection.AcceptInboundStreamAsync"/>
/// をセッションから直接呼ぶと、あるセッションが読んだ他セッション宛が失われる。
/// 受け口はここの駆動役 1 つに集約し、ストリームの見出しに載るセッション ID で
/// 宛先へ配る。**新しい受信経路を足すときはここに足すこと。**
/// </para>
/// <para>
/// この見本は 1 接続 1 セッションしか開かないが、台帳は辞書のままにしてある。
/// 1 本と決め打ちにすると、増やしたときに配り分けを書き忘れる。
/// </para>
/// </remarks>
internal sealed class Http3Connection : IAsyncDisposable
{
    /// <summary>SETTINGS を交換し終えるまでの上限。</summary>
    /// <remarks>
    /// **相手が待たせられる場所には期限を置く。** 制御ストリームを開かない相手、
    /// 開いても SETTINGS を書かない相手に、無期限に握らせない。生存確認を
    /// 入れているのでアイドルタイムアウトでは解けない。
    /// </remarks>
    private static readonly TimeSpan SetupDeadline = TimeSpan.FromSeconds(10);

    /// <summary>拡張 CONNECT の応答を待つ上限。</summary>
    private static readonly TimeSpan ResponseDeadline = TimeSpan.FromSeconds(10);

    /// <summary>制御ストリームと CONNECT の作業バッファ。</summary>
    private const int SetupBufferLength = 512;

    /// <summary>相手に許す受信ストリームの本数。</summary>
    /// <remarks>
    /// **既定は 0 で、そのままだとサーバは制御ストリームすら開けない。**
    /// 単方向は制御ストリーム 1 本と単方向エコーの返し、双方向はサーバ発の
    /// 挨拶ストリームが載る。数えるのは方向ごとで、片方を絞っても他方は別枠。
    /// </remarks>
    private const int MaxInboundStreams = 32;

    private readonly QuicConnection _connection;
    private readonly Action<string> _log;
    private readonly Dictionary<long, WebTransportSession> _sessions = [];
    private readonly object _guard = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TaskCompletionSource<PeerCapabilities> _peerCapabilities =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private QuicStream? _control;
    private Task _dispatcher = Task.CompletedTask;

    private Http3Connection(QuicConnection connection, Action<string> log)
    {
        _connection = connection;
        _log = log;
    }

    /// <summary>相手が通知した対応状況。初期化を終えてから読む。</summary>
    internal PeerCapabilities Capabilities { get; private set; } =
        new(AcceptsExtendedConnect: false, AcceptsDatagrams: false, MaxSessions: 0);

    /// <summary>接続して HTTP/3 の初期化まで済ませる。</summary>
    /// <param name="endpoint">接続先。</param>
    /// <param name="host">TLS の <c>server_name</c> に載せる名前。</param>
    /// <param name="fingerprint">受け入れる証明書の SHA-256。</param>
    /// <param name="log">経過の書き出し先。</param>
    /// <param name="token">取り消し。</param>
    internal static async Task<Http3Connection> ConnectAsync(
        IPEndPoint endpoint,
        string host,
        byte[] fingerprint,
        Action<string> log,
        CancellationToken token)
    {
        if (!QuicConnection.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "この環境では System.Net.Quic が使えない。Windows 11 / Windows Server 2022 以降か、"
                + "libmsquic を入れた Linux が要る");
        }
        var options = BuildOptions(endpoint, host, fingerprint);
        var connection = await QuicConnection.ConnectAsync(options, token).ConfigureAwait(false);
        var http3 = new Http3Connection(connection, log);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(SetupDeadline);
            await http3.InitialiseAsync(deadline.Token).ConfigureAwait(false);
        }
        catch
        {
            await http3.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        return http3;
    }

    /// <summary>QUIC 側の設定を組み立てる。</summary>
    private static QuicClientConnectionOptions BuildOptions(
        IPEndPoint endpoint,
        string host,
        byte[] fingerprint) => new()
        {
            RemoteEndPoint = endpoint,
            DefaultStreamErrorCode = ErrorCodes.RequestCancelled,
            DefaultCloseErrorCode = ErrorCodes.NoError,
            // **既定は 0 本。** 明示しないとサーバは制御ストリームも開けない。
            MaxInboundUnidirectionalStreams = MaxInboundStreams,
            MaxInboundBidirectionalStreams = MaxInboundStreams,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = [new SslApplicationProtocol("h3")],
                TargetHost = host,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    MatchesFingerprint(certificate, fingerprint),
            },
        };

    /// <summary>
    /// 証明書を指紋 1 つと突き合わせる。信頼鎖も名前も見ない。
    /// </summary>
    /// <remarks>
    /// ブラウザの <c>serverCertificateHashes</c> と同じ抜け道を手で書いたもの。
    /// **この見本のためだけの緩め方で、本番の構成に写さないこと。** 比較は
    /// <see cref="CryptographicOperations.FixedTimeEquals"/> で、長さの違いも
    /// そこで落ちる。
    /// </remarks>
    private static bool MatchesFingerprint(X509Certificate? certificate, byte[] fingerprint)
    {
        if (certificate is null)
        {
            return false;
        }
        using var parsed = new X509Certificate2(certificate);
        return CryptographicOperations.FixedTimeEquals(
            parsed.GetCertHash(HashAlgorithmName.SHA256),
            fingerprint);
    }

    /// <summary>制御ストリームを開いて SETTINGS を交換する。</summary>
    /// <remarks>
    /// **受け口を駆動役より先に用意する** のと同じ理由で、駆動役はここで回す。
    /// 相手の制御ストリームは自分の SETTINGS の直後に届きうる。
    /// </remarks>
    private async Task InitialiseAsync(CancellationToken token)
    {
        _control = await _connection
            .OpenOutboundStreamAsync(QuicStreamType.Unidirectional, token)
            .ConfigureAwait(false);
        await _control.WriteAsync(BuildControlStreamHead(), token).ConfigureAwait(false);
        await _control.FlushAsync(token).ConfigureAwait(false);

        _dispatcher = Task.Run(DispatchAsync, CancellationToken.None);

        Capabilities = await _peerCapabilities.Task.WaitAsync(token).ConfigureAwait(false);
        if (!Capabilities.SupportsWebTransport)
        {
            throw new InvalidOperationException(
                $"サーバが WebTransport を受けない: {Capabilities}");
        }
    }

    /// <summary>制御ストリームの見出しと SETTINGS を組み立てる。</summary>
    /// <remarks>
    /// <para>
    /// <c>ENABLE_CONNECT_PROTOCOL</c> は**出さない。** 出すのはサーバで、RFC 8441 §3 は
    /// 「サーバが受け取っても効果はない」と述べる。ブラウザも出さない。
    /// </para>
    /// <para>
    /// WebTransport の可否は**2 通りで通知する。** 仕様は可否 (<c>ENABLE_WEBTRANSPORT</c>)
    /// から数 (<c>WEBTRANSPORT_MAX_SESSIONS</c>) へ移ったが、読む側が片方しか見て
    /// いないことがある。
    /// </para>
    /// <para>
    /// <c>H3_DATAGRAM</c> には**ここだけ嘘がある。** draft-ietf-webtrans-http3 §3.1 が
    /// 両端に要求するので出さないとサーバに断られるが、.NET の
    /// <see cref="System.Net.Quic"/> は QUIC データグラムの API を持たないので
    /// <c>max_datagram_frame_size</c> は出ていない。RFC 9297 §2.1.1 はこれを
    /// 禁じている。詳細は <c>README.md</c> の「.NET で満たせないところ」。
    /// </para>
    /// </remarks>
    private static byte[] BuildControlStreamHead()
    {
        var payload = new byte[64];
        var payloadLength = Http3Frames.WriteSettings(payload,
        [
            (SettingIdentifiers.H3Datagram, 1),
            (SettingIdentifiers.EnableWebTransport, 1),
            (SettingIdentifiers.WebTransportMaxSessions, 1),
            (SettingIdentifiers.MaxFieldSectionSize, Http3Frames.MaxHeaderBlockLength),
            // 動的テーブルを使わせない。容量 0 なら相手は挿入命令を送れず、
            // こちらがブロックされることもない (RFC 9204 §3.2.2)。
            (SettingIdentifiers.QpackMaxTableCapacity, 0),
            (SettingIdentifiers.QpackBlockedStreams, 0),
        ]);

        var head = new byte[SetupBufferLength];
        var written = VarInts.Write(head, StreamTypes.Control);
        written += Http3Frames.WriteFrame(
            head.AsSpan(written),
            FrameTypes.Settings,
            payload.AsSpan(0, payloadLength));
        return head[..written];
    }

    /// <summary>拡張 CONNECT を送ってセッションを開く。</summary>
    internal async Task<WebTransportSession> OpenSessionAsync(
        string authority,
        string path,
        string? origin,
        CancellationToken token)
    {
        var connect = await _connection
            .OpenOutboundStreamAsync(QuicStreamType.Bidirectional, token)
            .ConfigureAwait(false);
        // CONNECT ストリームの ID がそのままセッション ID になる
        // (draft-ietf-webtrans-http3 §3.2)。
        var session = new WebTransportSession(this, connect, connect.Id, _log);
        // **応答を待つ前に登録する。** サーバはセッションを受け入れた直後から
        // ストリームを開いてよいので、200 を読んでから登録すると取り逃す。
        lock (_guard)
        {
            _sessions[connect.Id] = session;
        }
        try
        {
            await connect
                .WriteAsync(ConnectRequests.Build(authority, path, origin), token)
                .ConfigureAwait(false);
            await connect.FlushAsync(token).ConfigureAwait(false);

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(ResponseDeadline);
            var status = await ReadResponseStatusAsync(connect, deadline.Token).ConfigureAwait(false);
            if (status is < 200 or > 299)
            {
                throw new SessionRefusedException(status);
            }
            session.StartReadingCapsules(_shutdown.Token);
            return session;
        }
        catch
        {
            Forget(session);
            connect.Abort(QuicAbortDirection.Both, ErrorCodes.RequestCancelled);
            throw;
        }
    }

    /// <summary>応答の HEADERS フレームから <c>:status</c> を読む。</summary>
    /// <remarks>
    /// **上限は要求側と同じ。** <c>MAX_FIELD_SECTION_SIZE</c> として通知した数字は
    /// 要求にも応答にも掛かる。フレーム共通の 1 MiB を応答側だけに許すと、
    /// 通知した数字が片方でしか効かない。中身は <c>:status</c> 1 つ。
    /// </remarks>
    private static async Task<int> ReadResponseStatusAsync(QuicStream connect, CancellationToken token)
    {
        var (frameType, payload) = await Http3Frames
            .ReadFrameAsync(connect, Http3Frames.MaxHeaderBlockLength, token)
            .ConfigureAwait(false);
        if (frameType != FrameTypes.Headers)
        {
            throw new InvalidDataException(
                $"CONNECT の応答より前に別のフレームが来た (RFC 9114 §4.1): 0x{frameType:x}");
        }
        return Qpack.ReadStatus(payload);
    }

    /// <summary>セッションのために新しい QUIC ストリームを開く。</summary>
    internal ValueTask<QuicStream> OpenOutboundAsync(QuicStreamType type, CancellationToken token) =>
        _connection.OpenOutboundStreamAsync(type, token);

    /// <summary>台帳からセッションを外す。</summary>
    internal void Forget(WebTransportSession session)
    {
        lock (_guard)
        {
            _ = _sessions.Remove(session.Id);
        }
    }

    /// <summary>接続に来るストリームを配り続ける。</summary>
    private async Task DispatchAsync()
    {
        try
        {
            while (!_shutdown.IsCancellationRequested)
            {
                var stream = await _connection
                    .AcceptInboundStreamAsync(_shutdown.Token)
                    .ConfigureAwait(false);
                // 見出しを読むところで止まるので、受け取りの繰り返しから外す。
                // ここで待つと、1 本黙っている相手が以後の配り分けを止める。
                _ = Task.Run(() => AdoptAsync(stream), CancellationToken.None);
            }
        }
        catch (OperationCanceledException)
        {
            // こちらから畳んだ。
        }
        catch (QuicException error)
        {
            _log($"接続が終わった: {error.QuicError}");
            _peerCapabilities.TrySetException(error);
        }
    }

    /// <summary>1 本の受信ストリームを見出しで振り分ける。</summary>
    private async Task AdoptAsync(QuicStream stream)
    {
        try
        {
            if (stream.Type == QuicStreamType.Unidirectional)
            {
                await AdoptUnidirectionalAsync(stream).ConfigureAwait(false);
                return;
            }
            await AdoptBidirectionalAsync(stream).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 畳んだ。
        }
        catch (Exception error) when (error is QuicException or IOException or InvalidDataException)
        {
            _log($"受信ストリームを手放した: {error.Message}");
            stream.Abort(QuicAbortDirection.Read, ErrorCodes.GeneralProtocolError);
        }
    }

    private async Task AdoptUnidirectionalAsync(QuicStream stream)
    {
        var streamType = await VarInts.ReadAsync(stream, _shutdown.Token).ConfigureAwait(false);
        switch (streamType)
        {
            case StreamTypes.Control:
                await ReadControlStreamAsync(stream).ConfigureAwait(false);
                break;
            case StreamTypes.WebTransportUnidirectional:
                await RouteAsync(stream, unidirectional: true).ConfigureAwait(false);
                break;
            case StreamTypes.Push:
                // プッシュは 1 つも許していない。`MAX_PUSH_ID` を送っていないので
                // 上限は 0 (RFC 9114 §4.6)。1 本手放すだけでは、仕様が接続を
                // 落とすよう定めている形を通すことになる。
                CloseConnection(ErrorCodes.StreamCreationError, "サーバがプッシュストリームを開いた");
                break;
            default:
                // 知らない型は手放す。溜めると相手に資源を握られる (RFC 9114 §6.2)。
                stream.Abort(QuicAbortDirection.Read, ErrorCodes.StreamCreationError);
                break;
        }
    }

    private async Task AdoptBidirectionalAsync(QuicStream stream)
    {
        var signal = await VarInts.ReadAsync(stream, _shutdown.Token).ConfigureAwait(false);
        if (signal != Http3Frames.WebTransportBidirectionalSignal)
        {
            // HTTP/3 でサーバが開いてよい双方向ストリームは WebTransport のものだけ
            // (draft-ietf-webtrans-http3 §4.2)。要求は待たないので、接続ごとでは
            // なくそのストリームだけ手放す。
            stream.Abort(QuicAbortDirection.Both, ErrorCodes.StreamCreationError);
            return;
        }
        await RouteAsync(stream, unidirectional: false).ConfigureAwait(false);
    }

    /// <summary>見出しのセッション ID を読み、宛先へ渡す。</summary>
    private async Task RouteAsync(QuicStream stream, bool unidirectional)
    {
        var sessionId = await VarInts.ReadAsync(stream, _shutdown.Token).ConfigureAwait(false);
        WebTransportSession? session;
        lock (_guard)
        {
            _ = _sessions.TryGetValue((long)sessionId, out session);
        }
        if (session is null)
        {
            stream.Abort(QuicAbortDirection.Read, ErrorCodes.RequestCancelled);
            return;
        }
        session.Offer(stream, unidirectional);
    }

    /// <summary>
    /// 相手の制御ストリームを読む。SETTINGS の後も読み続ける。
    /// </summary>
    /// <remarks>
    /// **抜けてはならない。** ここで <c>while (true)</c> を諦めると、以後この接続の
    /// GOAWAY を誰も見なくなる。読み取り失敗 (FIN・リセット) も違反のうちで、
    /// 制御ストリームは閉じてはならない (RFC 9114 §6.2.1)。
    /// </remarks>
    private async Task ReadControlStreamAsync(QuicStream stream)
    {
        var (frameType, payload) = await Http3Frames
            .ReadFrameAsync(stream, Http3Frames.MaxFrameLength, _shutdown.Token)
            .ConfigureAwait(false);
        if (frameType != FrameTypes.Settings)
        {
            CloseConnection(ErrorCodes.MissingSettings, "制御ストリームの最初が SETTINGS ではない");
            return;
        }
        _ = _peerCapabilities.TrySetResult(ReadCapabilities(payload));

        while (!_shutdown.IsCancellationRequested)
        {
            (frameType, payload) = await Http3Frames
                .ReadFrameAsync(stream, Http3Frames.MaxFrameLength, _shutdown.Token)
                .ConfigureAwait(false);
            switch (frameType)
            {
                case FrameTypes.Settings:
                    CloseConnection(ErrorCodes.FrameUnexpected, "SETTINGS が 2 つ来た");
                    return;
                case FrameTypes.Data:
                case FrameTypes.Headers:
                case FrameTypes.PushPromise:
                    CloseConnection(ErrorCodes.FrameUnexpected, $"制御ストリームに 0x{frameType:x}");
                    return;
                case FrameTypes.GoAway:
                    _log($"GOAWAY: {DescribeGoAway(payload)}");
                    break;
                default:
                    // 制御ストリームに載ってよい型と GREASE は通す。弾きすぎると
                    // RFC 9114 §9 に反し、GREASE を送る相手で落ちる。
                    break;
            }
        }
    }

    /// <summary>GOAWAY の識別子を読む。</summary>
    private static string DescribeGoAway(byte[] payload) =>
        payload.Length == 0 ? "(空)" : VarInts.Read(payload, out _).ToString();

    /// <summary>SETTINGS のペイロードから対応状況を組み立てる。</summary>
    private PeerCapabilities ReadCapabilities(byte[] payload)
    {
        var extendedConnect = false;
        var datagrams = false;
        var enabled = false;
        var maxSessions = 0UL;
        var seen = new HashSet<ulong>();
        foreach (var (identifier, value) in Http3Frames.IterateSettings(payload))
        {
            // 同じ識別子が 2 度出るのは接続エラー (RFC 9114 §7.2.4.1)。後勝ちで
            // 上書きすると、相手は同じフレームの中でこちらの解釈をずらせる。
            if (!seen.Add(identifier))
            {
                CloseConnection(ErrorCodes.SettingsError, $"設定 0x{identifier:x} が 2 度来た");
                break;
            }
            if (Http3Frames.ReservedSettings.Contains(identifier))
            {
                CloseConnection(ErrorCodes.SettingsError, $"HTTP/2 から予約された設定 0x{identifier:x}");
                break;
            }
            switch (identifier)
            {
                case SettingIdentifiers.EnableConnectProtocol:
                    extendedConnect = ReadFlag(identifier, value);
                    break;
                case SettingIdentifiers.H3Datagram:
                    datagrams = ReadFlag(identifier, value);
                    break;
                case SettingIdentifiers.EnableWebTransport:
                    enabled = ReadFlag(identifier, value);
                    break;
                case SettingIdentifiers.WebTransportMaxSessions:
                    maxSessions = value;
                    break;
                default:
                    break;
            }
        }
        // 可否だけが来たら 1 本と見なす。可否に本数の情報はないので、いちばん
        // 少ない見積もりを採る。
        if (enabled && maxSessions == 0)
        {
            maxSessions = 1;
        }
        return new PeerCapabilities(extendedConnect, datagrams, maxSessions);
    }

    /// <summary>可否を表す設定の値を読む。0 と 1 以外は接続エラー。</summary>
    /// <remarks>
    /// <c>value == 1</c> で済ませない。済ませると 2 以上が「無効」として黙って
    /// 通る。安全側に倒れるので害が無いように見えるが、RFC 9297 §2.1.1 と
    /// draft-ietf-webtrans-http3-02 §3.1 はどちらも <c>H3_SETTINGS_ERROR</c> で
    /// 接続を終了することを求めている。
    /// </remarks>
    private bool ReadFlag(ulong identifier, ulong value)
    {
        switch (value)
        {
            case 0:
                return false;
            case 1:
                return true;
            default:
                CloseConnection(ErrorCodes.SettingsError, $"設定 0x{identifier:x} の値が {value}");
                return false;
        }
    }

    /// <summary>接続ごと畳む。</summary>
    private void CloseConnection(int code, string reason)
    {
        _log($"接続を畳む: {reason} (0x{code:x})");
        _ = _peerCapabilities.TrySetException(new InvalidDataException(reason));
        _ = _connection.CloseAsync(code).AsTask();
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        await _shutdown.CancelAsync().ConfigureAwait(false);
        try
        {
            await _dispatcher.ConfigureAwait(false);
        }
        catch (Exception error) when (error is QuicException or OperationCanceledException)
        {
            // 畳む途中の失敗は握りつぶす。
        }
        if (_control is not null)
        {
            await _control.DisposeAsync().ConfigureAwait(false);
        }
        await _connection.DisposeAsync().ConfigureAwait(false);
        _shutdown.Dispose();
    }
}
