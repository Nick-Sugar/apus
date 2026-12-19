using System.Net.Quic;
using System.Threading.Channels;
using Apus.Sample.Codecs;

namespace Apus.Sample.Http3;

/// <summary>
/// 1 本の WebTransport セッション。
/// </summary>
/// <remarks>
/// <para>
/// 受信の 2 経路 (双方向・単方向) は駆動役から積まれる。**待つ側が経路ごとに
/// 分かれていること**が要点で、1 つの錠にまとめると片方を待つ間もう片方を
/// 受け取れない。
/// </para>
/// <para>
/// データグラムの経路は無い。.NET の <see cref="System.Net.Quic"/> に QUIC
/// データグラムの API が無いため。<c>README.md</c> の「.NET で満たせないところ」
/// を参照。
/// </para>
/// </remarks>
internal sealed class WebTransportSession
{
    /// <summary>受信ストリームを積んでおける本数。</summary>
    /// <remarks>
    /// **キューは有界にする。** 応用が読まない間、相手は開くだけでこちらの
    /// メモリを伸ばせる。**溢れたときに捨てるのは新しいほう** — 古いほうを
    /// 捨てると、上限ぶん開くだけで先に届いた正当な保留分を押し出せる。
    /// </remarks>
    private const int IncomingCapacity = 16;

    /// <summary>ストリーム見出しの作業バッファ。信号値 + セッション ID。</summary>
    private const int StreamHeaderLength = 16;

    /// <summary>終了カプセルの作業バッファ。</summary>
    private const int CloseBufferLength = 16 + Capsules.MaxCloseReasonLength;

    /// <summary>DATA フレームの見出し (型 + 長さ) の最大長。</summary>
    private const int DataFrameHeaderLength = 16;

    private readonly Http3Connection _owner;
    private readonly QuicStream _connect;
    private readonly Action<string> _log;
    private readonly Channel<QuicStream> _bidirectional = CreateQueue();
    private readonly Channel<QuicStream> _unidirectional = CreateQueue();
    private readonly SemaphoreSlim _sending = new(1, 1);
    private bool _closed;

    internal WebTransportSession(Http3Connection owner, QuicStream connect, long id, Action<string> log)
    {
        _owner = owner;
        _connect = connect;
        _log = log;
        Id = id;
    }

    /// <summary>セッション ID。CONNECT ストリームの ID と同じ。</summary>
    internal long Id { get; }

    private static Channel<QuicStream> CreateQueue() =>
        Channel.CreateBounded<QuicStream>(new BoundedChannelOptions(IncomingCapacity)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
        });

    /// <summary>駆動役から受信ストリームを渡される。</summary>
    internal void Offer(QuicStream stream, bool unidirectional)
    {
        var queue = unidirectional ? _unidirectional : _bidirectional;
        if (!queue.Writer.TryWrite(stream))
        {
            _log("受信ストリームのキューが一杯。新しいほうを捨てた");
            stream.Abort(QuicAbortDirection.Read, ErrorCodes.RequestCancelled);
        }
    }

    /// <summary>双方向ストリームを開く。</summary>
    internal async Task<QuicStream> OpenBidirectionalAsync(CancellationToken token)
    {
        var stream = await _owner
            .OpenOutboundAsync(QuicStreamType.Bidirectional, token)
            .ConfigureAwait(false);
        await WriteStreamHeadAsync(stream, Http3Frames.WebTransportBidirectionalSignal, token)
            .ConfigureAwait(false);
        return stream;
    }

    /// <summary>単方向ストリームを開く。</summary>
    internal async Task<QuicStream> OpenUnidirectionalAsync(CancellationToken token)
    {
        var stream = await _owner
            .OpenOutboundAsync(QuicStreamType.Unidirectional, token)
            .ConfigureAwait(false);
        await WriteStreamHeadAsync(stream, StreamTypes.WebTransportUnidirectional, token)
            .ConfigureAwait(false);
        return stream;
    }

    /// <summary>サーバが開いた双方向ストリームを 1 本受け取る。</summary>
    internal ValueTask<QuicStream> AcceptBidirectionalAsync(CancellationToken token) =>
        _bidirectional.Reader.ReadAsync(token);

    /// <summary>サーバが開いた単方向ストリームを 1 本受け取る。</summary>
    internal ValueTask<QuicStream> AcceptUnidirectionalAsync(CancellationToken token) =>
        _unidirectional.Reader.ReadAsync(token);

    /// <summary>ストリームの見出し (信号値とセッション ID) を書く。</summary>
    private async Task WriteStreamHeadAsync(QuicStream stream, ulong signal, CancellationToken token)
    {
        var head = new byte[StreamHeaderLength];
        var written = VarInts.Write(head, signal);
        written += VarInts.Write(head.AsSpan(written), (ulong)Id);
        await stream.WriteAsync(head.AsMemory(0, written), token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
    }

    /// <summary>CONNECT ストリームのカプセルを読み続ける役を起こす。</summary>
    /// <remarks>
    /// **終わりは自力では分からない。** セッションの終わりは CONNECT ストリームが
    /// 閉じること (draft-ietf-webtrans-http3 §5)。見張らないと、閉じられたあとも
    /// 受信を待つ側が永久に残る。
    /// </remarks>
    internal void StartReadingCapsules(CancellationToken token) =>
        _ = Task.Run(() => ReadCapsulesAsync(token), CancellationToken.None);

    private async Task ReadCapsulesAsync(CancellationToken token)
    {
        try
        {
            // カプセルは DATA フレームの中身に載る (RFC 9297 §3.1)。
            var data = new DataStream(_connect);
            while (true)
            {
                var capsule = await Capsules.ReadCapsuleAsync(data, token).ConfigureAwait(false);
                if (capsule is null)
                {
                    _log($"セッション {Id}: CONNECT ストリームが閉じた");
                    break;
                }
                Report(capsule);
            }
        }
        catch (OperationCanceledException)
        {
            // 畳んだ。
        }
        catch (Exception error) when (error is QuicException or IOException or InvalidDataException)
        {
            _log($"セッション {Id}: カプセルの読み取りが終わった ({error.Message})");
        }
        finally
        {
            // 受信の待ちを畳む。**自分から閉じたときも同じ扱いにする** —
            // 相手からのときだけ畳むと、自分で閉じた側にだけタスクが残る。
            _ = _bidirectional.Writer.TryComplete();
            _ = _unidirectional.Writer.TryComplete();
            _owner.Forget(this);
        }
    }

    /// <summary>読み取ったカプセルを 1 行にする。</summary>
    private void Report(Capsule capsule)
    {
        switch (capsule.CapsuleType)
        {
            case CapsuleTypes.DrainSession:
                // 終了予告。**このあとも使ってよい (MAY)** ので、状態は動かさない。
                _log($"セッション {Id}: WT_DRAIN_SESSION (終了予告)");
                break;
            case CapsuleTypes.CloseSession:
                _log($"セッション {Id}: WT_CLOSE_SESSION code={capsule.ErrorCode} reason={capsule.Reason}");
                break;
            default:
                // 知らない型は黙って捨てる (RFC 9297 §3.2)。
                break;
        }
    }

    /// <summary>終了カプセルを送ってセッションを畳む。</summary>
    /// <remarks>
    /// **状態を進める前に検証する。** 逆にすると、符号化に失敗したとき状態だけ
    /// 進んでカプセルは出ず、2 度目の呼び出しが成功を返す。呼び出し側は畳んだ
    /// つもり、相手には何も届かない。
    /// </remarks>
    internal async Task CloseAsync(uint code, string reason, CancellationToken token)
    {
        var capsule = new byte[CloseBufferLength];
        var capsuleLength = Capsules.WriteCloseSession(capsule, code, reason);
        // カプセルは DATA フレーム 1 つに包み、1 回で書く (RFC 9297 §3.1)。
        var buffer = new byte[DataFrameHeaderLength + capsuleLength];
        var written = Http3Frames.WriteFrame(buffer, FrameTypes.Data, capsule.AsSpan(0, capsuleLength));

        await _sending.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            await _connect.WriteAsync(buffer.AsMemory(0, written), completeWrites: true, token)
                .ConfigureAwait(false);
        }
        finally
        {
            _ = _sending.Release();
        }
    }
}
