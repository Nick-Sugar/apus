using System.Text;
using Apus.Sample.Codecs;
using Apus.Sample.Http3;

namespace Apus.Sample;

/// <summary>
/// エコーサーバとの往復。経路ごとに折り返し方が違う。
/// </summary>
/// <remarks>
/// <para>
/// <c>sample/nextjs/app/echoes.ts</c> と同じ並びにしてある。ワイヤの上で何が
/// 起きるかはここだけ読めば分かる。
/// </para>
/// <para>
/// **データグラムの経路が 1 つ足りない。** ブラウザ側には
/// <c>exchangeDatagram</c> があるが、.NET の <see cref="System.Net.Quic"/> は
/// QUIC データグラムの API を持たないので書きようがない。
/// </para>
/// </remarks>
internal static class Echoes
{
    /// <summary>1 本のストリームから読み切る上限。</summary>
    /// <remarks>
    /// 相手が長さを決める確保なので上限が要る。1 MiB の往復まで試すので、
    /// その 4 倍を取ってある。
    /// </remarks>
    private const int MaxStreamLength = 4 * 1024 * 1024;

    /// <summary>大きなペイロードを流すときの 1 回分。</summary>
    private const int ChunkLength = 64 * 1024;

    /// <summary>双方向ストリームを開いて書き、同じストリームから読む。</summary>
    internal static async Task<string> ExchangeOnBidirectionalStreamAsync(
        WebTransportSession session,
        string text,
        CancellationToken token)
    {
        var stream = await session.OpenBidirectionalAsync(token).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            // サーバは読み切ってから返すので、FIN を立てないと返事が来ない。
            await stream
                .WriteAsync(Encoding.UTF8.GetBytes(text), completeWrites: true, token)
                .ConfigureAwait(false);
            var body = await Buffers.ReadToEndAsync(stream, MaxStreamLength, token).ConfigureAwait(false);
            return Encoding.UTF8.GetString(body);
        }
    }

    /// <summary>単方向ストリームで送り、サーバが開き返す単方向ストリームで受け取る。</summary>
    /// <remarks>
    /// 受け口は駆動役が常に回しているので、書いてから取りに行っても取り逃さない。
    /// **受け口を後から用意する形にしない** — 用意するまでに届いたものが捨てられる。
    /// </remarks>
    internal static async Task<string> ExchangeOnUnidirectionalStreamAsync(
        WebTransportSession session,
        string text,
        CancellationToken token)
    {
        var outgoing = await session.OpenUnidirectionalAsync(token).ConfigureAwait(false);
        await using (outgoing.ConfigureAwait(false))
        {
            await outgoing
                .WriteAsync(Encoding.UTF8.GetBytes(text), completeWrites: true, token)
                .ConfigureAwait(false);
        }
        var incoming = await session.AcceptUnidirectionalAsync(token).ConfigureAwait(false);
        await using (incoming.ConfigureAwait(false))
        {
            var body = await Buffers.ReadToEndAsync(incoming, MaxStreamLength, token).ConfigureAwait(false);
            return Encoding.UTF8.GetString(body);
        }
    }

    /// <summary>サーバが開いた双方向ストリームを 1 本受け取って読む。</summary>
    /// <remarks>
    /// こちらから開く経路とは別の道。エコーでは動かないので、サーバはセッションが
    /// 立った直後に挨拶を 1 本送ってくる。
    /// </remarks>
    internal static async Task<string> ReadServerStreamAsync(
        WebTransportSession session,
        CancellationToken token)
    {
        var stream = await session.AcceptBidirectionalAsync(token).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var body = await Buffers.ReadToEndAsync(stream, MaxStreamLength, token).ConfigureAwait(false);
            // サーバはこちらが閉じるまで読み側を持っている。返す中身は無いので
            // 書き込みだけ畳む。
            stream.CompleteWrites();
            return Encoding.UTF8.GetString(body);
        }
    }

    /// <summary>大きなペイロードを双方向ストリームで往復させ、戻ったバイト数を返す。</summary>
    /// <remarks>
    /// 1 通にも 1 フレームにも収まらない量を流して、フロー制御と再組み立てを通す。
    /// 短い文字列の往復では、この経路は 1 度も試されない。
    /// </remarks>
    internal static async Task<long> ExchangeLargePayloadAsync(
        WebTransportSession session,
        int size,
        CancellationToken token)
    {
        var stream = await session.OpenBidirectionalAsync(token).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var counting = Buffers.CountToEndAsync(stream, token);
            var chunk = new byte[ChunkLength];
            Array.Fill(chunk, (byte)'a');
            var sent = 0;
            while (sent < size)
            {
                var length = Math.Min(chunk.Length, size - sent);
                await stream.WriteAsync(chunk.AsMemory(0, length), token).ConfigureAwait(false);
                sent += length;
            }
            stream.CompleteWrites();
            return await counting.ConfigureAwait(false);
        }
    }
}
