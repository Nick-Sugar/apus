using System.Buffers.Binary;
using System.Text;

namespace Apus.Sample.Codecs;

/// <summary>カプセル型 (RFC 9297 と draft-ietf-webtrans-http3-16 §6)。</summary>
internal static class CapsuleTypes
{
    /// <summary>HTTP Datagram をストリーム上で運ぶ (RFC 9297 §3.5)。</summary>
    internal const ulong Datagram = 0x00;

    /// <summary>セッションの終了通知 (<c>WT_CLOSE_SESSION</c>)。</summary>
    internal const ulong CloseSession = 0x2843;

    /// <summary>セッションの終了予告 (<c>WT_DRAIN_SESSION</c>)。</summary>
    internal const ulong DrainSession = 0x78ae;
}

/// <summary>読み取ったカプセル 1 つ。</summary>
/// <param name="CapsuleType">カプセル型。</param>
/// <param name="ErrorCode">終了カプセルのアプリケーション定義コード。</param>
/// <param name="Reason">終了カプセルの理由。</param>
internal sealed record Capsule(ulong CapsuleType, uint ErrorCode, string Reason);

/// <summary>
/// Capsule Protocol (RFC 9297 §3.2)。CONNECT ストリームの本体はこの並び。
/// </summary>
/// <remarks>
/// <para>
/// **知らない型は黙って捨て、読み飛ばして次を解く (MUST)。** 長さが大きいことを
/// 理由に打ち切ってはならない。読み捨てるだけなら確保は一定で済むので、ここに
/// 上限を置く理由もない。
/// </para>
/// <para>
/// **1 つずつ解く。** 読み切ってから解くと、終了予告が届いた時点では分からず、
/// セッションが終わるまで持ち越しになる。「まだ使えるうちに知らせる」という
/// 予告の意味が消える。
/// </para>
/// </remarks>
internal static class Capsules
{
    /// <summary>終了理由の最大長 (draft-ietf-webtrans-http3-16 §6)。</summary>
    internal const int MaxCloseReasonLength = 1024;

    /// <summary>終了カプセルとして受け入れる最大長。コード 4 バイト + 理由。</summary>
    private const int MaxCloseCapsuleLength = 4 + MaxCloseReasonLength;

    /// <summary>読み飛ばすときの 1 回分。</summary>
    private const int SkipChunkLength = 4 * 1024;

    /// <summary>セッション終了カプセルを書く。</summary>
    internal static int WriteCloseSession(Span<byte> destination, uint errorCode, string reason)
    {
        var reasonBytes = Encoding.UTF8.GetBytes(reason);
        if (reasonBytes.Length > MaxCloseReasonLength)
        {
            throw new ArgumentException($"終了理由は {MaxCloseReasonLength} バイトまで", nameof(reason));
        }
        var written = VarInts.Write(destination, CapsuleTypes.CloseSession);
        written += VarInts.Write(destination[written..], (ulong)(4 + reasonBytes.Length));
        BinaryPrimitives.WriteUInt32BigEndian(destination[written..], errorCode);
        written += 4;
        reasonBytes.CopyTo(destination[written..]);
        return written + reasonBytes.Length;
    }

    /// <summary>カプセルを 1 つ読む。ストリームが終わっていれば <see langword="null"/>。</summary>
    internal static async Task<Capsule?> ReadCapsuleAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[1];
        if (await stream.ReadAsync(header, token).ConfigureAwait(false) == 0)
        {
            return null;
        }
        var capsuleType = await ReadVarIntAfterFirstByteAsync(stream, header[0], token).ConfigureAwait(false);
        var length = await VarInts.ReadAsync(stream, token).ConfigureAwait(false);

        if (capsuleType != CapsuleTypes.CloseSession)
        {
            // 終了カプセル以外は溜めない。予告は値が空、データグラムはこの
            // クライアントが扱わない、知らない型は読み飛ばす対象。
            await SkipAsync(stream, length, token).ConfigureAwait(false);
            return new Capsule(capsuleType, 0, string.Empty);
        }
        if (length > MaxCloseCapsuleLength)
        {
            throw new InvalidDataException($"終了カプセルが長すぎる: {length}");
        }
        var value = await Buffers
            .ReadExactlyGrowingAsync(stream, (int)length, token)
            .ConfigureAwait(false);
        if (value.Length < 4)
        {
            throw new InvalidDataException("終了カプセルに終了コードが無い");
        }
        var errorCode = BinaryPrimitives.ReadUInt32BigEndian(value);
        return new Capsule(capsuleType, errorCode, Encoding.UTF8.GetString(value.AsSpan(4)));
    }

    /// <summary>先頭 1 バイトを読み終えた状態から可変長整数を解く。</summary>
    /// <remarks>
    /// ストリームの終わりを検出するために先頭 1 バイトだけ先に読むので、
    /// <see cref="VarInts.ReadAsync"/> をそのままは使えない。
    /// </remarks>
    private static async ValueTask<ulong> ReadVarIntAfterFirstByteAsync(
        Stream stream,
        byte first,
        CancellationToken token)
    {
        var buffer = new byte[8];
        buffer[0] = first;
        var length = 1 << (first >> 6);
        if (length > 1)
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(1, length - 1), token).ConfigureAwait(false);
        }
        return VarInts.Read(buffer.AsSpan(0, length), out _);
    }

    /// <summary>値を溜めずに読み飛ばす。</summary>
    private static async Task SkipAsync(Stream stream, ulong length, CancellationToken token)
    {
        var buffer = new byte[(int)Math.Min(length, SkipChunkLength)];
        var left = length;
        while (left > 0)
        {
            var want = (int)Math.Min(left, (ulong)buffer.Length);
            var read = await stream.ReadAsync(buffer.AsMemory(0, want), token).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("カプセルの値が途中で終わった");
            }
            left -= (ulong)read;
        }
    }
}
