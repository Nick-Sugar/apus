namespace Apus.Sample.Codecs;

/// <summary>
/// 要求ストリームの「データ」— DATA フレームの中身を連結したもの — を読む口。
/// </summary>
/// <remarks>
/// <para>
/// **カプセルはストリームに直に載らない。** RFC 9297 §3.1 は、HTTP/3 で要求の
/// データストリームを「対応するストリーム ID の DATA フレームで送られた全バイト」
/// と定める。カプセルは DATA フレームを跨いでよいので、フレームの境界では切らず
/// 1 本のバイト列として渡す。
/// </para>
/// <para>
/// 応答の HEADERS を読み終えた位置から使う。それより後の HEADERS (トレーラ) と
/// 知らない型 (GREASE を含む) は溜めずに読み捨てる (RFC 9114 §9)。要求ストリームに
/// 載ってはならない型は <see cref="InvalidDataException"/> にする。
/// </para>
/// </remarks>
internal sealed class DataStream(Stream inner) : Stream
{
    /// <summary>読み捨てるときの 1 回分。</summary>
    private const int SkipChunkLength = 4 * 1024;

    /// <summary>
    /// 要求ストリームに載ってはならないフレーム型 (RFC 9114 §4.1、§7.2.3〜§7.2.7)。
    /// </summary>
    /// <remarks>
    /// 順に CANCEL_PUSH・SETTINGS・PUSH_PROMISE・GOAWAY・MAX_PUSH_ID。
    /// HTTP/2 から予約された型 (<see cref="Http3Frames.ReservedFrameTypes"/>) も
    /// 同じく <c>H3_FRAME_UNEXPECTED</c>。
    /// </remarks>
    private static ReadOnlySpan<ulong> ForbiddenFrameTypes =>
    [
        FrameTypes.CancelPush,
        FrameTypes.Settings,
        FrameTypes.PushPromise,
        FrameTypes.GoAway,
        FrameTypes.MaxPushId,
    ];

    /// <summary>読みかけの DATA フレームに残っている中身のバイト数。</summary>
    private ulong _remaining;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }
        if (!await WaitForPayloadAsync(cancellationToken).ConfigureAwait(false))
        {
            return 0;
        }
        var want = (int)Math.Min((ulong)buffer.Length, _remaining);
        var read = await inner.ReadAsync(buffer[..want], cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            throw new EndOfStreamException("DATA フレームの中身が途中で終わった");
        }
        _remaining -= (ulong)read;
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    /// <summary>
    /// 中身の残っている DATA フレームに行き当たるまで見出しを読み進める。
    /// フレームの境界でストリームが終わっていれば <see langword="false"/>。
    /// </summary>
    private async ValueTask<bool> WaitForPayloadAsync(CancellationToken token)
    {
        while (_remaining == 0)
        {
            var first = new byte[1];
            if (await inner.ReadAsync(first, token).ConfigureAwait(false) == 0)
            {
                return false;
            }
            var frameType = await ReadVarIntAfterFirstByteAsync(first[0], token).ConfigureAwait(false);
            var length = await VarInts.ReadAsync(inner, token).ConfigureAwait(false);
            if (frameType == FrameTypes.Data)
            {
                _remaining = length;
                continue;
            }
            if (ForbiddenFrameTypes.Contains(frameType) || Http3Frames.ReservedFrameTypes.Contains(frameType))
            {
                throw new InvalidDataException(
                    $"要求ストリームに載ってはならないフレーム (H3_FRAME_UNEXPECTED, RFC 9114 §4.1): 0x{frameType:x}");
            }
            // トレーラの HEADERS と知らない型。溜めずに読み捨てる。
            await SkipAsync(length, token).ConfigureAwait(false);
        }
        return true;
    }

    private async ValueTask<ulong> ReadVarIntAfterFirstByteAsync(byte first, CancellationToken token)
    {
        var buffer = new byte[8];
        buffer[0] = first;
        var length = 1 << (first >> 6);
        if (length > 1)
        {
            await inner.ReadExactlyAsync(buffer.AsMemory(1, length - 1), token).ConfigureAwait(false);
        }
        return VarInts.Read(buffer.AsSpan(0, length), out _);
    }

    private async Task SkipAsync(ulong length, CancellationToken token)
    {
        var buffer = new byte[(int)Math.Min(length, SkipChunkLength)];
        var left = length;
        while (left > 0)
        {
            var want = (int)Math.Min(left, (ulong)buffer.Length);
            var read = await inner.ReadAsync(buffer.AsMemory(0, want), token).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("読み捨てるフレームが途中で終わった");
            }
            left -= (ulong)read;
        }
    }

    public override void Flush() => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
