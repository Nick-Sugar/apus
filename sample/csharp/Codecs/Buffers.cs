namespace Apus.Sample.Codecs;

/// <summary>
/// 相手が長さを決める読み取り。
/// </summary>
/// <remarks>
/// <para>
/// **確保は申告値ではなく受信量に追従させる。** <c>new byte[declared]</c> を置いて
/// から読み始めると、確保する量を相手が決めることになる。数バイト送って上限
/// いっぱいを掴ませ、あとは黙っていられる。上限を置いてあっても、握らせ続け
/// られること自体は変わらない。
/// </para>
/// <para>
/// 刻んで読み、届いたぶんだけ伸ばす。上限は呼び出し側が用途ごとに決める。
/// </para>
/// </remarks>
internal static class Buffers
{
    /// <summary>最初に確保する量。これを超えたぶんは倍々で伸ばす。</summary>
    private const int InitialChunkLength = 4 * 1024;

    /// <summary>ちょうど <paramref name="length"/> バイト読む。</summary>
    internal static async Task<byte[]> ReadExactlyGrowingAsync(
        Stream stream,
        int length,
        CancellationToken token)
    {
        var buffer = new byte[Math.Min(length, InitialChunkLength)];
        var filled = 0;
        while (filled < length)
        {
            if (filled == buffer.Length)
            {
                Array.Resize(ref buffer, (int)Math.Min(length, (long)buffer.Length * 2));
            }
            var read = await stream
                .ReadAsync(buffer.AsMemory(filled, buffer.Length - filled), token)
                .ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException($"{length} バイト待っていたが {filled} バイトで終わった");
            }
            filled += read;
        }
        return buffer;
    }

    /// <summary>終わりまで読む。<paramref name="limit"/> を超えたら失敗させる。</summary>
    internal static async Task<byte[]> ReadToEndAsync(Stream stream, int limit, CancellationToken token)
    {
        var buffer = new byte[InitialChunkLength];
        var filled = 0;
        while (true)
        {
            if (filled == buffer.Length)
            {
                if (buffer.Length >= limit)
                {
                    throw new InvalidDataException($"ストリームが長すぎる: {limit} バイトを超えた");
                }
                Array.Resize(ref buffer, (int)Math.Min(limit, (long)buffer.Length * 2));
            }
            var read = await stream
                .ReadAsync(buffer.AsMemory(filled, buffer.Length - filled), token)
                .ConfigureAwait(false);
            if (read == 0)
            {
                Array.Resize(ref buffer, filled);
                return buffer;
            }
            filled += read;
        }
    }

    /// <summary>終わりまで読み、バイト数だけ数える。</summary>
    /// <remarks>
    /// 1 MiB の往復で中身を溜める理由がない。数えるだけなら確保は一定で済む。
    /// </remarks>
    internal static async Task<long> CountToEndAsync(Stream stream, CancellationToken token)
    {
        var buffer = new byte[InitialChunkLength];
        var total = 0L;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, token).ConfigureAwait(false);
            if (read == 0)
            {
                return total;
            }
            total += read;
        }
    }
}
