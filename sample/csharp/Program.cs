using System.Text;
using Apus.Sample.Http3;

namespace Apus.Sample;

/// <summary>
/// ブラウザ以外のクライアントから <c>sample/server/src/main.rs</c> へ繋ぐ見本。
/// </summary>
/// <remarks>
/// <para>
/// <c>sample/nextjs/</c> と同じサーバに、同じ経路を辿って繋ぐ。違うのは相手が
/// ブラウザでないことと、データグラムの経路が無いこと。
/// </para>
/// <para>
/// 使い方は <c>README.md</c>。
/// </para>
/// </remarks>
internal static class Program
{
    /// <summary>受け付けていない経路。404 で断られること。</summary>
    private const string RejectedPath = "/nope";

    /// <summary>大きなペイロードの試験に使う量。</summary>
    private const int LargePayloadBytes = 1024 * 1024;

    /// <summary>送る文字列。</summary>
    private const string Message = "hello from c#";

    /// <summary>
    /// 名乗るオリジン。
    /// </summary>
    /// <remarks>
    /// <para>
    /// **ブラウザ以外のクライアントに <c>origin</c> の義務は無い。** それでも
    /// 載せるのは、繋ぐ先の <c>sample/server/src/main.rs</c> がブラウザ相手の見本と
    /// して、<c>origin</c> の無い相手を 403 で断るため。
    /// </para>
    /// <para>
    /// **サーバが照合していることの確認でもある。** 値を変えれば 403 になる。
    /// WebTransport にプリフライトは無く同一オリジンポリシーも掛からないので、
    /// サーバが照合しないかぎり悪意あるページが利用者のブラウザを踏み台にできる。
    /// </para>
    /// </remarks>
    private const string Origin = "http://127.0.0.1";

    /// <summary>1 経路にかける上限。</summary>
    private static readonly TimeSpan StepDeadline = TimeSpan.FromSeconds(30);

    private static int _failures;

    private static async Task<int> Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        using var interrupt = new CancellationTokenSource();
        Console.CancelKeyPress += (_, argument) =>
        {
            argument.Cancel = true;
            interrupt.Cancel();
        };

        try
        {
            var manifest = Manifests.Read();
            Report("target", manifest.Url.ToString());
            Report("sha-256", Convert.ToHexString(manifest.Fingerprint).ToLowerInvariant());

            await RunSessionAsync(manifest, interrupt.Token).ConfigureAwait(false);
            await ProbeRejectedPathAsync(manifest, interrupt.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            Fail("setup", error);
            Note("サーバが動いているか確かめること: cargo run --manifest-path sample/server/Cargo.toml");
        }

        Console.WriteLine();
        Console.WriteLine(_failures == 0 ? "すべて通った" : $"{_failures} 件落ちた");
        return _failures == 0 ? 0 : 1;
    }

    /// <summary>セッションを 1 本張って、経路を順に試す。</summary>
    private static async Task RunSessionAsync(Manifest manifest, CancellationToken token)
    {
        var connection = await Http3Connection
            .ConnectAsync(manifest.ToEndPoint(), manifest.Host, manifest.Fingerprint, Note, token)
            .ConfigureAwait(false);
        await using (connection.ConfigureAwait(false))
        {
            Report("settings", Describe(connection.Capabilities));
            var session = await connection
                .OpenSessionAsync(manifest.Authority, manifest.Path, Origin, token)
                .ConfigureAwait(false);
            Report("session", $"established (id {session.Id})");

            // サーバ発のストリームを先に取る。挨拶はセッションが立った直後に届く。
            await StepAsync(
                "server stream",
                async step => Quote(await Echoes.ReadServerStreamAsync(session, step).ConfigureAwait(false)),
                token).ConfigureAwait(false);

            await StepAsync(
                "bidirectional",
                async step => VerifyEcho(
                    await Echoes.ExchangeOnBidirectionalStreamAsync(session, Message, step)
                        .ConfigureAwait(false)),
                token).ConfigureAwait(false);

            await StepAsync(
                "unidirectional",
                async step => VerifyEcho(
                    await Echoes.ExchangeOnUnidirectionalStreamAsync(session, Message, step)
                        .ConfigureAwait(false)),
                token).ConfigureAwait(false);

            await StepAsync(
                "large payload",
                async step => VerifyLength(
                    await Echoes.ExchangeLargePayloadAsync(session, LargePayloadBytes, step)
                        .ConfigureAwait(false)),
                token).ConfigureAwait(false);

            await StepAsync(
                "close capsule",
                async step =>
                {
                    await session.CloseAsync(0, "done", step).ConfigureAwait(false);
                    return "sent WT_CLOSE_SESSION";
                },
                token).ConfigureAwait(false);

            // **応答を書いてすぐ閉じない。** 書き込みが飛ぶ前に CONNECTION_CLOSE が
            // 届くことがある。相手が読み終えるだけの間を置く。
            await Task.Delay(TimeSpan.FromMilliseconds(200), token).ConfigureAwait(false);
        }
    }

    /// <summary>受け付けていない経路へ繋ぎ、断られることを確かめる。</summary>
    /// <remarks>
    /// 別の QUIC 接続を張る。**断られてもその接続は残る** はずで、セッションが
    /// 1 本も立たないだけ。ここで見たいのは <c>:status</c> が 404 であること。
    /// </remarks>
    private static async Task ProbeRejectedPathAsync(Manifest manifest, CancellationToken token)
    {
        await StepAsync("rejected path", async step =>
        {
            var connection = await Http3Connection
                .ConnectAsync(manifest.ToEndPoint(), manifest.Host, manifest.Fingerprint, Note, step)
                .ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                try
                {
                    _ = await connection
                        .OpenSessionAsync(manifest.Authority, RejectedPath, Origin, step)
                        .ConfigureAwait(false);
                    throw new InvalidOperationException($"{RejectedPath} が受け入れられてしまった");
                }
                catch (SessionRefusedException refused)
                {
                    return $"{RejectedPath} → :status {refused.Status}";
                }
            }
        }, token).ConfigureAwait(false);
    }

    /// <summary>1 経路を試して結果を 1 行にする。</summary>
    private static async Task StepAsync(string label, Func<CancellationToken, Task<string>> step, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(StepDeadline);
        try
        {
            Report(label, await step(deadline.Token).ConfigureAwait(false));
        }
        catch (Exception error)
        {
            Fail(label, error);
        }
    }

    /// <summary>折り返しが送った文字列と一致するかを見る。</summary>
    private static string VerifyEcho(string echoed) =>
        echoed == Message
            ? $"{Quote(echoed)} (一致)"
            : throw new InvalidDataException($"折り返しが違う: {Quote(echoed)}");

    /// <summary>折り返ったバイト数が送った量と一致するかを見る。</summary>
    private static string VerifyLength(long echoed) =>
        echoed == LargePayloadBytes
            ? $"{echoed} バイト (一致)"
            : throw new InvalidDataException($"折り返しが {echoed} バイト、送ったのは {LargePayloadBytes} バイト");

    /// <summary>相手の対応状況を 1 行にする。</summary>
    private static string Describe(PeerCapabilities capabilities) =>
        $"extended-connect={capabilities.AcceptsExtendedConnect} "
        + $"h3-datagram={capabilities.AcceptsDatagrams} "
        + $"max-sessions={capabilities.MaxSessions}";

    /// <summary>
    /// 相手が決めた文字列を記録に流す形にする。
    /// </summary>
    /// <remarks>
    /// **素のまま出さない。** 双方向の上書き文字 (U+202E など) は正当な UTF-8 なので
    /// 通り、端末やログ閲覧器の上で行の残りが逆順に描かれる。経路やオリジンを
    /// 別物に見せかけられる。
    /// </remarks>
    private static string Quote(string value) =>
        System.Text.Json.JsonSerializer.Serialize(value);

    private static void Report(string label, string detail) =>
        Console.WriteLine($"{label,-14} {detail}");

    private static void Note(string detail) =>
        Console.WriteLine($"{"",-14} {detail}");

    private static void Fail(string label, Exception error)
    {
        _failures += 1;
        Console.WriteLine($"{label,-14} 落ちた: {error.Message}");
    }
}
