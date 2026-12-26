using System.Net;
using System.Text.Json;

namespace Apus.Sample;

/// <summary>
/// <c>cargo run --manifest-path sample/server/Cargo.toml</c> が書き出す接続情報。
/// </summary>
/// <param name="Url">接続先。</param>
/// <param name="Fingerprint">受け入れる証明書の SHA-256。</param>
internal sealed record Manifest(Uri Url, byte[] Fingerprint)
{
    /// <summary><c>:authority</c> に載せる値。<c>host:port</c>。</summary>
    internal string Authority => Url.Authority;

    /// <summary><c>:path</c> に載せる値。</summary>
    internal string Path => Url.AbsolutePath;

    /// <summary>TLS の <c>server_name</c> に載せる名前。</summary>
    internal string Host => Url.Host;
}

/// <summary>
/// 接続情報の読み取り。
/// </summary>
/// <remarks>
/// サーバは起動のたびに証明書を作り直し、その指紋を Next.js の <c>public/</c> へ
/// 書き出す。**書き先は 1 か所** で、言語ごとに増やさない。増やすと、片方が古い
/// 指紋を掴んだときに理由の見えない接続失敗になる。
/// </remarks>
internal static class Manifests
{
    /// <summary>リポジトリの根からの位置。</summary>
    private const string ManifestPath = "sample/nextjs/public/certificate.json";

    /// <summary>SHA-256 の指紋を 16 進で表したときの長さ。</summary>
    private const int FingerprintHexLength = 64;

    /// <summary>接続情報を読む。</summary>
    internal static Manifest Read()
    {
        var path = System.IO.Path.Combine(FindRepositoryRoot(), ManifestPath);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"{ManifestPath} が無い。先に cargo run --manifest-path sample/server/Cargo.toml を動かすこと", path);
        }
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        var url = document.RootElement.GetProperty("url").GetString()
            ?? throw new InvalidDataException("url が無い");
        var fingerprint = document.RootElement.GetProperty("fingerprint").GetString()
            ?? throw new InvalidDataException("fingerprint が無い");
        return new Manifest(new Uri(url), DecodeFingerprint(fingerprint));
    }

    /// <summary>接続先をエンドポイントに解決する。</summary>
    /// <remarks>
    /// **<c>localhost</c> を使わない。** 多くの環境で <c>localhost</c> は <c>::1</c> に
    /// 先に解決され、IPv4 だけに束縛したサーバには届かない。サーバ側に記録が
    /// 何も残らないまま接続が切れるので、原因が見えない。サーバは
    /// <c>127.0.0.1</c> を書き出して曖昧さを消してある。
    /// </remarks>
    internal static IPEndPoint ToEndPoint(this Manifest manifest)
    {
        if (IPAddress.TryParse(manifest.Url.Host, out var literal))
        {
            return new IPEndPoint(literal, manifest.Url.Port);
        }
        var resolved = Dns.GetHostAddresses(manifest.Url.Host);
        if (resolved.Length == 0)
        {
            throw new InvalidOperationException($"{manifest.Url.Host} を解決できない");
        }
        return new IPEndPoint(resolved[0], manifest.Url.Port);
    }

    /// <summary>16 進の指紋をバイト列にする。</summary>
    /// <remarks>
    /// **形を確かめてから解く。** 壊れた指紋を黙って別の指紋にすると、照合には
    /// 失敗する (安全側に倒れる) が、理由の分からない接続失敗になる。
    /// </remarks>
    private static byte[] DecodeFingerprint(string hex)
    {
        if (hex.Length != FingerprintHexLength)
        {
            throw new InvalidDataException(
                $"sha-256 の指紋は 16 進 {FingerprintHexLength} 文字。受け取ったのは {hex.Length} 文字");
        }
        return Convert.FromHexString(hex);
    }

    /// <summary>実行ファイルの位置から遡ってリポジトリの根を探す。</summary>
    /// <remarks>
    /// 起動したディレクトリからの相対にすると、<c>dotnet run --project</c> と
    /// <c>cd sample/csharp &amp;&amp; dotnet run</c> で読み先が変わる。本体の
    /// <c>sample/server/src/main.rs</c> が <c>CARGO_MANIFEST_DIR</c> から組み立てて
    /// いるのと同じ理由。
    /// </remarks>
    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(System.IO.Path.Combine(directory.FullName, "Cargo.toml")))
            {
                return directory.FullName;
            }
            directory = directory.Parent;
        }
        throw new DirectoryNotFoundException("Cargo.toml が見つからない。リポジトリの中から動かすこと");
    }
}
