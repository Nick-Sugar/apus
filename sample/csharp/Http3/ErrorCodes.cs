namespace Apus.Sample.Http3;

/// <summary>
/// HTTP/3 のエラーコード (RFC 9114 §8.1、IANA "HTTP/3 Error Codes")。
/// </summary>
/// <remarks>
/// **記憶で書かない。** 0x0108 以降は名前と値が一段ずれやすく
/// (<c>H3_ID_ERROR</c> が 0x0108 で <c>H3_SETTINGS_ERROR</c> は 0x0109)、
/// 本体の <c>src/domain/errors.rs</c> はテストで値を固定してある。
/// </remarks>
internal static class ErrorCodes
{
    /// <summary>0x0100 正常終了。</summary>
    internal const int NoError = 0x0100;

    /// <summary>0x0101 一般的なプロトコル違反。</summary>
    internal const int GeneralProtocolError = 0x0101;

    /// <summary>0x0103 禁止されたストリームの生成。</summary>
    internal const int StreamCreationError = 0x0103;

    /// <summary>0x0104 必須の一方向ストリームが閉じられた。</summary>
    internal const int ClosedCriticalStream = 0x0104;

    /// <summary>0x0105 想定外のフレームを受信した。</summary>
    internal const int FrameUnexpected = 0x0105;

    /// <summary>0x0109 SETTINGS の内容が不正。</summary>
    internal const int SettingsError = 0x0109;

    /// <summary>0x010a 制御ストリームの最初のフレームが SETTINGS ではなかった。</summary>
    internal const int MissingSettings = 0x010a;

    /// <summary>0x010c リクエストが取り消された。</summary>
    internal const int RequestCancelled = 0x010c;
}
