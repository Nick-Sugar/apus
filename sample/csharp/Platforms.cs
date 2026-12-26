using System.Runtime.Versioning;

// `System.Net.Quic` は msquic のある環境でしか動かない。何も言わないと、
// analyzer は `net9.0` を「どこでも動く」と見て CA1416 を出す。
//
// **`QuicConnection.IsSupported` の確認は別に要る。** ここで宣言できるのは
// OS の種類までで、Windows なら 11 / Server 2022 以降、Linux なら libmsquic が
// 入っていること、という条件は実行時にしか分からない。
[assembly: SupportedOSPlatform("windows")]
[assembly: SupportedOSPlatform("linux")]
[assembly: SupportedOSPlatform("macos")]
