//! quinn のストリームへ HTTP/3 の制御要素を書き出す。
//!
//! # 書き込みも相手に待たされる
//!
//! 期限は読み取りにだけ置けばよいと考えたくなるが、**書き込みも同じだけ待たされる。**
//! QUIC のフロー制御は受け手が窓を決めるので、`initial_max_stream_data_*` を 0 で
//! 通知したまま広げない相手には `write_all` が永久に返らない。生存確認を入れて
//! いるぶんアイドルタイムアウトでも解けない。
//!
//! 効き方は置き場所で変わる。
//!
//! - `accept_session` の中で 400 を書くところが止まると、その接続は以後どの
//!   セッションも受けられない。待っているタスクが接続の複製を握るので
//!   [`ConnectionState::drop`] も走らず、QUIC 接続ごと残り続ける。数バイト送って
//!   窓を開けないだけで成立し、接続を並べたぶんだけ積み上がる。
//! - 錠の内側で止まるところ (GOAWAY、終了カプセル) は、以後その口を使う呼び出しが
//!   すべて止まる。`close` は状態を先に進めるので、2 度目は成功を返しながら
//!   相手には何も届かない。
//!
//! # 応用のデータには置かない
//!
//! ここを通すのは**本クレートが決めた固定長の制御データ**だけ。SETTINGS、CONNECT、
//! GOAWAY、カプセル、ストリーム見出しがそれにあたり、どれも高々数百バイトで、
//! 待たされることに意味がない。
//!
//! [`crate::presentation::streams::SendStream::write_all`] は通さない。あちらは
//! 応用のデータで、フロー制御で止まるのは背圧そのもの。期限で切ると、ゆっくり
//! 読む正当な相手への送信が失敗する。
//!
//! [`ConnectionState::drop`]: crate::presentation::connections::WebTransportConnection

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use core::time::Duration;

/// 制御データを書き切るのに待つ上限。
///
/// 読み取り側の期限 (`SETTINGS_DEADLINE`、`REQUEST_DEADLINE`、`RESPONSE_DEADLINE`)
/// と揃えてある。ここを通るのは高々数百バイトなので、10 秒で窓が開かない相手は
/// 死んでいるか、開ける気がないかのどちらか。
pub const WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// 期限つきで書き切る。
///
/// 期限切れは [`Http3ErrorCode::ExcessiveLoad`]。RFC 9114 §8.1 の
/// 「相手が過大な負荷を生みかねない振る舞いを見せた」に載せる。窓を開けないまま
/// こちらに資源を握らせ続けるのがまさにそれで、他に当てはまる符号がない。
///
/// **打ち切った時点で途中まで書けていることがある。** 呼び出し側は失敗したストリームを
/// 使い回さず、捨てるかリセットすること。呼び出し箇所はすべてそうなっている。
pub async fn write_all_within_deadline(
    stream: &mut quinn::SendStream,
    data: &[u8],
) -> Result<()> {
    tokio::time::timeout(WRITE_DEADLINE, stream.write_all(data))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::ExcessiveLoad))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_read_side_deadlines() {
        // 読み書きで別々の値にする理由がない。片方だけ延ばすと、どちらが先に
        // 切れるかが場所ごとに変わって追いにくくなる。
        assert_eq!(WRITE_DEADLINE, Duration::from_secs(10));
    }
}
