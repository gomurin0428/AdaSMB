# AdaSMB

[English](README.md) | 日本語

AdaSMB は、GNAT の通常の Ada ランタイムだけを使って実装した、SMB
3.1.1 (dialect `0x0311`) と SMB 2.1 (`0x0210`) の同期型クライアント
ライブラリです。これは
SMB パケットを生成するだけのサンプルではなく、NTLMv2 と Kerberos での
ログオン、署名・暗号化したセッション、ファイル I/O、ディレクトリ操作までを
実装します。

## 対応範囲

* TCP 445（ポートは API で変更可能）上で、既定は SMB 3.1.1 のみ。
  `Connect (..., Dialects => SMB_311_Or_21)` は SMB 2.1 も提示しますが、
  その場合は能動的な攻撃者が要求から 3.1.1 を取り除いて 2.1 を強制でき
  ます。既定の `SMB_311_Only` では、2.1 を選んだサーバーを拒否します。
  結果は `Negotiated_Dialect` で分かります。3.1.1 のネゴシエーションは
  SHA-512 の preauth integrity hash で保護します。
* サーバーが cipher をネゴシエーションしたときは、SMB 3.1.1 の暗号化
  （AES-128-GCM、AES-128-CCM、AES-256-GCM、AES-256-CCM。クライアントが
  この順に提示し、サーバーが選びます）を使います。認証後の要求は share の
  TREE_CONNECT も含めてすべて transform header に封入し、nonce は
  繰り返さないカウンターから取ります。応答はすべて封入されていて tag の
  検査に通らなければならず、そうでなければ接続を破棄します。
  `Is_Encrypted` で確認でき、`Connect (..., Require_Encryption => True)`
  は cipher をネゴシエーションしないサーバー（と 2.1）を拒否します。
  session や share の暗号化を求めるサーバーは、cipher があるときだけ
  受け入れます。CI では統合試験クライアントを、Samba と Windows ランナー
  自身の SMB サーバー（Windows Server 2025）を相手に暗号化して動かします。
  Samba では AES-256 の各 cipher を、Windows では 4 つの cipher を順に
  唯一の cipher にして試験します。`Negotiated_Cipher` で cipher が
  分かります。署名鍵はどの cipher でも AES-128 です。
* ログオンは NTLMv2（`Authenticate`）か Kerberos（`Authenticate_Kerberos`）
  で、どちらも SPNEGO を使います。どちらにするかは呼び出し側が選び、一方が
  失敗してももう一方には切り替えません。NTLMv2 のユーザー名は ASCII に限り
  ます（Unicode の完全な Windows 大文字化表を持たないため）。Kerberos には
  この制限がありません。文字列はすべて UTF-8 で渡します。ファイル名と、
  NTLMv2 のパスワード・ドメイン・サーバー名は UTF-16LE に厳密に変換し、
  非 BMP 文字の surrogate pair も扱います。
* ログオンは、どのサーバー宛てかを伝えます。`cifs/` と、`Connect` に渡した
  ホスト名の組です。NTLMv2 では、Windows サーバーがこれを確かめる設定に
  できます（`SmbServerNameHardeningLevel` が 1 か 2）。ほかのサーバー宛ての
  ログオンを中継されないためです。そのサーバーは、自分のコンピューター名と
  アドレスを受け入れ、別名は拒否します。ドメインに参加していないサーバーは、
  自分の DNS 名も拒否しました。そうした名前で接続するときは、`Service_Host` に
  コンピューター名を指定してください。ドメインに参加しているサーバーでは、
  まだ試していません。
* Kerberos は Active Directory ドメインのアカウントに、ユーザー名と
  パスワードでログオンします。ユーザー名は、アカウントの名前でも
  ユーザープリンシパル名（`alice@example.com`）でも構いません。チケットは
  ライブラリ自身が TCP 88 番ポートで取得します。相手は、呼び出し側が指定した
  ドメインコントローラーか、ドメインの DNS 名の最初のアドレスです。
  * ユーザープリンシパル名を使うには、ドメインコントローラーが、受け取った要求を
    応答で確認しなければなりません（RFC 6806 11 節）。Samba と Windows Server 2025 は
    そうします。このログオンを試した相手は、まだ Samba だけです。
  * 暗号は AES だけです（暗号化タイプ 17 と 18）。ユーザーのアカウントにも
    サーバーのアカウントにも AES 鍵が必要です。Windows のドメインで事前認証を
    不要にしたアカウントには、AES の指定（`msDS-SupportedEncryptionTypes`）も
    必要です。
  * チケットは `cifs/` と `Connect` に渡したホスト名の組に対するもので、
    サーバーはそれを開けることを証明しなければなりません。IP アドレスや別名
    など、ドメインの知らない名前で接続するときは、`Service_Host` に
    サーバーの本来の名前を指定します。
  * クライアントの時計は合っていなくても構いません。
  * セッションはチケットの期限で終わります。既定では 10 時間、Protected Users の
    メンバーは 4 時間です。それ以降の操作は `SMB.NT_Status_Error` になり、
    `Last_NT_Status` は `SMB.Status_Network_Session_Expired` です。
    `Disconnect` を呼んでから、接続とログオンをやり直してください。
  * ログオンの通信を記録できる相手は、NTLMv2 と同じように、パスワードを
    オフラインで推測できます。ネットワーク上の攻撃者にほかに何ができるかは、
    設計書の[セキュリティの注意](docs/kerberos-design.md#security-notes)に
    あります。
  * keytab、チケットキャッシュ、証明書、ユーザーと別のドメインにある
    サーバーには対応していません。
  * CI では、NTLM を拒否する Samba のドメインコントローラーと、試験が自分で
    作ったチケットを受け取る Windows サーバーを相手に試験しています。CI とは別に、
    仮想マシンの Windows Server 2025 のドメインコントローラーにログオンする試験も
    あります。
* 最終 Session Setup 応答と、その後の暗号化しない通信に SMB signing を必須と
  します。
  SMB 3.1.1 は、セッション鍵とセッションの preauth integrity hash から
  導出（SP 800-108）した鍵を使い、AES-128-CMAC で署名します。SMB 2.1 は
  セッション鍵の HMAC-SHA256 の先頭 16 byte を検証します。署名検証に
  失敗したフレームや不正な相関番号は接続を破棄します。
  署名は改ざん検知であり、ファイル内容を隠すのは暗号化だけです。
* AES-128-GMAC 署名は、呼び出し側が許可したときだけ提示します。
  `Connect (..., Signing => AES_CMAC_Or_GMAC)` とすると AES-CMAC、
  AES-GMAC の順に提示し、サーバーが選びます。どちらになったかは
  `Negotiated_Signing` で分かります。必要なのは、AES-GMAC しか受け付けない
  サーバーにつなぐときだけです。AES-GMAC は message id から nonce を作り
  ますが、サーバーは同じ鍵で同じ番号を 2 度使うことがあり、そのとき通信
  経路上の攻撃者は署名を偽造できます
  （[CVE-2026-126983](https://www.samba.org/samba/security/CVE-2026-126983.html)）。
  Samba は AES-GMAC を廃止しました。0.3.0 と 0.4.0 は常に AES-GMAC を
  提示し、しかも AES-CMAC より先に提示します。
* 1 つの接続で、同時に 64 までの share を使えます。
  [複数の share](#複数の-share)を見てください。
* 同時に行える操作は 1 つだけです。接続・ハンドルはスレッドセーフではありません。
  異なる接続の `Connect` 呼び出しも、
  owner ID の割当てを共有するため外部で直列化してください。
  ハンドルには単調な整数 owner ID、
  epoch、open ticket を記録し、foreign/stale/closed handle はネットワーク
  I/O より前に拒否します。切断した share や、別の接続の share も同じです。
* `Query_Information` は開いたファイルのサイズ、割当てサイズ、属性、
  4 つの時刻をサーバーに問い合わせます（FileNetworkOpenInformation。
  どのアクセスモードのハンドルでも使えます）。`List_Directory` も各項目の
  同じ時刻を返します。時刻はサーバーが送る FILETIME のままで、`To_Time` で
  `Ada.Calendar.Time` に変換できます。`Set_Size` は書き込み用に開いた
  ファイルを切り詰め、または伸ばします（FileEndOfFileInformation）。
* Windows のサーバーは、ジャンクションは自分でたどりますが、シンボリックリンクは
  クライアントに任せます。AdaSMB はたどらず、その操作は状態コード 16#8000_002D#
  （STATUS_STOPPED_ON_SYMLINK）の `SMB.NT_Status_Error` になります。Samba は、
  リンクを自分でたどります。（0.6.0 までのリリースは、ジャンクションに当たると接続が
  切れます。）
* `Remove_File`、`Remove_Directory`、`Rename` は、リンクやジャンクションそのものに
  働き、その先にあるものには触れません。`Rename` は、ファイルと、ファイルへのリンクの
  ためのものです。ディレクトリに使うと `SMB.NT_Status_Error` になります。（Samba の
  4.20 と 4.21 は、それでもリンクの先にあるものを消し、その名前を変えます。それより
  新しい版も、共有が `wide links = yes` ならそうします。）
* **ツリー全体をコピーするプログラムは、各 `Directory_Entry` の `Is_Link` を必ず
  調べ**、真の項目は、ファイルも含めて飛ばしてください。Windows のサーバーにある
  シンボリックリンクは開けません。ジャンクションの先には別の場所のファイルがあります。
  同じところを回り続けることもあります。Samba はどれがリンクかを知らせず、`Is_Link`
  は偽になります。そのため、入る深さにも上限を設けてください。
* **ツリー全体を削除するプログラムは、リンクの先に入ってはいけません**。入ると、別の
  場所のファイルを消します。そこで、どのディレクトリにも、最初に入るものも含めて、
  まず `Remove_Directory` を呼んでください（共有そのものは消せないので、除きます）。
  空のディレクトリと、リンクやジャンクションそのものは、それで消えます。状態コード
  16#C000_0101#（STATUS_DIRECTORY_NOT_EMPTY）で失敗したときだけ、中に入って
  ください。中のものを消したら、もう一度だけ `Remove_Directory` を呼びます。また同じ
  状態コードで失敗したら、サーバーが一覧に出さないものが残っているので、そこで
  あきらめてください。
  * 最初の呼び出しが 16#C000_0103#（STATUS_NOT_A_DIRECTORY）で失敗したら、それは
    Samba のサーバーにあるリンクです。最初に入るパスなら、ただのファイルかもしれません。
    `Remove_File` で消せます。
  * 4.22 より前の Samba では、リンクだと分かりません。それより新しい版も、共有が
    `wide links = yes` なら同じです。プログラムは、リンクの先のファイルも消します。
  * ほかの誰かが同時にツリーを変えられるときは、これでは防げません。
* サーバーがファイル、ディレクトリ、share について返したエラーでは、接続は切れ
  ません。`List_Directory` が、正しい UTF-16 でない名前、`/` や `\` を含む名前、
  100,000 を超える項目（`.` と `..` も数えます）のために `SMB.Protocol_Error` を
  発生させたときも同じです。不正な応答、通信の切断、タイムアウトでは接続が切れます。
  切れたかどうかは `Is_Connected` で分かります。エラーのあとで接続し直すときは、先に
  `Disconnect` を呼んでください。接続が残っていると、`Connect` は `SMB.Invalid_State`
  になります。
* フレームは 1 MiB に制限します。SMB2_GLOBAL_CAP_LARGE_MTU を持つサーバー
  （Windows も Samba も持ちます）なら、READ や WRITE 1 つで最大 960 KiB
  （クレジット 15 個）まで、サーバーの MaxReadSize や MaxWriteSize と付与済み
  クレジットの範囲で読み書きします。それ以外は 1 要求 64 KiB までです。
  受信オフセット・長さ・加算の範囲を検査します。SMB1、SMB 3.0・3.0.2、
  compression、compound、guest/null fallback は実装していません。
* `Read` と `Write` は、最初の応答を待たずに、最大 7.5 MiB を 32 個までの要求に
  分けて送ります。そのため、特に往復時間の長い回線で、大きな転送が速くなります。
  ただし、1 回の呼び出しで渡す量が少ないと速くなりません。8 MiB 以上ずつ渡して
  ください。`Write` と、手続きの `Read` は、どんな長さのデータも受け取ります。
  関数の `Read` は 1 MiB までです。
* `Write` が失敗したとき、データのどの部分が書き込まれたかは分かりません。
  書き込まれていない部分より後ろが書き込まれていることもあります。エラーの
  あとで続けるなら、その呼び出しの `Offset` からやり直してください。ファイルの
  大きさから、どこまで届いたかを判断しないでください。
* `Connect` の `Timeout_Seconds` は、要求一つ全体の送信と、応答一つ全体の
  待ち時間の上限です。どちらも 960 KiB になりうるので、1 Mbit/s 程度より遅い
  回線では大きくしてください。`Read` と `Write` は、どの要求への応答でもよいので、
  次の応答をこの時間まで待ちます。送られた要求をすべて同時に処理するサーバーは、
  最大 7.5 MiB をこの時間内に処理しなければなりません。既定の 10 秒なら、
  毎秒約 800 KB です。
* スタック使用量は証明の対象外です。`Connection` の状態（鍵を含めて約 14 KiB）と、
  フレーム・転送・要求・ディレクトリ
  一覧のバッファはヒープに置き、ソケットは 16 KiB 単位で読みます。応答の
  署名検証と NTLM 認証は HMAC-SHA256 / HMAC-MD5 を 64 byte のブロック単位で
  逐次計算し、相手が長さを決めるデータをスタックにコピーしません。
  `make stack-check` は公開 API ごとの最悪スタック量（GNAT ランタイムを除く
  静的見積り）が 256 KiB 以内であることを検査します（最大は `Authenticate`
  の約 225 KiB）。1 MiB 以上のスタックを持つスレッドやタスクから呼び出して
  ください。

公開 API は同期型です。`Read` と `Write` は、応答を待たずに複数の要求を送ることが
あります。ほかの操作は、一度に 1 要求だけを送信します。認証後の
LOGOFF、TREE_DISCONNECT、CREATE、CLOSE、READ、WRITE、QUERY_DIRECTORY、
QUERY_INFO、SET_INFO では SMB 2.x の `STATUS_PENDING` interim と対応する async final
response を扱います。interim は仕様に従って署名検証を行わず、要求との
相関、非ゼロ AsyncId、ERROR 本文の必須フィールドだけを確認します。interim は成功、
認証済みデータ、NTSTATUS として扱いません。最終応答は受信した元の
バイト列に対して通常どおり署名検証します。暗号化したセッションでは interim
も最終応答も暗号化されていなければならず、署名の代わりにそれぞれの tag を
検査します。
公式仕様への参照と検証結果は
[proof report](docs/proof-report.md#smb-21-asynchronous-interim-responses) に記載しています。

サーバーが認めたクレジットを数え、手元のクレジットで足りる要求だけを
送ります。NEGOTIATE 以外の要求は、自分が使う分に、残りが 128 に足りない分を
足して求めます（足りていれば 1 だけ求めます）。手元に残りがあるか、応答を
待っている要求がほかにあれば、クレジットを認めない応答も受け入れます。
どちらもなければ、もう何も送れないので接続を終えます。interim のあとの
最終応答は、クレジットを認めてはなりません。interim では待機時間を延長せず、
要求を送り終えたときに設定した絶対受信 deadline を適用します。複数の要求を
送っているときは、最終応答を受け取るたびに設定し直します。NEGOTIATE、
SESSION_SETUP、TREE_CONNECT の async 応答、compound、cancel は対応範囲外です。

「Pure Ada」は、実装が Ada であり C の暗号ライブラリや
`libsmbclient` をリンクしない、という意味です。`pragma Pure` という
Ada パッケージ属性を意味しません。GNAT.Sockets、GNAT.OS_Lib、
GNAT の通常ランタイムに依存します。既定のエントロピー源は Unix の
`/dev/urandom`、Windows の `BCryptGenRandom` (OS標準CSPRNG) です。
Windows版だけがOS乱数取得のために `bcrypt` をリンクし、AdaのOSアダプターで
直接呼び出します。ハッシュ・HMAC・NTLM・Kerberos・SMB署名は引き続きPure Adaです。
`Connect` の既存entropy callbackも利用できます。CSPRNG失敗時は代替せず
fail closedします。プロジェクトは実験的な段階です。

Windowsでは `OS=Windows_NT` からアダプターを自動選択します。
クロスビルドではコンパイラのtarget指定に加え `-XADASMB_OS=Windows_NT` または
`-XADASMB_OS=Unix` を明示してください。

未署名の最終認証失敗も拒否・切断しますが、要求対応と構造が正しいエラーは
`Last_Unverified_Authentication_Status` と例外メッセージで診断できます。
これは**未認証の相手による主張**です。`Last_NT_Status`には混ぜず、認証成功や
自動再試行の判断に使いません。値0は診断なし、Connect/Disconnectで消去します。

`Authenticate_Kerberos` の後は、ドメインコントローラーやサーバーがログオンを
拒否したエラーの番号を `Last_Kerberos_Error` で、その意味を例外メッセージで
確認できます。たとえば 24 はパスワードの誤り、7 はその名前のサーバーを
ドメインが知らないことを表します。ロックアウトされたアカウントなどでは、
ドメインコントローラーが NTSTATUS も添えることがあります。その値は
`Last_Unverified_Authentication_Status` に残り、
[ライブラリが知っている理由](docs/kerberos-design.md#errors)なら例外メッセージ
にも出ます。これらも認証されていません。

## SPARK による保証範囲

公開 API が実際に使う暗号計算、UTF 変換、認証（NTLMv2、Kerberos、SPNEGO）、
SMB ヘッダー・操作本文・フレームの解析／生成、転送の進捗計算、状態・ハンドル
管理を SPARK コアに置いています。別途作ったモデルだけの証明ではありません。
証明対象は実行時エラー不在と明記した境界・状態契約です。

CREATE と CLOSE の実際の `SMB.Client` 経路は、
`SMB.Core_Client` の型付きコーディネータを通ります。コアが Engine の
要求期待値から完全なパケットを構築し、暗号化しない要求には署名し、送信確認後だけ
応答を受け付けます。
`Read` と `Write` では、`SMB.Core_Window` が呼び出しの各部分を管理して次に何を
するかを決め、`SMB.Core_Transfer` が部分ごとの要求を組み立て、その応答を
取り込みます。ここで証明しているのは次のことです。どの部分も呼び出しのデータの
中にあり、応答を待っている部分どうしは重なりません。WRITE は、呼び出し側の
配列のうち、その部分のバイトを運びます。応答を受け入れるのは、待っている要求に
対して 1 回だけで、その要求の部分として扱います。READ のデータは、検証済みの
パケットからその部分の場所へ入り、呼び出し側の配列のほかのバイトは変わりません。
`Write` がエラーなしで終わるのは、サーバーがすべてのバイトを確認したときだけ
です。`Read` の結果には、その終わりまでのすべてのバイトがあり、手続きの `Read` が
途中で終わるのは、ファイルが終わるところだけです。エンジンは、応答が付与し要求が
消費するクレジットを数え、手元のクレジットで払えない要求は始めません。
不確かな送受信や不正応答では
再試行せず Engine を無効化し、ファサードが Channel を閉じます。ソケット I/O、
返却スライスの転送、割当て、例外処理、コンテナ寿命は信頼境界です。
認証、ディレクトリ列挙、DISPOSITION／RENAME も型付きコアを通り、
QUERY_INFO は `SMB.Core_Query`、ファイルサイズの設定は `SMB.Core_Resize`、
Kerberos のログオンは `SMB.Core_KDC` と `SMB.Core_Logon` を通ります。
接続・共有接続・切断は `SMB.Core_Connection` が要求と応答に基づく
状態更新を管理します。

ソケット経路は `SMB.Core_Transport` を使い、実際に送るネイティブ配列の
フレーム全バイト、部分受信のコピーと既存データの保持、部分送信の
残りスライスと進捗を証明対象にしています。OS が返すバイト数の意味、
ソケットループ、待機期限、割当て・初期化・例外処理は未証明です。

認証に渡す FILETIME の暦計算と 100ns 単位への切捨ては
`SMB.Core_Clock` で証明します。OS 時刻の取得・UTC 分解は信頼境界です。

相対パスと共有名は、文字列上の拒否規則・成功時の正確な区切り文字変換・
失敗時の出力消去も契約化しています。サーバー側のリンク解決や Unicode
正規化によるパスの意味まで証明するものではありません。

ただし公開 `SMB.Client` の呼び出し順序・バッファ割当て・例外処理、
ソケット、OS 乱数・時計、ランタイム、メモリ確保は信頼境界に残ります。
**公開 API 全体の無条件な安全性、暗号学的安全性、完全な SMB 準拠を証明した
という意味ではありません。** 証明結果・再現コマンドは
[`docs/proof-report.md`](docs/proof-report.md)、全ての非 SPARK 部分と前提は
[`docs/assurance.md`](docs/assurance.md) に記載します。

## API とビルド

主要 API は `SMB.Client` の `Connect`、`Authenticate`
（または `Authenticate_Kerberos`）、
`Connect_Share`、`Open_File`、`Read`、`Write`、`Close`、
`Query_Information`、`Set_Size`、`List_Directory`、`Make_Directory`、
`Remove_File`、
`Remove_Directory`、`Rename`、`Disconnect_Share`、`Disconnect` です。パスは
share 相対で、絶対パス・`..` の脱出・組み込み NUL は拒否されます。

### 複数の share

手続きの `Connect_Share` は既定の share に接続し、パスを渡す呼び出しは、その share に
対するものになります。`Connect_Share` には関数もあります。関数は `Share` を返し、
パスを渡す呼び出しは、どれもパスの前に `Share` を受け取れます。次の例は、ある share の
ファイルを別の share にコピーします。（大きなファイルには、
[example](example/smb_example.adb) のように、ヒープに置いた 8 MiB のバッファを使うと
速くなります。）

```ada
declare
   use type SMB.QWord;
   Source : constant SMB.Client.Share :=
     SMB.Client.Connect_Share (Client, "projects");
   Target : constant SMB.Client.Share :=
     SMB.Client.Connect_Share (Client, "backup");
   From : SMB.Client.Handle :=
     SMB.Client.Open_File (Client, Source, "plan.txt");
   To : SMB.Client.Handle :=
     SMB.Client.Open_File
       (Client, Target, "plan.txt", SMB.Client.Write_Only,
        SMB.Client.Create_Or_Truncate);
   Data : SMB.Bytes (0 .. 65_535);
   Count : Natural;
   Offset : SMB.QWord := 0;
begin
   loop
      SMB.Client.Read (Client, From, Offset, Data, Count);
      exit when Count = 0;
      SMB.Client.Write (Client, To, Offset, Data (0 .. Count - 1));
      Offset := Offset + SMB.QWord (Count);
   end loop;
   SMB.Client.Close (Client, To);
   SMB.Client.Close (Client, From);
   SMB.Client.Disconnect_Share (Client, Target);
   SMB.Client.Disconnect_Share (Client, Source);
end;
```

* コピー元とコピー先は、別のファイルでなければなりません。同じファイルだと、最初の
  `Read` の前に `Create_Or_Truncate` が空にします。
* `Connect_Share` を呼ぶたびに、その share の利用が 1 つ始まります。利用ごとに
  `Disconnect_Share` を 1 回呼んでください。プログラムの 2 つの部分が、互いを知らずに
  同じ share を使えます。クライアントが接続するのは 1 回だけで、最後の利用が終わると
  切断します。A から Z の大文字と小文字だけが違う名前は、同じ share とみなします。
* share の最後の利用が終わると、その share で開いたままのファイルも閉じます。
* 終わらせるものが残っていなければ、`Disconnect_Share` は何もしません。どの順番で
  呼んでも、エラーのあとで呼んでも構いません。
* サーバーが share を拒否すると、`Connect_Share` は `SMB.NT_Status_Error` に
  なります。プリンターと名前付きパイプ（`IPC$`）、それに、接続が暗号化されていない
  ときの暗号化必須の share では、`SMB.Protocol_Error` になります。どちらの場合も、
  接続とほかの share はそのまま使えます。
* 管理者が share を削除したときなど、使っている途中でサーバーが share を終わらせる
  ことがあります。すると、その share への呼び出しはどれも `SMB.NT_Status_Error` に
  なり、`Last_NT_Status` は `SMB.Status_Network_Name_Deleted` です。ほかの share は
  そのまま使えます。もう一度使うには、`Disconnect_Share`、`Connect_Share` の順に
  呼んでください。`Disconnect_Share` は `Last_NT_Status` を変えるので、先に値を
  確かめてください。
* 既定の share は、同時には 1 つだけです。同じ share に関数でも接続できます。それは
  別の利用になります。
* 1 つの接続の share は、どれも同じユーザーのものです。別のユーザーで使うには、別の
  接続が必要です。
* `Disconnect` は、開いたままのファイルを閉じ、すべての share を切断し、ログオフ
  します。`Connection` のスコープが終わるときも同じです。

### ビルドと試験

必要なものは GNAT、GPRbuild、GNU Make です。時刻変換は GNAT の
1ns 刻みの `Duration` を要求し、異なる精度のランタイムはコンパイル時に拒否します。

```sh
make build                  # 静的ライブラリ build/lib/libsmb.a
make test                   # 暗号、wire、UTF-8/UTF-16、SPNEGO のテストと spec_test
make unicode-test           # Python 標準 codec との Unicode 全スカラー差分試験
make ntlm-test              # NTLM challenge と認証出力の差分試験
make ntlm-client-test       # Python のサーバーを相手に、ソケット経由で Authenticate を試験
make crypto-test            # OpenSSL / Python と hash・HMAC の差分試験
make aes-test               # Python の cryptography と AES-128・AES-256 の差分試験
make cmac-test              # Python の cryptography と AES-128-CMAC の差分試験
make ccm-test               # Python の cryptography と AES-CCM（128・256 ビット鍵）の差分試験
make gcm-test               # Python の cryptography と AES-GCM（128・256 ビット鍵）の差分試験
make kdf-test               # Python の cryptography と SMB 3.1.1 の鍵導出の差分試験
make sha1-test              # Python の hashlib と SHA-1・HMAC-SHA1・PBKDF2（Kerberos 用）の差分試験
make kerberos-crypto-test   # Python の cryptography と Kerberos の AES 暗号化の差分試験
make kerberos-message-test  # Python での実装と Kerberos のログオンのメッセージの差分試験
make kerberos-exchange-test # Python の KDC を相手に、Kerberos のログオン全体を Python のクライアントと照合
make kerberos-logon-test    # Kerberos のログオンの SESSION_SETUP と鍵を Python と照合
make kerberos-client-test   # Python の KDC とサーバーを相手に、ソケット経由で Authenticate_Kerberos を試験
make signing-test           # SMB 2.1・3.1.1（CMAC と GMAC）の署名の組立て・改ざん拒否を Python と照合
make clock-test             # FILETIME の全暦日・秒・100ns 端数を Python と照合
make check                  # warnings-as-errors と依存関係検査（stack-check を含む）
make stack-check            # 公開 API ごとの最悪スタック使用量を GCC の呼び出しグラフで検査
make example                # build/bin/smb_example
make prove                  # GNATprove + cvc5/z3/alt-ergo が必要。未証明があれば失敗
make prove PROOF_CACHE=dir  # 同じ。変わっていない証明ゴールの結果を dir から取る
make prove PROOF_REPORT=statistics  # 検査ごとの証明器・時間・ステップ数（tests/proof_steps.py で集計）
make transport-test         # TCP 断片化、送受信 timeout、途中切断・復旧試験
make transfer-test          # Python のサーバーを相手に、ソケット経由で Read と Write を試験
make links-test             # 同じように、リンク、一覧、拒否される CLOSE を試験
make shares-test            # 同じように、1 つの接続で使う複数の share を試験
make integration            # 明示的にローカル Samba を起動する opt-in テスト
make mutation               # src/*.adb 全体に対する試験のミューテーションテスト（AdaMutant が必要）
make mutation-diff          # 同じことを origin/main から変わった行だけに行う
```

試験プログラムは、ライブラリも含めて `pragma Initialize_Scalars` と妥当性検査
（`-gnatVa`）付きでビルドします。出力を設定し忘れたサブプログラムは、古い値が
たまたま期待値と一致して通るのではなく、ほとんどの場合、試験に失敗します。

ライブラリのビルド（`smb.gpr`）は、SPARK のコアの事前条件とほとんどのアサーションを
実行時に検査しますが、事後条件は検査しません。事後条件は GNATprove が証明しており、
[docs/platinum-design.md](docs/platinum-design.md) の計画が進むにつれて、実行すると
重い仕様で結果を述べるようになるためです（[`contracts.adc`](contracts.adc)）。試験
プログラムはライブラリのソースを、すべての契約を検査してコンパイルします（ユニット
自身が検査を外している箇所を除く）。`-XADASMB_CONTRACT_CHECKS=all` を付ければ
ライブラリのビルドも同じになります。`spec_test` は仕様パッケージ（`SMB.Spec.*`）
だけを、公開ベクタと既知の値で動かします。

ライブラリと試験プログラムは `-O2` でコンパイルします。付けないと、署名と暗号化に
約 3 倍の時間がかかります。デバッガーでライブラリの中を追うときは、自分の
プロジェクトの `gprbuild` コマンドに `-cargs:Ada -O0 -g` を付けてください。
ライブラリも同じスイッチでコンパイルされます（gprbuild 25 で、別のスイッチで
ビルドした後にコンパイルし直すには `-s` も必要です）。

`make mutation` は [AdaMutant](https://github.com/gomurin0428/AdaMutant) で
試験と証明を検査します。AdaMutant と GNATprove は `PATH` に置きます（AdaMutant は
`ADAMUTANT=` でも指定できます）。AdaMutant は Alire でビルドします（`alr build`。
Libadalang も取得し、初回は 20 分ほどかかります）。ライブラリのソースに一度に一つだけ小さな変更
（演算子、リテラル、属性、条件、代入・呼び出し・`raise`・`return;` 一つを
`null` に置換）を加え、
`test_suite` を作り直して実行し、試験が気づかなかったミュータントは
GNATprove で変更したユニットを証明します
（[`tests/mutant_prove.py`](tests/mutant_prove.py)）。どちらも気づかなかった
変更が生き残ったミュータントです。照合試験が対象にしている単位（NTLM、ハッシュ・PBKDF2・AES・AES-CMAC・AES-CCM・AES-GCM・
鍵導出と署名、Kerberos、UTF 変換、時刻）のミュータントを `test_suite` が見逃したときは、
[`tests/mutant_tests.py`](tests/mutant_tests.py) がその照合試験も実行するので、
該当するすべての試験が見逃したミュータントだけが生き残ります。変更前の
ベースラインではすべての照合試験を実行するため、`make mutation` と
`make mutation-diff` にはそれらの試験が必要とするもの（Python の
`cryptography` パッケージを含む）が必要です。本体の中の契約・アサーション・
ghost コードも変更します（`and` の一方やアサーション pragma を取り除くものを含む）。
そうしたミュータントが証明を通れば、どこにも使われていない契約の一部（呼び出し側が
使わない事後条件の節、証明に要らないアサーション）か、本体がもっと強く言える契約を
示します。ミュータントの前に、AdaMutant は変更するユニットを GNATprove の証明警告
付きでもう一度証明し、何でも証明できてしまう箇所（常に False の事前条件、到達しない
コード）を一覧にします。
`src/smb-client.adb` と `src/smb-transport.adb` は対象外です。動作中の
サーバーか通信相手が必要で、統合試験と、Python のサーバーを相手にする試験でしか
動かせず、それらをミュータントごとに実行するには時間がかかりすぎるためです。設定は
[`adamutant.toml`](adamutant.toml) にあり、HTML と JSON のレポートは
`.adamutant/reports` に出ます。
[`tests/mutation_survivors.py`](tests/mutation_survivors.py) は、試験も証明も
検出しなかったミュータントと、証明だけが検出したミュータント（試験の不足の
候補）を、人が判断するために一覧にします。後者は AdaMutant の分類（実コードで
反例を確かめた「確定」、契約が言葉足らずな「契約が弱い」、「未決定」）で
分けます。契約のミュータントは候補にしません（試験では検出できないため）。何でも
証明できてしまう箇所も一覧にします。どちらも AdaMutant のコンソール出力から取り、
[`tests/adamutant_run.sh`](tests/adamutant_run.sh) がそれを
`.adamutant/console.txt` に残します。検出されなかったミュータントがあっても失敗にはせず、手で除外する
ものもありません。`-O2` のオブジェクトコードが変わらないミュータントは同値と
自動で判定し、残りは pull request で判断します。`PROOF_CACHE=dir` を付けると、
まずプロジェクト全体をキャッシュに証明し、AdaMutant がサンドボックスごとに
持つキャッシュもそこから始まるので、各ミュータントの証明は変わったゴールだけで
済みます。証明器はステップ数の上限（Makefile の `PROOF_STEPS`。`make prove`
も同じ値を使います）で止まるので、ミュータントが壊したゴールは負荷によらず
同じところで失敗します。変異させるユニットのうち、ずっと低い上限でも余裕を持って
証明できるもの（[`tests/mutant_low_steps.py`](tests/mutant_low_steps.py) が実行のたびに
確かめます）は、ミュータントもその上限で証明するので、壊れたゴールがより早く
失敗します。`make prove` には影響しません。

`make unicode-test` は Python 3 の標準 codec を独立した比較対象として、
NUL を除く全 1,112,063 Unicode スカラー、短いバイト列の全組合せ、
複合文字列・固定 seed の入力を検査します。NUL は SMB の方針で拒否します。
この差分試験は Unicode の意味的な形式証明ではありません。Python は
試験専用であり、ライブラリの実行時依存には追加されません。

`make crypto-test` は Python 3 と OpenSSL 3 の legacy provider が必要です。
MD4 は OpenSSL、MD5/SHA-256/SHA-512 と HMAC は Python の `hashlib`/`hmac` と比較し、
ブロック境界・長い鍵・最大入力長・配列下限の違いを検査します。これらは
試験専用の依存です。暗号学的強度や定時間性の証明ではなく、MD4/MD5 を
NTLM 互換用途以外の新しい設計に推奨するものでもありません。

`make aes-test` は Python の `cryptography` パッケージ（これも試験専用）が
必要です。AES-128 と AES-256 の暗号化（1 ブロックずつと 4 ブロック同時）と
復号を、FIPS 197 の例と SP 800-38A の AES-256 の例、さらに鍵長ごとに 1 ビット
だけを立てたすべての鍵と平文、すべての S-box 入力、シード固定の乱数ブロックで
比較します。S-box は表引きではなく計算で求め、秘密データに依存する表の添字を
使いません。これはコーディング規則であり、試験や証明で確かめた性質では
ありません。

`make cmac-test` は SMB 3.1.1 の署名 MAC である AES-128-CMAC を同じ
パッケージと比較します。RFC 4493 と NIST の例、サブ鍵の倍算のすべての経路を
通る鍵での 5 ブロックまでのすべての長さと 4 KiB までの大きなブロック境界前後の
長さ、64 KiB とフレーム上限前後の長さ、パディングでしか区別できない
メッセージ、シード固定の乱数メッセージを、一括と分割入力の両方で検査します。

`make ccm-test` は SMB 3.x のメッセージ暗号である AES-CCM を同じ
パッケージの `AESCCM` と、常に SMB の 11 バイト nonce と 16 バイト tag で
比較します。Microsoft の SMB 3.1.1 暗号化の例にある 4 つのメッセージ、
5 ブロックまでのすべてのデータ長と大きなブロック境界前後の長さ、フレーム
上限までのカウンターと長さフィールドが桁上がりする長さ、0 から 65,279
バイトまでの関連データ、1 ビットの変更、シード固定の乱数メッセージを
検査します。SMB の例が公開されていない AES-256-CCM は、同じ種類のメッセージ
を数を減らして 32 バイト鍵で検査します。各メッセージを複数の配列境界で
暗号化・復号し、tag や暗号文を変えたものは拒否してデータをゼロにすることも
確かめます。

`make gcm-test` は SMB 3.1.1 のメッセージ暗号である AES-GCM を同じ
パッケージの `AESGCM` と、常に SMB の 12 バイト nonce と 16 バイト tag で
比較します。Microsoft の SMB 3.1.1 暗号化の例にある 4 つのメッセージ、
5 ブロックまでのすべてのデータ長と大きなブロック境界前後の長さ、フレーム
上限までのカウンターが桁上がりする長さ、3 ブロックまでのすべての長さと
いくつかの長い関連データ、1 ビットの変更、シード固定の乱数メッセージを
検査します。AES-256-GCM は GCM 仕様の試験ケース 13〜16 と、同じ種類の
メッセージを数を減らして 32 バイト鍵で検査します。各メッセージを複数の
配列境界で暗号化・復号し、tag や暗号文を変えたものは拒否してデータを
ゼロにすることも確かめます。SMB 3.1.1 の AES-GMAC 署名の MAC である
GMAC は、GCM 仕様と NIST の CAVP にある平文なしの tag、10 ブロックまでの
すべての長さ、大きなブロック境界前後とフレーム上限の長さ、1 ビットの変更、
シード固定の乱数メッセージで検査し、それぞれ 1 回の呼び出しと、ブロック
単位に分けた入力の両方で確かめます。

`make kdf-test` は SMB 3.1.1 の鍵導出（HMAC-SHA256 を使うカウンターモードの
SP 800-108）を同じパッケージの `KBKDFHMAC` と比較します。Microsoft が公開して
いる 3.1.1 の署名鍵・暗号化鍵・復号鍵 12 個、全ビット 0 と全ビット 1 の入力、
シード固定の乱数のセッション鍵と preauth ハッシュを、3 つのラベルすべてで、
16 バイト鍵と AES-256 用の 32 バイト鍵の両方について検査します。後者は
32 バイトのセッション鍵からの導出も検査します。

`make sha1-test` は SHA-1、HMAC-SHA1、PBKDF2 を Python の `hashlib`・`hmac` と
比較します。RFC 2202 と RFC 6070 の試験値、200 バイトまでのすべての長さと
フレーム上限までの大きなブロック境界前後の長さ、導出する鍵のすべての長さ、
シード固定の乱数のパスワードと salt を検査します。

`make kerberos-crypto-test` は Kerberos の AES 暗号化（暗号化タイプ 17 と 18、
RFC 3962）を、同じ `cryptography` パッケージの AES-CBC と `hashlib` で組み立てた
結果と比較します。すべての key usage、100 バイトまでのすべての平文の長さと
フレーム上限までの大きなブロック境界前後の長さ、シード固定の乱数の
パスワードから作る鍵、長さの組ごとの n-fold（RFC 3961）を検査し、変更した
メッセージは拒否してデータをゼロにすることも確かめます。

`make kerberos-message-test` は、Kerberos のログオンで送るメッセージを、同じ
名前・鍵・チケットから
[`tests/kerberos_reference.py`](tests/kerberos_reference.py) が作るものと
1 バイトずつ比較し、応答から読み取った値も同じスクリプトの結果と比較します。
応答には、種類ごとに 1 つのメッセージのすべての長さでの切り詰めと、すべての
バイトを何通りかに変えたもの、シード固定の乱数で壊したものを含めます。

`make kerberos-exchange-test` は、Python で書いた小さな KDC とサーバー
（[`tests/kerberos_kdc.py`](tests/kerberos_kdc.py)）を相手に、Kerberos の
ログオン全体を行います。相手は要求を本物と同じように検査します。すべての
要求、応答ごとの状態、セッション鍵を、同じ規則で書いた Python の
クライアントと比較します。対象は、時計が何年もずれている場合やいろいろな
種類のアカウントでの正常なログオン、応答のどこか 1 か所が誤っている
ログオン、要求が KDC に届く前に書き換えられたログオン、シード固定の乱数で
壊した応答です。

`make kerberos-logon-test` は、その続きとして SMB サーバーへのログオンを
試験します。SESSION_SETUP 要求は、Python が組み立てたものと 1 バイトずつ
比較します。応答は、その応答自身が運ぶ鍵で署名されています。受け取った後の
セッションの鍵は、Python が導出した鍵と一致しなければなりません。対象は、
SMB 2.1 と 3.1.1、すべての暗号と署名アルゴリズム、2 通りの長さの
セッション鍵を乱数で組み合わせたログオンです。さらに、どこか 1 か所が
誤っている応答と、1 バイトだけ壊した応答も受け取らせます。壊した応答から
セッションができてはなりません。

`make kerberos-client-test`
（[`tests/kerberos_integration.py`](tests/kerberos_integration.py)）は、同じ
KDC とサーバーをこのマシンのポートで待ち受けさせ、
`SMB.Client.Authenticate_Kerberos` を呼び出します。share への接続まで進む
正常なログオンのほか、KDC・サーバー・ネットワークの失敗の仕方ごとに 1 つ
ずつログオンし、呼び出し側が受け取るメッセージも確かめます。

`make ntlm-client-test`
（[`tests/ntlm_integration.py`](tests/ntlm_integration.py)）は、同じように
`SMB.Client.Authenticate` を呼び出します。サーバーはパスワードを知っていて、
challenge への応答の全体を、どのサーバー宛てのログオンかも含めて、Python の
計算と比較します。サーバーが拒否するログオンも試します。

`make transfer-test`
（[`tests/transfer_integration.py`](tests/transfer_integration.py)）は、同じように
`Read` と `Write` を、署名だけの接続と暗号化した接続で呼び出します。サーバーは、
クライアントが送るべき数の要求を送り終えるまで応答を待ち、それより多く送って
こないことを確かめます。そのあと、順序を入れ替える、足りない量だけ返す、一部を
拒否する、先に「あとで答える」と返す、クレジットを少ししか認めない、途中で
ファイルを大きくする、接続を切る、といった応答をします。どの要求にも対応しない
応答も送ります。

`make links-test`
（[`tests/links_integration.py`](tests/links_integration.py)）は、同じように、パスを
受け取る操作を呼び出します。サーバーには、シンボリックリンクとジャンクション、正しい
UTF-16 でない名前、途中で失敗する一覧、閉じられないファイル、もう閉じているファイルが
あります。サーバーはすべての要求を確かめます。

`make shares-test`
（[`tests/shares_integration.py`](tests/shares_integration.py)）は、同じことを、1 つの
接続で使う複数の share について行います。サーバーは、どの要求がどの share に対する
ものかを確かめます。そして、share を拒否する、途中で終わらせる、ある share の番号を
別の share に与える、share を切断している途中でエラーを返す、接続を切る、何も答えない、
といったことをします。さらに、それぞれの呼び出しを、中断できるすべての場所で 1 回ずつ
中断します。

example はホスト、share、パスを引数に取れますが、パスワードを引数に
取りません。`SMB_USER`、`SMB_DOMAIN`、`SMB_PASSWORD` 環境変数を使います。
`SMB_REALM` に Active Directory ドメインの DNS 名を設定すると、NTLMv2 ではなく
Kerberos でログオンします。`SMB_KDC` でドメインコントローラーも指定できます。
環境変数はプロセス環境から参照可能な場合があるため、共有ホスト上で
使う場合は注意してください。

```sh
SMB_USER=alice SMB_PASSWORD='...' SMB_DOMAIN=WORKGROUP \
  build/bin/smb_example 127.0.0.1 public README.txt
SMB_USER=alice SMB_PASSWORD='...' SMB_REALM=example.com \
  build/bin/smb_example files.example.com public README.txt
```

`make integration` は root 権限があるローカル Linux でだけ実行して
ください。専用の一時 Samba 設定、共有、`ada_smb_test_only` ユーザー
（テスト専用の既知のパスワード）を作り、終了時に削除します。リモート
ホストへ接続するテストではありません。
`smbd`、`smbcontrol`、`smbstatus`、`smbpasswd`、Python 3 とその `cryptography` が必要です。
サーバーにあるシンボリックリンクを消し、名前を変える試験も行います。1 つの接続で
複数（最大 64）の共有を使い、そのうちのいくつかをサーバーが拒否し、1 つを途中で
終わらせる試験もあります。続けて、いくつかの共有を使う操作をランダムな順番で行い、
それぞれの結果を仕様のモデルと比べます。サーバーの応答を書き換える
ローカルのプロキシを通したプロトコル試験も行います。多くは SMB 2.1 で行い、3.1.1
（`ADASMB_SMB311_ONLY=1` の実行）では、書き換えた NEGOTIATE 応答（preauth
integrity ハッシュで露見しなければならない）と、書き換えたうえで 3.1.1 の鍵で
署名し直した（暗号化するセッションでは、セッションの暗号鍵で開いて暗号化し直した）
READ・WRITE 応答を使います。AES-GMAC が残っている Samba では、
`ADASMB_SMB311_ONLY=1 ADASMB_SMB_SIGNING=AES-128-GMAC` とすると、サーバーを
AES-GMAC に限定し、それを許可したクライアントを試験します。CI の Samba には
AES-GMAC がもうないので、CI では実行しません。

`make integration` の最後に動く
[`tests/samba_dc_integration.py`](tests/samba_dc_integration.py) は、Samba で
Active Directory ドメインを作り、そのドメインコントローラーに Kerberos で
ログオンします。SMB 3.1.1 と 2.1 でのファイル操作、すべての cipher、ユーザーと
サーバーの別の名前、狂った時計、KDC の各エラーを試験します。ドメインは専用の
ネットワーク・マウント・プロセスの名前空間の中に作るので、終了後には何も
残らず、マシン自身の Samba にも触れません。Ubuntu では `samba-ad-dc`、
`samba-ad-provision`、`samba-dsdb-modules`、`samba-vfs-modules`、`winbind`、
`faketime` パッケージも必要です。

[`tests/windows_integration.py`](tests/windows_integration.py) は、同じ統合
試験クライアントを、実行したマシン自身の Windows SMB サーバーに対して動かし
ます。CI ランナーのように管理者として動く使い捨ての Windows マシン向けで、
`ADASMB_WINDOWS_SERVER=1` がなければ起動しません。共有、共有プリンターと、
`adasmb_test_only` ローカルアカウントを作ります。アカウントのパスワードは自分で
生成したランダムなもので、表示しません。試験のあいだ、サーバーが許す dialect と
cipher や、与えるクレジットの上限を変え、NTLM と SMB の署名を必須にし、どの
サーバー宛てのログオンかを確かめさせます。
ジャンクション、シンボリックリンク、正しい UTF-16 でない名前も作り、各操作が
どうなるかを確かめます。1 つの接続で複数の共有を使い、そのうちのいくつかを
サーバーが拒否し、1 つを途中で終わらせる試験もあります。ランダムな順番の操作でも
試します。
その後、マシンに Kerberos の realm と新しいコンピューターパスワードを設定し
（`ksetup`）、試験が自分で作ったチケットでログオンします。Python の
`cryptography` が必要です。最後にアカウント、共有、プリンターを削除して設定を
元に戻します。次のものは残ります。

* `ksetup` で変えたもの：realm、realm のユーザーとローカルアカウントの対応付け、
  ワークグループ名、コンピューターパスワード。その後そのマシンへの NTLM ログオン
  では、ドメイン名の指定が必要になります。
* ファイアウォールの、ファイルとプリンターの共有の規則。共有ができると Windows が
  有効にします。有効になると、ほかのコンピューターから共有に届くようになります。
* プリンターのドライバーと、そのために Windows が作る共有 `print$`。
* Server サービスと Print Spooler サービス。動いていなければ、スクリプトが開始します。

[`tests/windows_dc_integration.py`](tests/windows_dc_integration.py) は、
Windows Server 2025 のドメインコントローラーにログオンします。SMB 3.1.1 と 2.1 での
ファイル操作、すべての cipher、さまざまなアカウントと名前、KDC の各エラー、NTLM を
拒否するサーバー、チケットの期限切れを試験します。CI では実行しません。ドメイン
コントローラーは、Microsoft の
[評価版 ISO](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025)
から、ほかのコンピューターにはつながらない仮想マシン（QEMU）に自分で作ります。

```sh
python tests/windows_dc_integration.py MACHINE --iso FILE --accept-license
python tests/windows_dc_integration.py MACHINE
```

1 つ目のコマンドは、新しいディレクトリ `MACHINE` に Windows をインストールしてから
試験します。2 つ目は試験だけで、マシンの使い捨ての複製を使います。インストール中は
誰にも確認画面が出ないので、`--accept-license` で Microsoft のライセンス条項に同意
したことになります。Microsoft がこのマシンの動作を認めているのは 10 日間です。QEMU、
OpenSSH のクライアント、Python の `cryptography`、ISO とは別に 10 GB の
ディスク、4 GB のメモリと、Windows Hypervisor Platform か KVM が必要です。試したのは
前者だけです。

## CI

GitHub Actions（`.github/workflows`）で次を実行します。ツールチェーンは
Alire 2.1.1 で GNAT 16.1.0・gprbuild 26.0.1・gnatprove 16.1.0 を導入します
（`alr` はリリースの SHA-256 を照合し、導入結果はキャッシュします）。

* `ci.yml`（main への push、pull request、手動実行。文書だけの変更では
  動きません）
  * Linux: `make check`（`stack-check` を含む）、`make test`、各照合試験、
    `make transport-test`、`make ntlm-client-test`、`make kerberos-client-test`、
    `make transfer-test`、`make links-test`、`make shares-test`、使い捨ての VM 上での
    Samba 統合試験と、Samba のドメインコントローラーへの Kerberos ログオン
  * Windows: 警告をエラー扱いにしたビルド、ソース・スタック検査、単体試験、
    ランナー自身の SMB サーバーに対する統合試験（cipher をネゴシエーション
    した SMB 3.1.1、同じ設定で AES-GMAC 署名を許可した場合、SMB 2.1、続いて
    AES-128-GCM・AES-128-CCM・AES-256-GCM・AES-256-CCM をそれぞれ唯一の
    cipher にして暗号化を必須にした場合。SMB 2.1 と、暗号化した SMB 3.1.1 は、
    クレジットを 16 個までに制限した場合も。最初の 1 つ以外は、サーバーを NTLM と
    SMB の署名を必須とする設定にする）、同じサーバーにあるリンクと、1 つの接続で使う
    複数の共有の試験（SMB 3.1.1 と 2.1）、どのサーバー宛てかを確かめるようにした
    同じサーバーへのログオン、試験が自分で作ったチケットでの同じサーバーへの
    Kerberos ログオン、各照合試験、TCP 転送試験、NTLM と Kerberos のクライアントの
    試験、`make transfer-test`、`make links-test`、`make shares-test` の試験
  * macOS（ARM64）: 警告をエラー扱いにしたビルド
  * pull request のみ: 証明キャッシュへの全体証明（通らなければ失敗）の後、
    その pull request が変えた `src/*.adb` の行に対する、試験と証明による
    ミューテーションテスト。検出されなかったミュータントと証明だけが検出した
    ミュータントは、pull request で判断するためにジョブの要約に一覧で出ます。
* `mutation.yml`（毎週日曜 03:00 JST と手動実行）: 証明キャッシュへの全体証明の
  後、`src/*.adb` 全体の、試験と証明によるミューテーションテスト。ミュータント数が
  ほぼ等しい 8 つのジョブに分けて実行し、レポートを成果物として残します。
* `proof.yml`（main へのマージごと、毎週月曜 03:00 JST、手動実行）: `make prove` による全体証明。
  GNATprove の証明キャッシュ（`--memcached-server=file:...`）を実行間で保持し、
  変わっていないゴールは解き直しません（ソースが同じなら 67 分が 7 秒でした）。
  GitHub は、60 日間活動のないリポジトリでは定期実行を止めます。

## プロトコル根拠

署名計算は [MS-SMB2 signing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a3e9ea1e-53c8-4cff-94bd-d98fb20417c0)
に従い、ゼロ化した signature field を含む SMB2 message 全体に
HMAC-SHA256 を適用します。NTLMv2 の NTOWFv2、response、session base
key は
[MS-NLMP NTOWFv2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3)
を、timestamp、zero LM response、MIC/AV flags は
[MS-NLMP timestamp and MIC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96)
を参照しています。Kerberos は
[RFC 4120](https://www.rfc-editor.org/rfc/rfc4120)、その AES 暗号化は
[RFC 3962](https://www.rfc-editor.org/rfc/rfc3962)、トークンは
[RFC 4121](https://www.rfc-editor.org/rfc/rfc4121) と
[RFC 4178](https://www.rfc-editor.org/rfc/rfc4178)、セッションの鍵は
[MS-SMB2 3.2.5.3.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7fd079ca-17e6-4f02-8449-46b606ea289c)
に従います。各リンクは上記の対応範囲を広げるものではありません。

詳細な状態遷移、拒否する入力、制限事項は
[`docs/protocol.md`](docs/protocol.md) を参照してください。
SPARK の対象範囲と未証明部分は
[`docs/assurance.md`](docs/assurance.md) を参照してください。

Ada クライアントを使うプロジェクトは、GPR project からライブラリを
参照します。

```gpr
with "/path/to/AdaSMB/smb.gpr";
project Example is
   for Source_Dirs use ("src");
   for Main use ("client.adb");
end Example;
```

言語バージョンの指定は不要です。GNAT の既定である Ada 2012 のまま使えます。

## Alire

Alire のクレート名は `smb` です（[`alire.toml`](alire.toml)）。Alire の
コミュニティインデックスに登録済みで、次のように依存関係へ追加できます。

```sh
alr with smb
```

Alire 経由のビルドでは GNAT 14 以上を要求し、`ADASMB_OS` を OS に応じて
`Windows_NT` または `Unix` に設定します。Alire のクレート設定ファイル
（`config/`）は生成しません。

## ライセンス

`MIT OR Apache-2.0` のデュアルライセンスです。利用者はどちらか一方を選んで
利用できます。本文は [`LICENSE-MIT`](LICENSE-MIT) と
[`LICENSE-APACHE`](LICENSE-APACHE) を参照してください。
