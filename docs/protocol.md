# AdaSMB プロトコル設計メモ

この文書は、`src/` の実装が受け入れる wire profile と、意図的に
受け入れない入力を記録します。

## 接続状態

`Disconnected` から TCP 接続、negotiate、session setup（NTLMv2 または
Kerberos）、tree connect の順に遷移します。negotiate は SMB 3.1.1 を提示し、
`Dialects => SMB_311_Or_21` のときだけ SMB 2.1 も提示します。dialect が
提示したものでない、3.1.1 の negotiate context が不正（
`SMB.Core_Negotiate.Check_Response_Contexts`）、signing が有効でない、または
I/O 最大値が 0 の場合は遷移を完了しません。tree connect は、共有ごとに繰り返せます
（[共有](#共有)）。
3.1.1 では NEGOTIATE と SESSION_SETUP の要求・応答（最終の成功応答を除く）
を SHA-512 の preauth integrity hash に入れ、その値とセッション鍵から
署名鍵を導出して、最終応答以降を AES-128-CMAC（許可したときは
AES-128-GMAC もあり得ます。後述）で署名・検証します。セッション setup の
成功応答にも署名を要求し、guest と null を拒否します。session encryption の要求は
cipher があるときだけ受け入れます。Windows Server 2025 は鍵を導出する前の
challenge 応答ですでにこの flag を立てるので、判定は鍵ではなく cipher の
有無で行います。

cipher をネゴシエーションした 3.1.1 セッションは、同じ preauth hash から
暗号化鍵・復号鍵も導出し、認証後のすべての要求を
SMB2 TRANSFORM_HEADER に封入します（`SMB.Core_Transform`、
`SMB.Engine.Seal_Request`）。nonce は先頭 8 byte がセッションごとに 1 から
始まるカウンター、残りが 0 で、カウンターが尽きると封入を拒否します。
封入した要求には SIGNED flag も署名も付けません。transform header の tag が
要求の全体を認証するからです（MS-SMB2 の 3.2.4.1.1 と 3.2.5.3.1 は、サーバーが
session を暗号化の対象と示していない間は署名を求めます。しかし Linux と Samba の
クライアントも、暗号化する要求には署名しません）。
暗号化中の応答は `SMB.Engine.Unwrap_Response` を通ったものだけ
を受け入れます。transform header の長さ、ProtocolId、Flags、
OriginalMessageSize、SessionId、tag、復号後の SMB2 ProtocolId と SessionId
のどれかが合わない場合や、平文の応答が来た場合は状態を破棄します。復号した
応答は tag で認証済みなので、中の署名は要求も検証もしません。SIGNED flag も
問いません（Windows は暗号化した応答で flag を下ろし、Samba は要求の flag を
そのまま写します）。CI では Samba と Windows Server 2025 の SMB サーバーを
相手に暗号化を試験します。Samba では AES-256-GCM と AES-256-CCM を、
Windows では 4 つの cipher をそれぞれ唯一の cipher にし、暗号化を必須にした
うえで、クライアントがその cipher をネゴシエーションしたことも確かめます。

クライアントは AES-128-GCM、AES-128-CCM、AES-256-GCM、AES-256-CCM の順に
提示し（Windows クライアントの既定と同じ順です）、サーバーが選びます。
AES-256 の cipher では暗号化鍵・復号鍵を L = 256 で 32 byte 導出し
（`SMB.KDF.Derive_256`）、署名鍵はどの cipher でも L = 128 の 16 byte
です。Samba も同じ導出をします。

署名アルゴリズムは SIGNING_CAPABILITIES コンテキストで提示します。既定では
AES-CMAC だけを、`Signing => AES_CMAC_Or_GMAC` のときだけ AES-CMAC、AES-GMAC の
順に提示し、サーバーが選びます。応答の署名コンテキストは、アルゴリズムが
1 つで、こちらが提示したものでなければなりません（HMAC-SHA256、未知の ID、
許可していない AES-GMAC は接続を失敗させます）。署名コンテキストがなければ
AES-CMAC です（MS-SMB2 3.1.4.1）。`Negotiated_Signing` でアルゴリズムが
分かります。

AES-GMAC を既定で提示しないのは、nonce を MessageId から作るためです。同じ鍵と
nonce で 2 つのメッセージに署名すると、中間者は署名を偽造できます
（[CVE-2026-126983](https://www.samba.org/samba/security/CVE-2026-126983.html)）。
これは、session を別の接続に bind したとき（プロトコル自体の問題で、Windows も
該当します）と、修正前の Samba が別の接続の SESSION_SETUP にエラー応答を返した
ときに起こります。Samba は 4.23.14、4.24.10、4.25.3 で AES-GMAC を廃止しました。
共通のアルゴリズムがなければサーバーは AES-CMAC を使うと定められている
（3.3.5.4）ので、許可が必要なのは、古い Samba に
`server smb3 signing algorithms = AES-128-GMAC` を設定した場合のように、
AES-GMAC に限定したサーバーだけです。

AES-GMAC は平文なしの GCM で、Signature field をゼロにした
メッセージ全体を関連データとし、16 byte の署名鍵で tag を計算します。nonce は
12 byte で、header の MessageId 8 byte のあとに、サーバーが送るメッセージなら
bit 0、CANCEL 要求なら bit 1 を立てた 4 byte が続きます。bit 0 は Samba と同じく
header の SMB2_FLAGS_SERVER_TO_REDIR から取ります。CI では、Samba と
Windows Server 2025 が既定の提示に対して AES-CMAC を選ぶことを確かめ、
Windows では AES-GMAC を許可した接続も試験します。

各 request は単調な message id で送信します。
NEGOTIATE では SMB2_GLOBAL_CAP_LARGE_MTU を提示し、サーバーも返したときだけ、
READ と WRITE に 64 KiB ごとに 1 つ（最大 15）のクレジットを課します
（CreditCharge）。それ以外は 1 です。
エンジンは接続時の 1 から始めて、要求ごとに CreditCharge を引き、応答
（interim を含む）ごとに CreditResponse を足し（上限 8,192）、手元の
クレジットで足りない request は送りません。message id は CreditCharge だけ
進めます。CreditRequest は、CreditCharge に、残りが 128 に足りない分を足した
値です（残りが 128 以上のときと NEGOTIATE では 1）。
手元に残りがあるか、応答を待っている要求がほかにあれば、CreditResponse が 0 の
応答も受け入れます。サーバーが保証するのは、クライアントのクレジットを 0 に
しないことだけだからです（3.3.1.2）。どちらもなければ、接続を終えます。interim の
あとの最終応答では 0 でなければなりません。応答の magic、
structure size、command、message id、session/tree id、
response flag、async flag、`NextCommand` を検査します。暗号化していない
ときの SMB 2 transform header、compression、compound response、未実装の
async 応答は、状態を破棄して `SMB.Protocol_Error` になります。認証後の NTSTATUS は署名を検証した
後に限り `SMB.NT_Status_Error` として呼び出し元へ渡します。
ネゴシエーションと最初の challenge 応答は署名鍵確立前なので unsigned
です。これだけで認証済み状態へ進むことはできません。

応答を待たずに次の要求を送るのは、1 回の `Read` か `Write` の中だけです
（3.2.4.6 と 3.2.4.7 は、1 つの読み書きを分けた要求を任意の順に送ることを
認めています）。READ か WRITE を、最大 32 個、合わせて 7.5 MiB まで送ります。
応答はどの順に来ても構いません。message id で要求を探し、その要求に対する応答と
して上のすべてを検査します。待っていない message id の応答（同じ要求への 2 つ目の
応答を含む）は、接続を終えます。interim response の AsyncId は要求ごとに記録し、
その要求の最終応答が同じ AsyncId を持つことを確かめます。

短い応答、空の応答、エラーのあとは、新しい要求を送らず、待っている応答をすべて
受け取ります。そのうち最も前の場所のものだけで、次にすることを決めます。

* エラーなら、そのエラーを返します。
* 前のデータがすべて届いてから送った READ に、データが 1 byte も返らなければ
  （STATUS_END_OF_FILE か空の応答）、ファイルはそこで終わりです。
* それ以外は、足りない最初の byte から、まず 1 つの要求だけで続けます。

関数の `Read` は続けず、そこまでのデータを返します。成功した WRITE の Count が 0 の
応答は不正な応答として扱い、接続を終えます。

## 署名

session base key の 16 byte を signing key とし、SMB2 header の
signature field をゼロ化して HMAC-SHA256(message) を計算し、先頭 16
byte を格納・比較します（SMB 2.1）。SMB 3.1.1 は上記のとおり導出した鍵の
AES-128-CMAC か、許可したうえでサーバーが選んだときの AES-128-GMAC の
16 byte です。暗号化しないセッションでは、認証後の request は全て署名し、
期待する response も全て署名されている必要があります。比較は
`SMB.Crypto.Constant_Time_Equal` を使います。署名の不一致、相関不一致、
パケット bounds 不正は socket を閉じます。

公式仕様:

* [MS-SMB2 3.1.4.1 Signing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a3e9ea1e-53c8-4cff-94bd-d98fb20417c0)

## 応答の予約領域

SMB 2.1 の READ 応答にある `Reserved`（1 byte）と `Reserved2`
（4 byte）は、仕様の受信側の規則に従い、ゼロ以外でも無視します。
送信側にはゼロを設定する義務がありますが、受信側が値を理由に拒否する
規則ではありません。後者を flags として解釈する SMB 3.1.1 は対象外です。
structure size、DataOffset（1 byte）、DataLength、要求との対応は引き続き
検査し、予約領域を含むメッセージ全体の署名検証も維持します。

公式仕様:

* [MS-SMB2 2.2.20 READ Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3e3d2f2c-0e2f-41ea-ad07-fbca6ffdfd90)

ERROR 応答でも `Reserved`（1 byte）を無視します。SMB 3.1.1 のサーバーは、
シンボリックリンクなどのエラーの詳細をエラーコンテキストとして付け、その数を
隣の `ErrorContextCount` に入れます。クライアントは詳細を使わないので、数も
中身も見ません。エラー本文の structure size と ByteCount の境界、署名、要求との
対応を検査したうえで、受信した NTSTATUS を呼び出し元へ返します。

* [MS-SMB2 2.2.2 ERROR Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa)

CLOSE の予約 DWORD、TREE_DISCONNECT／LOGOFF の予約 WORD も受信時に
無視します。CLOSE の flags（0 または POSTQUERY_ATTRIB）、各応答の
最小長・structure size、署名と要求の対応は引き続き検査します。
予約領域だけを理由に、正常な終了応答をプロトコルエラーへ変換しません。

* [MS-SMB2 2.2.16 CLOSE Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/c0c15c57-3f3e-452b-b51c-9cc650a13f7b)
* [MS-SMB2 2.2.12 TREE_DISCONNECT Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/aeac92de-8db3-48f8-a8b7-bfee28b9fd9e)
* [MS-SMB2 2.2.8 LOGOFF Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7539feb4-6fbb-4996-81ac-06863bb1a89e)

2.1 の NEGOTIATE 応答では `NegotiateContextCount/Reserved` と
`NegotiateContextOffset/Reserved2` を無視し、3.1.1 の応答ではそれらを
negotiate context の位置として検査します。TREE_CONNECT の `Reserved` も
受信時に無視します。2.1 の応答が SMB 3 の capability（multichannel、
persistent handle、directory leasing、encryption）を主張すると拒否し、
3.1.1 の応答では使わないだけで受け入れます。署名有効、セキュリティバッファの境界、
共有種別、TreeId、cipher がない場合の session の暗号化要求の拒否は引き続き検査します。

* [MS-SMB2 2.2.4 NEGOTIATE Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5)
* [MS-SMB2 2.2.10 TREE_CONNECT Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dd34e26c-a75e-47fa-aab2-6efc27502e96)

## 共有

1 つの session に、同時に 64 までの共有を接続できます。共有ごとに TREE_CONNECT を 1 つ
送り、サーバーが決めた TreeId を、その共有とそこにあるファイルへの要求に付けます。
エンジンは接続中の共有の表を持ち、要求を、そのうちの 1 つ（現在の共有）に対して
始めます。ファイルへの要求は、そのファイルを開いた共有が現在の共有でなければ
始まりません。

* 接続中の共有と同じ名前なら、何も送らず、それを使います（3.2.4.2）。名前は、A から Z の
  大文字と小文字だけを同じとみなして比べます。
* 名前付きパイプ（`IPC$`）とプリンター、それに、cipher がないのに暗号化を要求する共有は
  使えません。TREE_DISCONNECT を送り、`SMB.Protocol_Error` にします。サーバーが
  TREE_DISCONNECT に何と答えても同じです。接続とほかの共有は残ります。
* 1 つの session の 2 つの共有が同じ TreeId を持つことはありません（3.3.1.9）。新しい
  共有が、表にある共有と同じ TreeId を受け取ったら、サーバーは古いほうをもう終わらせて
  います。エンジンはそれをファイルとともに表から除きます。プログラムがまだ使っている
  古い共有への呼び出しは、何も送らずに STATUS_NETWORK_NAME_DELETED の
  `SMB.NT_Status_Error` にします。
* サーバーは、使用中の共有を終わらせることがあります。それからは、その共有への
  どの要求にも STATUS_NETWORK_NAME_DELETED を返します。接続とほかの共有は残ります。
  同じ名前で次に接続するときは、終わった共有を使わず、TREE_CONNECT を送ります。
* 共有を切断するときは、そこで開いたままのファイルに 1 つずつ CLOSE を送ってから、
  TREE_DISCONNECT を送ります（3.2.4.22）。LOGOFF の前には、すべての共有に同じことを
  します（3.2.4.23）。サーバーがどう答えても、クライアントにとって、その共有とファイルは
  なくなります。エラーが返っても残りを続け、最初のエラーを最後に呼び出し元へ
  返します。
* そのとき、次の答えはエラーとして扱いません。STATUS_NETWORK_NAME_DELETED と、CLOSE への
  STATUS_FILE_CLOSED は、もう終わっていることを示します。
  STATUS_NETWORK_SESSION_EXPIRED のあと、サーバーが受け付けるのは CLOSE と LOGOFF
  だけで（3.3.5.2.9）、共有は LOGOFF で終わります。

参照した節は次のとおりです。

* [MS-SMB2 3.2.4.2 共有への接続](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/61c68667-0b8c-4300-ac8a-246a86f2b11d)
* [MS-SMB2 3.2.4.22 共有の切断](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77968a7e-4b47-464e-b15a-6628223ce75f)
* [MS-SMB2 3.2.4.23 ログオフ](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/58abc9fb-252c-4e37-aeae-24e5cae45aba)
* [MS-SMB2 3.3.1.9 共有ごとの状態](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f129e8e1-da12-45be-8fa1-5d7f2c85e37b)
* [MS-SMB2 3.3.5.2.9 session の検査](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/b495e2da-8711-4772-b292-453be0394b49)

## ファイル情報

`Query_Information` は開いたハンドルに QUERY_INFO を 1 つ送り、
FileNetworkOpenInformation（class 34）をちょうど 56 byte 要求します。
要求本文は StructureSize 41 で、OutputBufferLength は 56、InputBuffer は
なく（InputBufferOffset と InputBufferLength は 0）、StructureSize が数える
1 byte の Buffer はゼロです。`Open_File` が開くハンドルはどのアクセス
モードでも FILE_READ_ATTRIBUTES を含むので、読み取り専用でも書き込み専用でも
問い合わせられます。

応答は QUERY_DIRECTORY と同じ形（StructureSize 9、OutputBufferOffset、
OutputBufferLength）で、長さが 0 でなければ offset は固定部の後（72 以上）、
データはパケット内に収まっていなければなりません。成功応答の長さが 56 byte
でなければ、要求した構造ではないので接続を破棄します。Reserved の 4 byte は
読みません。STATUS_ACCESS_DENIED などのエラー応答は、署名と構造を検査した
うえで NTSTATUS として呼び出し元へ返し、接続は保ちます。

時刻はサーバーが送る FILETIME（1601-01-01 UTC からの 100ns 単位）のまま
返します。`List_Directory` の各項目も、FileIdBothDirectoryInformation の
同じ 4 つの時刻を返します。`To_Time` は Ada.Calendar の範囲（1901〜2399 年）
で `Ada.Calendar.Time` に変換し、範囲外は `Ada.Calendar.Time_Error` にします。
時刻を持たないサーバーが送る 0 も範囲外です。

`Set_Size` は書き込み可能なハンドル（`Write_Only` か `Read_Write`）に
SET_INFO を 1 つ送り、FileEndOfFileInformation（class 20）の 8 byte の
EndOfFile を設定します。要求本文は StructureSize 33、BufferLength 8、
BufferOffset 96 です。EndOfFile は符号付き 64 bit なので 2**63 - 1 を超える
サイズは送らず、読み取り専用のハンドルとともに送信前に拒否します。応答は
StructureSize 2 の SET_INFO 応答で、エラーは NTSTATUS として返し、接続は
保ちます。伸ばした部分は、Windows でも Samba でもゼロとして読めます。

公式仕様:

* [MS-SMB2 2.2.37 QUERY_INFO Request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d623b2f7-a5cd-4639-8cc9-71fa7d9f9ba9)
* [MS-SMB2 2.2.38 QUERY_INFO Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b1b3598-a898-44ca-bfac-2dcae065247f)
* [MS-FSCC FileNetworkOpenInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/26d261db-58d1-4513-a548-074448cbb146)
* [MS-SMB2 2.2.39 SET_INFO Request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ee9614c4-be54-4a3c-98f1-769a7032a0e4)
* [MS-SMB2 2.2.40 SET_INFO Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/c4318eb4-bdab-49b7-9352-abd7005c7f19)
* [MS-FSCC FileEndOfFileInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/75241cca-3167-472f-8058-a52d77c6bb17)

## リンクと一覧

CREATE の CreateOptions は FILE_DIRECTORY_FILE か FILE_NON_DIRECTORY_FILE です。
`Remove_File`、`Remove_Directory`、`Rename` は FILE_OPEN_REPARSE_POINT も付けて、
シンボリックリンクやジャンクションそのものを開きます。このときの DesiredAccess は
DELETE だけです。Samba の 4.22 から 4.24 までは、データの読み取りも求める要求には、
シンボリックリンクそのものを開きません（4.25 は試していません）。

CREATE 応答の flags は 0 か SMB2_CREATE_FLAG_REPARSEPOINT（1）で、それ以外は
拒否します。1 は、パスの終わりがジャンクションなどの reparse point で、サーバーが
その先を開いたという意味です。`Open_File` と `List_Directory` では受け入れます。
リンクそのものを頼んだ要求への応答なら、開いたものが違うので、何も消さず、名前も
変えずに接続を破棄します。サーバーが頼みに反してリンクの先を開き、しかもそのことを
flags で知らせなければ、クライアントには分かりません。

Windows のサーバーは、ジャンクションを自分でたどります。シンボリックリンクなら
STATUS_STOPPED_ON_SYMLINK を返すので、クライアントは先をたどらずに、NTSTATUS として
呼び出し元へ返します。Samba は既定の設定では、共有の中を指すリンクを自分でたどり、
リンクだとは知らせません。FILE_OPEN_REPARSE_POINT に従うのは 4.22 からです。
そのとき、ディレクトリへのリンクはディレクトリではないので、`Remove_Directory` には
STATUS_NOT_A_DIRECTORY を返します。4.20 と 4.21 は、消すときも名前を変えるときも、
リンクの先を開きます。共有の設定が `wide links = yes` なら、4.22 以降も同じで、
共有の外にあるものまで開きます。

`List_Directory` の各項目の `Is_Link` は、FileAttributes に
FILE_ATTRIBUTE_REPARSE_POINT があり、EaSize のところに入っている reparse tag の
Name Surrogate bit が立っているとき、真になります。ジャンクションとシンボリック
リンクがそうです。Azure File Sync のディレクトリのように、この bit のない
reparse point では偽です。

正しい UTF-16 でない名前を含むディレクトリや、100,000 項目（`.` と `..` も数えます）か
4,096 ページを超えるディレクトリの `List_Directory` は `SMB.Protocol_Error` に
なります。応答は正しいので、ディレクトリを閉じて、接続は保ちます。

名前に `/` か `\` が含まれるときも同じです。プログラムが名前からパスを作ると、別の
場所を指してしまうからです（Samba のクライアントライブラリでは
[CVE-2019-10218](https://www.samba.org/samba/security/CVE-2019-10218.html) でした）。
Unix で作られたファイルの名前には `\` がありえます。Samba は既定の設定では、それを
短い名前に置き換えて送りますが、`mangled names = no` ならそのまま送ります。

CLOSE が STATUS_FILE_CLOSED か STATUS_NETWORK_NAME_DELETED で拒否されたら、ファイルは
もう閉じています。ほかの NTSTATUS なら、まだ開いているものとして扱います。操作に
失敗したあとの CLOSE まで拒否されても、接続は保ち、元のエラーを返します。

公式仕様:

* [MS-SMB2 2.2.13 CREATE Request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997)
* [MS-SMB2 2.2.14 CREATE Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d166aa9e-0b53-410e-b35e-3933d8131927)
* [MS-SMB2 3.3.5.10 Receiving an SMB2 CLOSE Request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f2b4183a-29c2-4fc0-a5de-fe290408f68c)
* [MS-SMB2 3.3.5.2.11 Verifying the Tree Connect](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/9a639360-87be-4d49-a1dd-4c6be0c020bd)
* [MS-FSCC 2.1.2.1 Reparse Tags](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/c8e77b37-3909-4fe6-a4ea-2b9d423b1ee4)
* [MS-FSCC 2.4.22 FileIdBothDirectoryInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1e144bff-c056-45aa-bd29-c13d214ee2ba)

## NTLMv2/SPNEGO

クライアントが出す SPNEGO は NTLM OID だけを含みます。応答は DER の
長さと nesting を検査し、GSS wrapper または NegTokenResp を認識します。
supportedMech が NTLM でない場合、duplicate/out-of-order field、nonminimal
DER、unexpected negState を拒否します。challenge では accept-incomplete
または request-mic、final success では accept-completed を受け入れます。
Type 3 には client-to-server の `mechListMIC` を添え、最終応答では
server-to-client の `mechListMIC` を必須として検証します。これは NTLM
メッセージ自体の MIC とは別の検査です。文字列中の
`NTLMSSP` を検索して認証することはしません。

Type 2 の有効な security buffer と AV pairs を bounds-check し、Unicode、
NTLM、ESS、signing、target-info を要求します。server timestamp を
優先して NTLMv2 blob に使い、その AV がある場合は LM response を全
zero にします。timestamp がない場合だけ現在の FILETIME と callback
nonce を使います。MsvAvFlags に MIC-present bit を立て、Type 1、
Type 2、zero-MIC Type 3 全体で MIC を計算します。channel binding が
非 zero の場合、値を捏造せず拒否します。KEY_EXCH/RC4、NTLMv1、LM 認証
は提供しません。

AV pairs の名前は正しい UTF-16 でなければならず、NUL を含むと拒否します。
例外は 1 つだけで、DNS の名前（AvId 3〜5）が U+0000 ちょうど 1 文字のときは
長さ 0 と同じ空の名前とみなし、受け取ったまま Type 3 に写します。
MS-NLMP 2.2.2.1 は名前を NUL 終端しないと定めていますが、DNS ドメインの
ないホストの古い Samba は、空のドメイン名をこの形で送ります。4.11.6 と
4.13.13 で確認しました。ソースによると、長さ 0 で送るようになったのは
4.14.13 と 4.15.6 からです。

Type 3 の target info には、接続先の名前（MsvAvTargetName、AvId 9）を必ず
入れます。値は `cifs/` と `Service_Host`（既定は `Connect` に渡したホスト名）を
つないだものです。サーバーがこれを確かめれば、別のサーバー宛てのログオンを
中継されても受け入れずに済みます。どのサーバーに接続したいかを知っているのは
クライアントだけなので、challenge に AvId 9 があっても、名前としての形を
検査するだけで写しません。MsvAvFlags の 0x4（接続先の名前の出どころが信用
できない）も消します。

これを確かめる Windows サーバー（`SmbServerNameHardeningLevel` が 1 か 2）は、
コンピューター名、`localhost`、自分の IP アドレスを、大文字と小文字を区別せずに
受け入れます。名前の後ろに 2 つ目の `/` があれば、そこから後は無視します。
それ以外の名前は、DHCP から受け取った自分の DNS 名も含めて
STATUS_ACCESS_DENIED で拒否し、0x4 が立っていれば正しい名前でも拒否します。
名前のないログオンを受け入れるのは 1 だけです。別名は、サーバーの
`SrvAllowedServerNames` に登録すると受け入れます。以上は、ドメインに参加して
いない Windows 11 24H2 で、そのマシン自身から接続して確かめました。

`NTLMSSP_REQUEST_TARGET` が解除されている場合、TargetName の長さ・最大長・
オフセットは仕様に従って無視し、名前を読み取りません。設定されている場合は
既存の境界・UTF-16 検査を行います。TargetInfo とその必須 AV 名の検査は
維持し、無視するフィールドも含めて Type 2 全体を MIC 計算の対象にします。

公式仕様:

* [MS-NLMP NTOWFv2 and session base key](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3)
* [MS-NLMP timestamp, LM response, MIC AV flag and target name](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96)
* [Windows: server SPN target name validation level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-server-spn-target-name-validation-level)
* [MS-NLMP CHALLENGE_MESSAGE fields](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/801a4681-8809-4be9-ab0d-61dcfe762786)

## Kerberos/SPNEGO

`Authenticate_Kerberos` は、KDC（ドメインコントローラー）から realm のチケット、
サーバーのチケットの順に取得し、SESSION_SETUP 1 往復でログオンします。NTLM は
提示しません。失敗しても NTLMv2 には切り替えません。設計の理由と確かめた事実は
[kerberos-design.md](kerberos-design.md) にあります。

KDC とのやり取り（`SMB.Core_KDC`、`SMB.Core_Kerberos`）は次のとおりです。

* TCP で、要求ごとに新しい接続を使います。長さの 4 byte は SMB のフレームと
  同じ形なので、同じ転送層と timeout を使います。応答は 128 KiB までです。
* 暗号化タイプは 18 と 17 だけを提示し、それ以外で暗号化された応答は拒否
  します。
* 1 回目の AS-REQ は事前認証なしで送ります。error 25 の ETYPE-INFO2 が示す
  タイプ、salt、反復回数でパスワードの鍵を作り、2 回目に時刻を暗号化して
  送ります。反復回数が 4,096〜100,000 の範囲になければ拒否します。
* 送る時刻は、クライアントの時計に KDC との差を足したものです。差は error 25 の
  `stime`、その後は AS-REP の `authtime` から求めます。システムの時計は
  変えません。
* AS-REP と TGS-REP の暗号化部分は、要求と同じ nonce を持ち、頼んだサービス
  （`krbtgt/<realm>`、`cifs/<server>`）のものでなければなりません。名前の
  大文字と小文字は区別しません。サーバーのチケットは、AS-REP が示した realm の
  ものでなければなりません。
* AS-REQ には PA-REQ-ENC-PA-REP を付け、受け取った要求の確認を KDC に求め
  ます（RFC 6806 11 節）。確認の checksum が合ったときだけ、KDC が訂正した
  ユーザー名と realm を受け入れます。確認しない KDC の応答では、どちらも
  頼んだものと同じ（A〜Z の大文字と小文字の違いは除く）でなければなりません。
* ユーザー名は NT-PRINCIPAL（1）で送ります。`@` を含む名前はユーザー
  プリンシパル名なので、分けずに NT-ENTERPRISE（10）で送ります（RFC 6806 5 節）。
  KDC はアカウント自身の名前で答えます。`@` より後ろはドメイン名とは限らない
  ため、realm の代わりには使いません。
* 別の realm のチケット（referral）は、その realm の名前を示すエラーに
  します。
* DER は長さと入れ子を検査します。壊れた応答は拒否します。

SMB サーバーとのやり取り（`SMB.Core_Logon`）は次のとおりです。

* 要求のトークンは NegTokenInit です。MS-KRB5 と KRB5 の 2 つの OID を提示し、
  AP-REQ を入れます。AP-REQ では相互認証を求め、新しい subkey を渡します。
  トークンは 65,535 byte までです。
* 成功と認めるのは、STATUS_SUCCESS、accept-completed、AP-REP（送った時刻を
  返すもの）、応答の署名の 4 つがそろったときだけです。署名は、その AP-REP で
  決まるセッション鍵で検証します。もう 1 往復を求めるサーバーはエラーにします。
  mechListMIC は読みません。
* セッション鍵は AP-REP の subkey、なければクライアントの subkey です。先頭
  16 byte が SMB 2.1 の署名鍵になり、3.1.1 の署名鍵と AES-128 の暗号鍵の導出元に
  なります。AES-256 の暗号鍵は全体から導出します。
* KRB-ERROR の番号は `Last_Kerberos_Error` に残ります。KDC が KRB-ERROR の理由を
  示した NTSTATUS（KERB-ERROR-DATA、MS-KILE 2.2.2 節）と、KRB-ERROR なしで拒否
  したサーバーの NTSTATUS は、`Last_Unverified_Authentication_Status` に残ります。
  どれも認証されていない値です。どの失敗でも接続を破棄します。

公式仕様:

* [RFC 4120 The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120)
* [RFC 3961 Encryption and Checksum Specifications for Kerberos 5](https://www.rfc-editor.org/rfc/rfc3961)
* [RFC 3962 AES Encryption for Kerberos 5](https://www.rfc-editor.org/rfc/rfc3962)
* [RFC 4121 Kerberos V5 GSS-API Mechanism: Version 2](https://www.rfc-editor.org/rfc/rfc4121)
* [RFC 4178 SPNEGO](https://www.rfc-editor.org/rfc/rfc4178)
* [RFC 6806 Kerberos Principal Name Canonicalization](https://www.rfc-editor.org/rfc/rfc6806)
* [MS-KILE 2.2.2 KERB-ERROR-DATA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/25fabd02-560d-4c1f-8f42-b32e9d97996a)
* [MS-KILE 3.3.5.6.1 Client Principal Lookup](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/6435d3fb-8cf6-4df5-a156-1277690ed59c)
* [MS-SMB2 3.2.5.3.1 Handling a New Authentication](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7fd079ca-17e6-4f02-8449-46b606ea289c)

## 暗号と入力制限

MD4、MD5、SHA-256、SHA-512、HMAC-MD5、HMAC-SHA256、AES-128 と AES-256、
AES-128-CMAC、AES-CCM、AES-GCM（GMAC を含む）、SMB 3.1.1 の鍵導出
（SP 800-108）、SHA-1、HMAC-SHA1、PBKDF2、Kerberos の AES 暗号化（RFC 3962）は
Ada の整数演算だけで実装しています。既定エントロピーはUnixで `/dev/urandom`、Windowsで
`BCryptGenRandom(NULL, buffer, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`です。
短い読み取りやOS API失敗を成功扱いにせず、疑似乱数にフォールバックしません。UTF-8 の overlong、surrogate、範囲外 scalar、
embedded NUL（上記の空の DNS 名を除く）、UTF-16 の奇数長・不正 surrogate は拒否します。

フレーム最大値は 1 MiB です。READ と WRITE は LARGE_MTU のとき 1 要求最大
960 KiB（15 クレジット、READ 応答と WRITE 要求が header・transform header
込みで 1 MiB のフレームに収まる大きさ）、それ以外は 64 KiB です。TCP の header と payload は一つの deadline で完全送受信し、
dribble peer が無期限に socket を占有できないようにします。絶対、
UNC、drive-qualified、空 component、`..` escape の share-relative path
は API 境界で拒否します。
名前解決はソケット接続前に同期的に行われ、接続・I/O deadline の対象外
です。socket deadline は名前解決後の TCP 接続と各 SMB frame の完全な
読み書きに適用されます。

この文書とライブラリは、FIPS 等の認証や攻撃耐性を保証しません。
OS乱数・GNAT socket環境は信頼境界です。Windows既定乱数はOS標準APIを使う
Adaアダプターだけに分離し、他の暗号処理には利用しません。

NTLMv2の最終SESSION_SETUPの未署名エラーは引き続き認証失敗として切断します。
要求ID・SessionId・TreeId・コマンド・エラー構造を検査したうえで、error severityの
NTSTATUSだけを `Last_Unverified_Authentication_Status` に診断用として残します。
この値の真正性は保証せず、署名済み応答の `Last_NT_Status` と分離します。
成功・継続要求・壊れた署名・相関不一致・不正構造を診断値として採用しません。

* [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)
* [MS-SMB2 3.2.5.1.3 Verifying the Signature](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/36172e53-ac81-48fb-b2e3-caa3761b9157)
