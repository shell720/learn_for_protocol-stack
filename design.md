#　Steps
## step1
### 目標
事前に作成したTAPデバイスに、ioctlのTUNSETIFFでアタッチが出来る
### 実装物
- TAP/TUN両方の窓口となるfdを作る
- IF用の構造体(ifreq)を定義する
- fdと作ったTAP0を紐付ける
（これがユーザーランドでの、TAPデバイスのデバドラもどきの初期化フェーズ）
### 知見
- TAPは/dev/net/tunを通じてユーザプロセスとの間でパケットの送受信処理を行う(物理NIC用のドライバは物理NICとの間でパケットの送受信処理を行う)　。VPNとかVMとかに使われる。
https://docs.kernel.org/networking/tuntap.html
- TAPはL2、TUNはL3用。vethは両端がカーネルレイヤー用
- #[repr(C)]は、構造体について、Cと同じようにする。フィールドの並びを勝手に並び替えないようにする
- ifreqは、インターフェース設定のリクエストをカーネルに送るための構造体。ただしリクエストコードを解釈できるかは、fdの持ち主であるドライバ次第。fd→ドライバの紐づけはopen時に決まる
https://man7.org/linux/man-pages/man7/netdevice.7.html
    - /dev/net/tun を open した fd には、open 時点で tun ドライバの関数テーブルが紐づいている。この fd に TUNSETIFF を送ると、tun ドライバの ioctl ハンドラ（tun_chr_ioctl）がそれを解釈し、ifreq の内容（名前 + IFF_TAP）に基づいて、この fd と tap0 を紐付ける。
    - Ifreqの元々のmanでの定義が40Byteなので、それに合わせる必要がある。
- IFF_NO_PI(no packet info) を付けると、read/write のデータ先頭に 4 バイトの管理ヘッダ（tun_pi）が付かなくなる。TAP では tun_pi の中身が Ethernet ヘッダと重複するため、付けて素のフレームを扱うのが定番。
- `cat /sys/class/net/tap0/tun_flags` で、このIFがTUNなのかTAPなのかとか分かる。IFF_TAPとかのflagのhexdump形式

## step2
### 目標
ホストから、TAPデバイス経由で投げたarpingの生バイト列をコンソールに16進数でdumpできる
### 実装物
流れてくるパケットをバッファで受け取って、単にhexdumpで表示する部分
（ここまででユーザーランドでの、TAPデバイスのデバドラもどき完成）
### 知見
- TAPが扱うのはMACフレームで、preamble/SFD/FCSは含まないため、追加は14Byte
- プログラムが起動して、TAPがUPとなると、ホストのカーネルがマルチキャストに含まれているかを周期的に流してくる（IGMP(IPv4/01005e始まり) & MLD (IPv6/3333始まり)）。そのためcargo runしたときにいきなり数フレーム届く
- readにきたときに、tunドライバが呼び出され、フレームのキューが空ならSleepさせる(OSのスケジューラのtap0用のwait queue二登録する)。フレームが届いたら、(wake upすることで、run queueに入れられ)実行可能状態とする。キューがあるならプログラムは普通にloopして動く

## step3
### 目標
ホストからTAPデバイスにarpingを打つと、自作プログラムで持つ仮想MACアドレスが返ってくる
（MACはtap0にカーネルが割り当てたものをSIOCGIFHWADDRで取得してもよい）
### 実装物
- 受け取ったFrameをパース（deserialize）していく。ethernet typeがARPかどうか、IPが決めたものか
- 返答のパケットを作って、writeで送る
### 知見
- from big-endian bytes（big-endian のバイト列から数値を作る）
- Rustでは、スライスへの代入はできない

## step4
### 目標
ホストから ping <仮想IP> を打つと、応答（Reply）が返ってくる
### 実装物
- IPのdeserialize/serialize/返答用のヘッダー組み立て
- ICMPのdeserialize/serialize/返答用のヘッダー組み立て
- checksumを導き出す関数
###　知見
- ipかARPの判定が出来るように、まずEtherTypeを確認しmatchする
- EtherType以降をserializeするようにする。
- ethernet側でパディングしていて、ip側で確認できるtotal lengthからの想定よりも、Frameは大きくなっている可能性がある
- serializeは、ネットワークに流す用のデータを作るものってニュアンスとしておく（checksumも、ネットワーク用のデータにしないといけないから、checksum前にserialize使うのは仕方ないよね。という意味で）

## step5
### 目標
送受信をトレイト（open/close/transmit/isr）に切り出すことで、スタック内ループバックのデバイスを足した際に、L3のコードは弄らないで済むこと。
あくまでtap前提で、EtherFrameが来る前提で、その後pingの処理をするコードになっているので、L2の処理はデバイスに紐づくものとなる実装とする。

「デバイスドライバ = net_device相当の構造体 + transmit関数を持つもの」という理解を、実装で証明する。
- ループバックデバイスとは、自作スタックの中に作る架空のデバイスで、自分のキューを持っていて、それに追加したり取り出したりするのみ。カーネルのloとは無関係で、fdもTUNSETIFFも使わない
- loopbackでは、L3情報までしか扱わないため、Ethernetの都合（MACやARP）が上位レイヤと粗結合の実装となっていることの証明になる
- あわせて、疑似割り込み（O_ASYNC + F_SETSIG によるシグナル駆動化）を導入する
- IFが2つになるので、宛先IPから出力IFを選ぶ最小の経路選択も必要になる
### 実装物
- arpキャッシュ。arp時にarpテーブルへ記録。
- fn open_tapをtapDevice固有のimplに。
- Nicとして、受け取ったbytesを送るtx関数と、L3(payload)のバイト列からframeを生成する関数をinterfaceとして定義
- handler / handlerの管理者(Stack) / dispatcher(各Nicがpoll中に呼ぶ)
- loopback用の実装を追加
- deviceのリスト化と、ip_output関数を作成し、送りたいアドレスから送信元のNICを選べるように
- tap を非ブロッキング化。やることはfcntlでread出来るqueueが空のときの挙動変更と、それによってカーネルからデータが無いエラー時が帰ってきたときに、プログラムとしてはそれをOk(None)とする用に変更
- 非ブロッキングでbusy waitとならないように、pollを追加
### 知見
- 各条件ごとの処理を関数（handler）として作る。実行タイミングがイベント駆動なので、イベントループ（ブロッキング read）がそれを待つ。条件と handler の紐付けは Manager に register で登録する。イベントが起きたら dispatch が Manager の表を引いて handler を呼ぶ。Rust では handler が必要とする状態（キャッシュ等）も Manager に持たせ、引数として渡す（C ならグローバル変数にする部分の代替）。
- 受信時は、事前にどういうL3の種類のパケットが来るかわからん。だからdispatch（振り分け）する必要がある。送信時には、上位で何を送りたいか知っているのとは変わる。つまりいきなりL3のようなものが送られてくる可能性がある。
read がくれるもの: バイト列 だけ

  欠けている文脈 ①: これは何のプロトコルか（type）。バイト列のどこを見れば分かるかって、それがEternetとかを知ってるから

  欠けている文脈 ②: どのデバイスから来たか


## step6
### 目標
受信処理を割り込みコンテキストから分離し、受信キューを経由した遅延処理ができる
実際のカーネルレベルでの、ハードウェア割り込み時の挙動のように、まずパケットをrx queueに積むだけ。その後（ソフトウェア割り込み時に）queueから取り出してdispatchする。この形っぽくなるように実現する。
### 実装物
- 受信用のqueueの構造体を持ち、try_recv()時に一度突っ込むようにする。その後取り出してdispatch
### 知見
- 並列化の際の実装。あくまでchnnelでメモリの内容を共有するmpscか、メモリの共有か。
- Arcは単に共有の目印、Arc::cloneでようやく複数でさわれるようになる
- Lockが関わるのはMutexで、ここが排他
- Arcでcondvarつけるのは、いつ寝ればいいかの目印をつけるため
- notifyでは、あくまで他のスレッドを実行可能状態にするだけ！！（別にnotifyを実行したスレッドが、他のスレッドを実行中にさせるわけじゃない、実行するスレッドを選ぶ権利はOSのスケジューラ！！）
- condv.wait(q)は、qのguardをdropして寝て、起こされたらlockを取り直してOkを返す（ので、.unwrap()で再代入）。

## step7
### 目標
ホストから nc -u <仮想IP> <ポート> で送った文字を、自作アプリで受信・返信できる

## step8
### 目標
ホストから nc <仮想IP> <ポート> で繋ぎ、接続確立〜メッセージ送受信〜切断ができる

## step9
### 目標
意図的にパケットを落としたり大きなデータを送ったりしても、欠損なく通信が完走する
