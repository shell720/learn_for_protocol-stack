#　Steps
## step1
### 目標
事前に作成したTAPデバイスに、ioctlのTUNSETIFFでアタッチが出来る
### 実装物
- TAP/TUN両方の窓口となるfdを作る
- IF用の構造体を定義する
- fdと作ったTAP0を紐付ける
（これがユーザーランドでの、TAPデバイスのデバドラもどきの初期化フェーズ）

/dev/net/tun を open した fd には、open 時点で tun ドライバの関数テーブルが紐づいている。この fd に TUNSETIFF を送ると、tun ドライバの ioctl ハンドラ（tun_chr_ioctl）がそれを解釈し、ifreq の内容（名前 + IFF_TAP）に基づいて、この fd と tap0 を紐付ける。

### 知見
- TAPは/dev/net/tunを通じてユーザプロセスとの間でパケットの送受信処理を行う(物理NIC用のドライバは物理NICとの間でパケットの送受信処理を行う)　。VPNとかVMとかに使われる。
https://docs.kernel.org/networking/tuntap.html
- TAPはL2、TUNはL3用。vethは両端がカーネルレイヤー用
- #[repr(C)]は、構造体について、Cと同じようにする。フィールドの並びを勝手に並び替えないようにする
- ifreqは、インターフェース設定のリクエストをカーネルに送るための構造体　
https://man7.org/linux/man-pages/man7/netdevice.7.html
-  IFF_NO_PI(no packet info) を付けると、read/write のデータ先頭に 4 バイトの管理ヘッダ（tun_pi）が付かなくなる。TAP では tun_pi の中身が Ethernet ヘッダと重複するため、付けて素のフレームを扱うのが定番。
- `cat /sys/class/net/tap0/tun_flags` で、このIFがTUNなのかTAPなのかとか分かる。IFF_TAPとかのflagのhexdump形式

## step2
### 目標
ホストから、TAPデバイスへ投げたパケットの生バイト列をコンソールに16進数でdumpできる
### 実装物
流れてくるパケットをhexdumpする部分
（ここまででユーザーランドでの、TAPデバイスのデバドラもどき完成）

## step3
### 目標
ホストからTAPデバイスにarpingを打つと、自作プログラムで持つ仮想MACアドレスが返ってくる

## step4
### 目標
ホストから ping <仮想IP> を打つと、応答（Reply）が返ってくる

## step5
### 目標
TAPデバイス以外のループバックデバイスなどでも同じことができるように、リファクタリングする。
疑似割り込み（？）

## step6
### 目標
ホストから nc -u <仮想IP> <ポート> で送った文字を、自作アプリで受信・返信できる

## step7
### 目標
ホストから nc <仮想IP> <ポート> で繋ぎ、接続確立〜メッセージ送受信〜切断ができる

## step8
### 目標
意図的にパケットを落としたり大きなデータを送ったりしても、欠損なく通信が完走する