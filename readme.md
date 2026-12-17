# 前提条件
## step1での前提条件
このプログラムが繋がる先は、事前に作成しておいたTAP0とする。

tap0には、192.0.2.1/24を振っておく。

docker上で環境は作る。(tcpip-dockerfile)

コンテナ環境のせいで見えないtap用の--device=/dev/net/tunを追加してあげる必要がある。