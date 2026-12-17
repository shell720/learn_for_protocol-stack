#!/bin/sh
set -e

# 作成したプログラムがtapを触るときに、権限がない。って怒られないようにしておく
# sudo で実行されたら元ユーザー、そうでなければ実行ユーザーを owner にする
OWNER="${SUDO_USER:-$(id -un)}"

# 再実行できるように、まず古い tap0 を消す（無ければ無視）
ip tuntap del mode tap name tap0 2>/dev/null || true

ip tuntap add mode tap name tap0 user "$OWNER"
ip addr add 192.0.2.1/24 dev tap0
ip link set tap0 up

exec "$@"
