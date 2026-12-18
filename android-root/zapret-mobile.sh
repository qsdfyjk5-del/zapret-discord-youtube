#!/system/bin/sh
# Root Android controller for nfqws2 + lua/packet-shuffle.lua (Magisk / KernelSU / Termux root)
# Usage:
#   sh zapret-mobile.sh start [shuffle|badseq|host|light]
#   sh zapret-mobile.sh stop
#   sh zapret-mobile.sh status

MODDIR="${0%/*}"
BASEDIR="$MODDIR"
if [ ! -d "$BASEDIR/lua" ] && [ -d "$MODDIR/../lua" ]; then
    BASEDIR="$(cd "$MODDIR/.." && pwd)"
fi

NFQWS2="${NFQWS2_BIN:-$MODDIR/bin/nfqws2}"
LUA_DIR="$BASEDIR/lua"
LISTS_DIR="$BASEDIR/lists"
BIN_DIR="$BASEDIR/bin"
CONF_FILE="$MODDIR/strategy.conf"
PID_FILE="$MODDIR/nfqws2.pid"
QNUM="${QNUM:-200}"
DESYNC_MARK="${DESYNC_MARK:-0x40000000}"

load_strategy() {
    if [ -n "$1" ]; then
        STRATEGY="$1"
        echo "$STRATEGY" > "$CONF_FILE"
    elif [ -f "$CONF_FILE" ]; then
        STRATEGY="$(cat "$CONF_FILE")"
    else
        STRATEGY="shuffle"
    fi
}

cleanup_iptables() {
    iptables -t mangle -D POSTROUTING -p tcp -m multiport --dports 80,443,2053,2083,2087,2096,8443 -m mark ! --mark "$DESYNC_MARK/$DESYNC_MARK" -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -j NFQUEUE --queue-num "$QNUM" --queue-bypass 2>/dev/null
    iptables -t mangle -D POSTROUTING -p udp -m multiport --dports 443,19294:19344,50000:50100 -m mark ! --mark "$DESYNC_MARK/$DESYNC_MARK" -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -j NFQUEUE --queue-num "$QNUM" --queue-bypass 2>/dev/null
}

setup_iptables() {
    cleanup_iptables
    iptables -t mangle -I POSTROUTING -p tcp -m multiport --dports 80,443,2053,2083,2087,2096,8443 -m mark ! --mark "$DESYNC_MARK/$DESYNC_MARK" -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -j NFQUEUE --queue-num "$QNUM" --queue-bypass
    iptables -t mangle -I POSTROUTING -p udp -m multiport --dports 443,19294:19344,50000:50100 -m mark ! --mark "$DESYNC_MARK/$DESYNC_MARK" -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -j NFQUEUE --queue-num "$QNUM" --queue-bypass
}

stop_daemon() {
    if [ -f "$PID_FILE" ]; then
        PID="$(cat "$PID_FILE")"
        kill "$PID" 2>/dev/null
        rm -f "$PID_FILE"
    fi
    pkill -f "nfqws2.*--qnum=$QNUM" 2>/dev/null
    cleanup_iptables
    echo "[OK] zapret-mobile stopped"
}

start_daemon() {
    load_strategy "$1"
    if [ ! -x "$NFQWS2" ]; then
        echo "[ERROR] nfqws2 binary not found or not executable at: $NFQWS2"
        echo "Place the ARM64 nfqws2 binary from zapret2 into $MODDIR/bin/nfqws2 and chmod +x it."
        exit 1
    fi

    stop_daemon >/dev/null 2>&1
    setup_iptables

    export EXEDIR="$BASEDIR"
    case "$STRATEGY" in
        badseq)
            TCP_ARGS="--lua-desync=multishuffle:pos=1,sld+1,midsld,endhost-2:chunks=5:jitter=1:order=shuffle_nofirst:fake_mode=interleave:pattern=tls_sochi_park:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=2"
            ;;
        host)
            TCP_ARGS="--lua-desync=hostshuffle:host=www.google.com:host_slices=3:order=shuffle_nofirst:fake_mode=interleave:tcp_ts=-600000:ip_id=zero:repeats=3"
            ;;
        light)
            TCP_ARGS="--lua-desync=multishuffle:pos=1,sld+1,midsld,endhost-2:chunks=4:jitter=1:order=shuffle_nofirst:seqovl=681:seqovl_pattern=tls_google:ip_id=zero"
            ;;
        *)
            STRATEGY="shuffle"
            TCP_ARGS="--lua-desync=multishuffle:pos=1,sld+1,midsld,endhost-2:chunks=5:jitter=1:order=shuffle_nofirst:seqovl=620:seqovl_pattern=tls_google:fake_mode=interleave:pattern=tls_google2:tcp_ts=-600000:ip_id=zero:repeats=2"
            ;;
    esac

    "$NFQWS2" --daemon --pidfile="$PID_FILE" --qnum="$QNUM" --fwmark="$DESYNC_MARK" \
        --lua-init=@"$LUA_DIR/blobs.lua" \
        --lua-init=@"$LUA_DIR/zapret-lib.lua" \
        --lua-init=@"$LUA_DIR/zapret-antidpi.lua" \
        --lua-init=@"$LUA_DIR/packet-shuffle.lua" \
        --filter-udp=443 --hostlist="$LISTS_DIR/list-general.txt" --hostlist-exclude="$LISTS_DIR/list-exclude.txt" \
        --payload=quic_initial \
        --lua-desync=udp_shuffle:blobs=quic_google2,quic_google3,quic_4pda:fakes=6:real_pos=middle:pad_min=16:pad_max=48:min=1200:max=1300:ip_id=zero \
        --new \
        --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun \
        --payload=discord_ip_discovery,stun \
        --lua-desync=udp_shuffle:blobs=ACTIVE_DISCORD,quic_google2,stun2:fakes=6:real_pos=middle \
        --new \
        --filter-tcp=80,443,2053,2083,2087,2096,8443 \
        --hostlist="$LISTS_DIR/list-general.txt" --hostlist="$LISTS_DIR/list-google.txt" \
        --hostlist-exclude="$LISTS_DIR/list-exclude.txt" \
        --payload=tls_client_hello,http_req \
        $TCP_ARGS

    echo "[OK] zapret-mobile started (strategy=$STRATEGY, qnum=$QNUM)"
}

case "$1" in
    start)
        start_daemon "$2"
        ;;
    stop)
        stop_daemon
        ;;
    status)
        if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
            echo "RUNNING (pid=$(cat "$PID_FILE"), strategy=$(cat "$CONF_FILE" 2>/dev/null || echo shuffle))"
        else
            echo "STOPPED"
        fi
        ;;
    *)
        echo "Usage: $0 {start [shuffle|badseq|host|light]|stop|status}"
        exit 1
        ;;
esac
