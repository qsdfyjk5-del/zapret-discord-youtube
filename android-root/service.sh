#!/system/bin/sh
MODDIR="${0%/*}"

# Wait until Android finishes boot and network stack initializes
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 3
done
sleep 5

if [ -x "$MODDIR/zapret-mobile.sh" ]; then
    "$MODDIR/zapret-mobile.sh" start
fi
