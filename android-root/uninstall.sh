#!/system/bin/sh
MODDIR="${0%/*}"
if [ -x "$MODDIR/zapret-mobile.sh" ]; then
    "$MODDIR/zapret-mobile.sh" stop
fi
