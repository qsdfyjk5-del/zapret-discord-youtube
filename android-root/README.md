# Android Root Kit (`nfqws2` + `lua/packet-shuffle.lua`)

Этот каталог предназначен для **root-устройств Android** (Magisk / KernelSU / Termux с `su`), которым нужен **полный** движок перемешивания TCP-сегментов (`multishuffle`, `hostshuffle`, `seqovl`, `tcp_ts`, `tcp_seq`/`tcp_ack`) через `iptables NFQUEUE`.

> Если у вас **нет root**, используйте обычное GUI-приложение из папки [`android/`](../android).

## Установка на root-устройство
1. Скачайте бинарник `nfqws2` под вашу архитектуру (`linux-arm64` / `linux-arm`) из официального релиза `bol-van/zapret2` и поместите его в `android-root/bin/nfqws2` (`chmod +x`).
2. Скопируйте папки `lua/`, `lists/` и `bin/*.bin` рядом с `android-root/` (или соберите zip-архив для Magisk/KernelSU).
3. Управляйте сервисом командой:
   ```sh
   su -c "sh zapret-mobile.sh start shuffle"   # или: badseq | host | light
   su -c "sh zapret-mobile.sh status"
   su -c "sh zapret-mobile.sh stop"
   ```
