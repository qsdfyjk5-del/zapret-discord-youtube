package com.qsdfyjk5.zapretshuffle.vpn;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.RuntimeState;
import com.qsdfyjk5.zapretshuffle.ui.MainActivity;

/**
 * Android Quick Settings Tile allowing 1-tap toggling from the notification shade.
 */
public final class ZapretTileService extends TileService {

    public static void requestSync(Context ctx) {
        try {
            requestListeningState(ctx, new ComponentName(ctx, ZapretTileService.class));
        } catch (Throwable ignored) {}
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (RuntimeState.get().isRunning()) {
            ZapretVpnService.stopService(this);
        } else {
            Intent prep = VpnService.prepare(this);
            if (prep == null) {
                ZapretVpnService.startService(this);
            } else {
                Intent open = new Intent(this, MainActivity.class);
                open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                if (Build.VERSION.SDK_INT >= 34) {
                    startActivityAndCollapse(android.app.PendingIntent.getActivity(
                            this, 200, open,
                            android.app.PendingIntent.FLAG_UPDATE_CURRENT | android.app.PendingIntent.FLAG_IMMUTABLE));
                } else {
                    startActivityAndCollapse(open);
                }
            }
        }
        updateTile();
    }

    private void updateTile() {
        Tile tile = getQsTile();
        if (tile == null) return;
        boolean active = RuntimeState.get().isRunning();
        PrefsStore prefs = new PrefsStore(this);
        DpiStrategy strategy = DpiStrategy.byId(prefs.getStrategyId());

        tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.setLabel("Zapret DPI");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.setSubtitle(active ? strategy.title : "Отключён");
        }
        tile.updateTile();
    }
}
