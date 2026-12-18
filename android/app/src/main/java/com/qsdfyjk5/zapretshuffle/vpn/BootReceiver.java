package com.qsdfyjk5.zapretshuffle.vpn;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/**
 * Optionally restarts ZapretVpnService on device boot when enabled in settings
 * and VPN permission has already been granted.
 */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        PrefsStore prefs = new PrefsStore(context);
        if (prefs.isBootAutostartEnabled() && VpnService.prepare(context) == null) {
            ZapretVpnService.startService(context);
        }
    }
}
