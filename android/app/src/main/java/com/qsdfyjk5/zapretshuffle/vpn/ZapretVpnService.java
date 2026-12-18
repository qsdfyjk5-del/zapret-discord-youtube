package com.qsdfyjk5.zapretshuffle.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.qsdfyjk5.zapretshuffle.R;
import com.qsdfyjk5.zapretshuffle.engine.DomainMatcher;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.RuntimeState;
import com.qsdfyjk5.zapretshuffle.ui.MainActivity;

import java.io.IOException;
import java.util.List;
import java.util.Set;

/**
 * Local-only Android VpnService hosting TunVpnEngine without any external VPN server.
 */
public final class ZapretVpnService extends VpnService {

    public static final String ACTION_START = "com.qsdfyjk5.zapretshuffle.ACTION_START";
    public static final String ACTION_STOP = "com.qsdfyjk5.zapretshuffle.ACTION_STOP";

    private static final String CHANNEL_ID = "zapret_shuffle_vpn";
    private static final int NOTIF_ID = 2101;

    private ParcelFileDescriptor tunInterface;
    private TunVpnEngine engine;

    public static void startService(Context ctx) {
        Intent intent = new Intent(ctx, ZapretVpnService.class);
        intent.setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(intent);
        } else {
            ctx.startService(intent);
        }
    }

    public static void stopService(Context ctx) {
        Intent intent = new Intent(ctx, ZapretVpnService.class);
        intent.setAction(ACTION_STOP);
        ctx.startService(intent);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = (intent != null) ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopSelf();
            return START_NOT_STICKY;
        }
        startTunnel();
        return START_STICKY;
    }

    private void startTunnel() {
        stopTunnel();

        PrefsStore prefs = new PrefsStore(this);
        DpiStrategy strategy = DpiStrategy.byId(prefs.getStrategyId());
        DomainMatcher matcher = prefs.buildDomainMatcher(this);
        List<byte[]> udpBlobs = PrefsStore.loadStrategyBlobs(this, strategy);
        String dnsServer = prefs.getDnsServer();

        RuntimeState.get().setDomainRuleCount(matcher.getIncludeRuleCount());

        Builder builder = new Builder()
                .setSession("Zapret Shuffle (" + strategy.title + ")")
                .setMtu(1500)
                .addAddress("10.215.0.1", 30)
                .addRoute("0.0.0.0", 0);

        if (dnsServer != null && !dnsServer.trim().isEmpty()) {
            try {
                builder.addDnsServer(dnsServer.trim());
            } catch (IllegalArgumentException ignored) {}
        }

        // Apply per-app split tunneling while ALWAYS excluding our own package
        String appMode = prefs.getAppFilterMode();
        Set<String> selectedApps = prefs.getSelectedAppPackages();
        try {
            if (PrefsStore.APP_MODE_ALLOW.equals(appMode) && !selectedApps.isEmpty()) {
                for (String pkg : selectedApps) {
                    if (!getPackageName().equals(pkg)) {
                        try {
                            builder.addAllowedApplication(pkg);
                        } catch (PackageManager.NameNotFoundException ignored) {}
                    }
                }
            } else {
                builder.addDisallowedApplication(getPackageName());
                if (PrefsStore.APP_MODE_DISALLOW.equals(appMode)) {
                    for (String pkg : selectedApps) {
                        try {
                            builder.addDisallowedApplication(pkg);
                        } catch (PackageManager.NameNotFoundException ignored) {}
                    }
                }
            }
        } catch (PackageManager.NameNotFoundException ignored) {}

        tunInterface = builder.establish();
        if (tunInterface == null) {
            RuntimeState.get().log("Ошибка: не удалось создать TUN-интерфейс (проверьте разрешение VPN)");
            RuntimeState.get().setRunning(false, strategy.id);
            stopSelf();
            return;
        }

        startForegroundNotification(strategy);

        engine = new TunVpnEngine(
                this,
                tunInterface.getFileDescriptor(),
                strategy,
                matcher,
                prefs.isDomainFilterEnabled(),
                prefs.isUdpShuffleEnabled(),
                udpBlobs,
                dnsServer);
        engine.start();

        RuntimeState.get().setRunning(true, strategy.id);
        RuntimeState.get().log("Туннель запущен: " + strategy.title
                + " | доменов: " + matcher.getIncludeRuleCount()
                + " | UDP-блобов: " + udpBlobs.size());
        ZapretTileService.requestSync(this);
    }

    private void stopTunnel() {
        if (engine != null) {
            engine.stop();
            engine = null;
        }
        if (tunInterface != null) {
            try {
                tunInterface.close();
            } catch (IOException ignored) {}
            tunInterface = null;
        }
        if (RuntimeState.get().isRunning()) {
            RuntimeState.get().setRunning(false, null);
            RuntimeState.get().log("Туннель остановлен");
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        ZapretTileService.requestSync(this);
    }

    private void startForegroundNotification(DpiStrategy strategy) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }

        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, new Intent(this, MainActivity.class), piFlags);

        Intent stopIntent = new Intent(this, ZapretVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags);

        Notification.Builder nb = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        Notification notif = nb
                .setSmallIcon(R.drawable.ic_tile_shield)
                .setContentTitle("Zapret Shuffle активен")
                .setContentText("Стратегия: " + strategy.title)
                .setOngoing(true)
                .setContentIntent(openPi)
                .addAction(new Notification.Action.Builder(
                        null, getString(R.string.notif_stop), stopPi).build())
                .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }
}
