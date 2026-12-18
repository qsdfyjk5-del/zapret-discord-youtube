package com.qsdfyjk5.zapretshuffle.engine;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared thread-safe runtime telemetry (on-device only, never transmitted)
 * connecting the VPN engine to the Android GUI and Quick Settings Tile.
 */
public final class RuntimeState {

    public interface Listener {
        void onStateChanged();
    }

    private static final int MAX_LOG_LINES = 250;
    private static final RuntimeState INSTANCE = new RuntimeState();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong startedAtMs = new AtomicLong(0);
    private final AtomicLong tcpDesyncCount = new AtomicLong(0);
    private final AtomicLong udpBurstCount = new AtomicLong(0);
    private final AtomicLong activeSessions = new AtomicLong(0);
    private final AtomicInteger domainRuleCount = new AtomicInteger(0);
    private volatile String activeStrategyId = DpiStrategy.SHUFFLE_MOBILE.id;

    private final Deque<String> logBuffer = new ArrayDeque<>(MAX_LOG_LINES);
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();

    private RuntimeState() {}

    public static RuntimeState get() {
        return INSTANCE;
    }

    public void addListener(Listener l) {
        if (l != null) listeners.addIfAbsent(l);
    }

    public void removeListener(Listener l) {
        listeners.remove(l);
    }

    private void notifyListeners() {
        for (Listener l : listeners) {
            try {
                l.onStateChanged();
            } catch (Throwable ignored) {}
        }
    }

    public boolean isRunning() {
        return running.get();
    }

    public void setRunning(boolean state, String strategyId) {
        running.set(state);
        if (strategyId != null) {
            activeStrategyId = strategyId;
        }
        if (state) {
            startedAtMs.set(System.currentTimeMillis());
            tcpDesyncCount.set(0);
            udpBurstCount.set(0);
            activeSessions.set(0);
        } else {
            startedAtMs.set(0);
            activeSessions.set(0);
        }
        notifyListeners();
    }

    public long getUptimeSeconds() {
        long start = startedAtMs.get();
        if (!running.get() || start <= 0) return 0;
        return Math.max(0, (System.currentTimeMillis() - start) / 1000L);
    }

    public String getActiveStrategyId() {
        return activeStrategyId;
    }

    public void setActiveStrategyId(String id) {
        if (id != null) {
            activeStrategyId = id;
            notifyListeners();
        }
    }

    public long getTcpDesyncCount() { return tcpDesyncCount.get(); }
    public long getUdpBurstCount() { return udpBurstCount.get(); }
    public long getActiveSessions() { return activeSessions.get(); }
    public int getDomainRuleCount() { return domainRuleCount.get(); }

    public void setDomainRuleCount(int count) {
        domainRuleCount.set(count);
        notifyListeners();
    }

    public void incTcpDesync() {
        tcpDesyncCount.incrementAndGet();
    }

    public void incUdpBurst() {
        udpBurstCount.incrementAndGet();
    }

    public void setActiveSessions(long count) {
        activeSessions.set(count);
    }

    public void log(String message) {
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        String line = "[" + ts + "] " + message;
        synchronized (logBuffer) {
            if (logBuffer.size() >= MAX_LOG_LINES) {
                logBuffer.removeFirst();
            }
            logBuffer.addLast(line);
        }
        notifyListeners();
    }

    public void clearLogs() {
        synchronized (logBuffer) {
            logBuffer.clear();
        }
        notifyListeners();
    }

    public List<String> snapshotLogs() {
        synchronized (logBuffer) {
            return new ArrayList<>(logBuffer);
        }
    }
}
