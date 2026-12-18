package com.qsdfyjk5.zapretshuffle.engine;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Mobile DPI bypass strategy presets mirroring the desktop SHUFFLE profiles
 * while adhering to Android VpnService (no-root) socket constraints.
 */
public final class DpiStrategy {

    public final String id;
    public final String title;
    public final String badge;
    public final String description;
    public final String tags;

    public final int tlsRecordSlices;
    public final int tcpSplitChunks;
    public final int splitJitter;
    public final int splitDelayMs;
    public final boolean httpHostCase;
    public final boolean httpDomCase;
    public final boolean httpUnixEol;

    public final int udpFakeCount;
    public final String udpRealPos;
    public final int udpPadMin;
    public final int udpPadMax;
    public final List<String> udpBlobFiles;

    private DpiStrategy(
            String id,
            String title,
            String badge,
            String description,
            String tags,
            int tlsRecordSlices,
            int tcpSplitChunks,
            int splitJitter,
            int splitDelayMs,
            boolean httpHostCase,
            boolean httpDomCase,
            boolean httpUnixEol,
            int udpFakeCount,
            String udpRealPos,
            int udpPadMin,
            int udpPadMax,
            List<String> udpBlobFiles) {
        this.id = id;
        this.title = title;
        this.badge = badge;
        this.description = description;
        this.tags = tags;
        this.tlsRecordSlices = tlsRecordSlices;
        this.tcpSplitChunks = tcpSplitChunks;
        this.splitJitter = splitJitter;
        this.splitDelayMs = splitDelayMs;
        this.httpHostCase = httpHostCase;
        this.httpDomCase = httpDomCase;
        this.httpUnixEol = httpUnixEol;
        this.udpFakeCount = udpFakeCount;
        this.udpRealPos = udpRealPos;
        this.udpPadMin = udpPadMin;
        this.udpPadMax = udpPadMax;
        this.udpBlobFiles = Collections.unmodifiableList(udpBlobFiles);
    }

    public static final DpiStrategy SHUFFLE_MOBILE = new DpiStrategy(
            "SHUFFLE_MOBILE",
            "SHUFFLE MOBILE",
            "Рекомендуется",
            "Фрагментация TLS ClientHello внутри SNI + нарезка TCP со случайным jitter + перемешанные UDP/QUIC фейки.",
            "TLS Rec • TCP Split • Jitter • UDP Shuffle",
            3, 4, 2, 1,
            true, false, false,
            6, "middle", 16, 48,
            Arrays.asList(
                    "quic_initial_www_google_com_2.bin",
                    "quic_initial_www_google_com_3.bin",
                    "quic_initial_4pda_to.bin",
                    "ACTIVE_DISCORD_UDP.bin",
                    "stun2.bin"
            )
    );

    public static final DpiStrategy SHUFFLE_HOST = new DpiStrategy(
            "SHUFFLE_HOST",
            "SHUFFLE HOST",
            "Анти-SNI",
            "Прицельное разбиение SNI и HTTP Host на 3 случайных фрагмента + DomCase/HostCase + UDP Shuffle.",
            "SNI 3-Slice • DomCase • HostCase • UDP",
            4, 5, 1, 2,
            true, true, false,
            6, "random", 16, 48,
            Arrays.asList(
                    "quic_initial_www_google_com_2.bin",
                    "quic_initial_rutube_ru.bin",
                    "ACTIVE_DISCORD_UDP.bin",
                    "stun2.bin"
            )
    );

    public static final DpiStrategy SHUFFLE_AGGRESSIVE = new DpiStrategy(
            "SHUFFLE_AGGRESSIVE",
            "SHUFFLE AGGRESSIVE",
            "Усиленный",
            "Глубокая нарезка TLS-записей и TCP-сегментов с микрозадержками и расширенной пачкой из 8 UDP-фейков.",
            "5x TLS Rec • 6x TCP • 8x UDP Burst",
            5, 6, 2, 3,
            true, true, true,
            8, "random", 24, 64,
            Arrays.asList(
                    "quic_initial_www_google_com.bin",
                    "quic_initial_www_google_com_2.bin",
                    "quic_initial_www_google_com_3.bin",
                    "quic_initial_4pda_to.bin",
                    "quic_initial_5ka_ru.bin",
                    "ACTIVE_DISCORD_UDP.bin",
                    "ACTIVE_GAME_UDP.bin"
            )
    );

    public static final DpiStrategy SHUFFLE_LIGHT = new DpiStrategy(
            "SHUFFLE_LIGHT",
            "SHUFFLE LIGHT",
            "Лёгкий",
            "Минимальная фрагментация TLS/TCP без задержек и облегчённый UDP Shuffle — минимальный расход батареи.",
            "2x TLS Rec • Fast Split • 3x UDP",
            2, 3, 1, 0,
            false, false, false,
            3, "last", 0, 0,
            Arrays.asList(
                    "quic_initial_www_google_com.bin",
                    "ACTIVE_DISCORD_UDP.bin"
            )
    );

    public static final List<DpiStrategy> ALL = Collections.unmodifiableList(Arrays.asList(
            SHUFFLE_MOBILE,
            SHUFFLE_HOST,
            SHUFFLE_AGGRESSIVE,
            SHUFFLE_LIGHT
    ));

    public static DpiStrategy byId(String id) {
        if (id != null) {
            for (DpiStrategy s : ALL) {
                if (s.id.equalsIgnoreCase(id)) {
                    return s;
                }
            }
        }
        return SHUFFLE_MOBILE;
    }
}
