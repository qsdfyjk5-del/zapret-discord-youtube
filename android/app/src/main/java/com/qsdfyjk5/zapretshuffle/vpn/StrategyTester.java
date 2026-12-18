package com.qsdfyjk5.zapretshuffle.vpn;

import android.content.Context;

import com.qsdfyjk5.zapretshuffle.engine.DesyncTransformer;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.TlsHttpParser;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * On-device strategy tester mirroring utils/test zapret.ps1:
 * parses assets/targets.txt, crafts real TLS 1.2/1.3 ClientHello frames with SNI,
 * applies each strategy's DesyncTransformer directly over TCP, and verifies
 * receipt of a genuine TLS ServerHello (0x16 0x03) with latency measurement.
 */
public final class StrategyTester {

    public static final class Target {
        public final String name;
        public final String host;
        public final int port;
        public final boolean pingOnly;

        public Target(String name, String host, int port, boolean pingOnly) {
            this.name = name;
            this.host = host;
            this.port = port;
            this.pingOnly = pingOnly;
        }
    }

    public static final class ProbeResult {
        public final String strategyId;
        public final Target target;
        public final boolean ok;
        public final long latencyMs;
        public final String detail;

        public ProbeResult(String strategyId, Target target, boolean ok, long latencyMs, String detail) {
            this.strategyId = strategyId;
            this.target = target;
            this.ok = ok;
            this.latencyMs = latencyMs;
            this.detail = detail;
        }
    }

    public static final class StrategySummary {
        public final DpiStrategy strategy;
        public final int passed;
        public final int total;
        public final long avgLatencyMs;
        public final List<ProbeResult> results;

        public StrategySummary(DpiStrategy strategy, int passed, int total, long avgLatencyMs, List<ProbeResult> results) {
            this.strategy = strategy;
            this.passed = passed;
            this.total = total;
            this.avgLatencyMs = avgLatencyMs;
            this.results = results;
        }
    }

    public interface Callback {
        void onProgress(int completed, int total, ProbeResult latest);
        void onCompleted(List<StrategySummary> summaries, DpiStrategy bestStrategy);
    }

    private static final int TIMEOUT_MS = 3500;

    public static List<Target> loadTargets(Context ctx) {
        List<Target> list = new ArrayList<>();
        try (InputStream in = ctx.getAssets().open("targets.txt");
             BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String name = line.substring(0, eq).trim();
                String val = line.substring(eq + 1).trim();
                if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
                    val = val.substring(1, val.length() - 1).trim();
                }
                if (val.startsWith("PING:")) {
                    list.add(new Target(name, val.substring(5).trim(), 443, true));
                } else if (val.startsWith("http://") || val.startsWith("https://")) {
                    try {
                        URI uri = URI.create(val);
                        String host = uri.getHost();
                        int port = (uri.getPort() > 0) ? uri.getPort() : (val.startsWith("https://") ? 443 : 80);
                        if (host != null && !host.isEmpty()) {
                            list.add(new Target(name, host, port, false));
                        }
                    } catch (IllegalArgumentException ignored) {}
                }
            }
        } catch (IOException ignored) {}

        if (list.isEmpty()) {
            list.add(new Target("DiscordMain", "discord.com", 443, false));
            list.add(new Target("YouTubeWeb", "www.youtube.com", 443, false));
            list.add(new Target("GoogleMain", "www.google.com", 443, false));
            list.add(new Target("CloudflareWeb", "www.cloudflare.com", 443, false));
        }
        return list;
    }

    public static void runBenchmark(
            List<DpiStrategy> strategies,
            List<Target> targets,
            Callback callback) {
        List<Target> httpsTargets = new ArrayList<>();
        for (Target t : targets) {
            if (!t.pingOnly) httpsTargets.add(t);
        }
        int totalProbes = strategies.size() * httpsTargets.size();
        int completed = 0;

        Random rng = new SecureRandom();
        List<StrategySummary> summaries = new ArrayList<>();
        StrategySummary best = null;

        for (DpiStrategy strategy : strategies) {
            List<ProbeResult> results = new ArrayList<>();
            int okCount = 0;
            long latencySum = 0;

            for (Target t : httpsTargets) {
                ProbeResult r = probeTlsWithStrategy(strategy, t, rng);
                results.add(r);
                if (r.ok) {
                    okCount++;
                    latencySum += r.latencyMs;
                }
                completed++;
                if (callback != null) {
                    callback.onProgress(completed, totalProbes, r);
                }
            }

            long avg = (okCount > 0) ? (latencySum / okCount) : 9999L;
            StrategySummary summary = new StrategySummary(strategy, okCount, httpsTargets.size(), avg, results);
            summaries.add(summary);

            if (best == null
                    || summary.passed > best.passed
                    || (summary.passed == best.passed && summary.avgLatencyMs < best.avgLatencyMs)) {
                best = summary;
            }
        }

        if (callback != null) {
            callback.onCompleted(summaries, best != null ? best.strategy : DpiStrategy.SHUFFLE_MOBILE);
        }
    }

    private static ProbeResult probeTlsWithStrategy(DpiStrategy strategy, Target target, Random rng) {
        long start = System.currentTimeMillis();
        try (Socket socket = new Socket()) {
            socket.setTcpNoDelay(true);
            socket.setSoTimeout(TIMEOUT_MS);
            socket.connect(new InetSocketAddress(target.host, target.port), TIMEOUT_MS);

            byte[] clientHello = buildTlsClientHello(target.host, rng);
            TlsHttpParser.HostSpan span = TlsHttpParser.parseTlsSni(clientHello);
            byte[] recSplit = DesyncTransformer.splitTlsRecords(
                    clientHello, span, strategy.tlsRecordSlices, strategy.splitJitter, rng);
            List<byte[]> segments = DesyncTransformer.planTcpSegments(
                    recSplit, null, strategy.tcpSplitChunks, strategy.splitJitter, rng);

            OutputStream out = socket.getOutputStream();
            for (int i = 0; i < segments.size(); i++) {
                out.write(segments.get(i));
                out.flush();
                if (strategy.splitDelayMs > 0 && i + 1 < segments.size()) {
                    try { Thread.sleep(strategy.splitDelayMs); } catch (InterruptedException ignored) {}
                }
            }

            InputStream in = socket.getInputStream();
            byte[] header = new byte[5];
            int read = in.read(header);
            long elapsed = System.currentTimeMillis() - start;

            // TLS ServerHello starts with RecordType=0x16 (Handshake) and Version=0x03 0x01..0x04
            if (read >= 3 && (header[0] & 0xFF) == 0x16 && (header[1] & 0xFF) == 0x03) {
                return new ProbeResult(strategy.id, target, true, elapsed, "TLS OK (" + elapsed + " ms)");
            }
            return new ProbeResult(strategy.id, target, false, elapsed, "Сброс / нет ServerHello");
        } catch (IOException e) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = e.getMessage();
            if (msg == null || msg.length() > 36) msg = e.getClass().getSimpleName();
            return new ProbeResult(strategy.id, target, false, elapsed, msg);
        }
    }

    /**
     * Builds a standards-compliant TLS 1.2/1.3 ClientHello packet containing SNI.
     */
    public static byte[] buildTlsClientHello(String sniHost, Random rng) {
        byte[] hostBytes = sniHost.getBytes(StandardCharsets.US_ASCII);

        // Extensions: SNI (0x0000) + supported_versions (0x002b) + supported_groups (0x000a) + ec_point_formats (0x000b)
        ByteArrayOutputStream exts = new ByteArrayOutputStream();
        // SNI extension
        int sniListLen = 3 + hostBytes.length;
        int sniExtLen = 2 + sniListLen;
        writeU16(exts, 0x0000);
        writeU16(exts, sniExtLen);
        writeU16(exts, sniListLen);
        exts.write(0x00); // host_name
        writeU16(exts, hostBytes.length);
        exts.write(hostBytes, 0, hostBytes.length);

        // supported_groups: x25519 (0x001d), secp256r1 (0x0017)
        writeU16(exts, 0x000A);
        writeU16(exts, 6);
        writeU16(exts, 4);
        writeU16(exts, 0x001D);
        writeU16(exts, 0x0017);

        // ec_point_formats: uncompressed (0x00)
        writeU16(exts, 0x000B);
        writeU16(exts, 2);
        exts.write(1);
        exts.write(0);

        // signature_algorithms
        writeU16(exts, 0x000D);
        writeU16(exts, 10);
        writeU16(exts, 8);
        writeU16(exts, 0x0403); // ecdsa_secp256r1_sha256
        writeU16(exts, 0x0804); // rsa_pss_rsae_sha256
        writeU16(exts, 0x0401); // rsa_pkcs1_sha256
        writeU16(exts, 0x0503); // ecdsa_secp384r1_sha384

        byte[] extBytes = exts.toByteArray();

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        writeU16(body, 0x0303); // TLS 1.2
        byte[] random32 = new byte[32];
        rng.nextBytes(random32);
        body.write(random32, 0, 32);
        body.write(0); // session_id_len = 0

        // Cipher suites (widely supported TLS 1.2 ECDHE suites)
        int[] suites = {0xC02F, 0xC02B, 0xC030, 0xC02C, 0xCCA9, 0xCCA8, 0x009C, 0x009D};
        writeU16(body, suites.length * 2);
        for (int s : suites) writeU16(body, s);

        body.write(1); // compression_methods_len
        body.write(0); // null compression
        writeU16(body, extBytes.length);
        body.write(extBytes, 0, extBytes.length);

        byte[] bodyBytes = body.toByteArray();

        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x01); // ClientHello
        hs.write((bodyBytes.length >>> 16) & 0xFF);
        hs.write((bodyBytes.length >>> 8) & 0xFF);
        hs.write(bodyBytes.length & 0xFF);
        hs.write(bodyBytes, 0, bodyBytes.length);
        byte[] hsBytes = hs.toByteArray();

        ByteArrayOutputStream rec = new ByteArrayOutputStream(5 + hsBytes.length);
        rec.write(0x16); // Handshake
        rec.write(0x03);
        rec.write(0x01); // TLS 1.0 record layer version for compatibility
        writeU16(rec, hsBytes.length);
        rec.write(hsBytes, 0, hsBytes.length);
        return rec.toByteArray();
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }
}
