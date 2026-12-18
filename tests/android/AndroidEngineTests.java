import com.qsdfyjk5.zapretshuffle.engine.DesyncTransformer;
import com.qsdfyjk5.zapretshuffle.engine.DomainMatcher;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.PacketCodec;
import com.qsdfyjk5.zapretshuffle.engine.RuntimeState;
import com.qsdfyjk5.zapretshuffle.engine.TlsHttpParser;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

/**
 * Pure JVM unit tests for the Android DPI bypass engine using real repository
 * TLS/QUIC binary fixtures (bin/*.bin) and domain lists (lists/*.txt).
 */
public final class AndroidEngineTests {

    private static int passed = 0;
    private static int failed = 0;

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void runTest(String name, Runnable fn) {
        try {
            fn.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.err.println("[FAIL] " + name + " -> " + t);
        }
    }

    public static void main(String[] args) throws Exception {
        final Path root = Paths.get(".").toAbsolutePath().normalize();

        final byte[] tlsGoogle = Files.readAllBytes(root.resolve("bin/tls_clienthello_www_google_com.bin"));
        final byte[] tls4pda = Files.readAllBytes(root.resolve("bin/tls_clienthello_4pda_to.bin"));
        final byte[] tlsSferum = Files.readAllBytes(root.resolve("bin/tls_clienthello_www_sferum_ru.bin"));
        final byte[] quicGoogle = Files.readAllBytes(root.resolve("bin/quic_initial_www_google_com.bin"));
        final byte[] quicGoogle2 = Files.readAllBytes(root.resolve("bin/quic_initial_www_google_com_2.bin"));
        final byte[] quic4pda = Files.readAllBytes(root.resolve("bin/quic_initial_4pda_to.bin"));
        final byte[] stun2 = Files.readAllBytes(root.resolve("bin/stun2.bin"));

        runTest("TlsHttpParser: extracts exact SNI from real bin/tls_clienthello_*.bin fixtures", () -> {
            TlsHttpParser.HostSpan g = TlsHttpParser.parseTlsSni(tlsGoogle);
            check(g != null, "google SNI parsed");
            check("www.google.com".equals(g.host), "expected www.google.com, got " + g.host);
            check(g.sldStart > g.hostStart && g.midSld >= g.sldStart && g.midSld < g.hostEnd, "valid sld/midsld offsets");

            TlsHttpParser.HostSpan p = TlsHttpParser.parseTlsSni(tls4pda);
            check(p != null && "4pda.to".equals(p.host), "expected 4pda.to, got " + (p == null ? "null" : p.host));

            TlsHttpParser.HostSpan s = TlsHttpParser.parseTlsSni(tlsSferum);
            check(s != null && "www.sferum.ru".equals(s.host), "expected www.sferum.ru, got " + (s == null ? "null" : s.host));
        });

        runTest("TlsHttpParser: parses HTTP Host header and detects QUIC/STUN/Discord UDP", () -> {
            byte[] http = ("GET /test HTTP/1.1\r\nUser-Agent: Test\r\nHost: www.youtube.com:80\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            TlsHttpParser.HttpHeaderInfo info = TlsHttpParser.parseHttpHost(http);
            check(info != null, "HTTP Host parsed");
            check("www.youtube.com".equals(info.hostSpan.host), "expected www.youtube.com, got " + info.hostSpan.host);
            check("Host".equals(new String(http, info.headerNameStart, info.headerNameEnd - info.headerNameStart, StandardCharsets.US_ASCII)),
                    "exact Host header name bounds");

            check("quic_initial".equals(TlsHttpParser.detectUdpProtocol(quicGoogle, 443)), "QUIC Initial detected");
            check("stun".equals(TlsHttpParser.detectUdpProtocol(stun2, 50001)), "STUN detected");

            byte[] discordDisc = new byte[74];
            discordDisc[0] = 0x00; discordDisc[1] = 0x01; discordDisc[2] = 0x00; discordDisc[3] = 0x46;
            check("discord_ip_discovery".equals(TlsHttpParser.detectUdpProtocol(discordDisc, 50002)),
                    "Discord IP discovery detected");
        });

        runTest("DesyncTransformer.splitTlsRecords: lossless TLS record fragmentation across 50 seeds", () -> {
            TlsHttpParser.HostSpan span = TlsHttpParser.parseTlsSni(tlsGoogle);
            int origRecLen = ((tlsGoogle[3] & 0xFF) << 8) | (tlsGoogle[4] & 0xFF);
            byte[] origPayload = Arrays.copyOfRange(tlsGoogle, 5, 5 + origRecLen);

            Set<String> observedShapes = new HashSet<>();
            for (int slices = 2; slices <= 5; slices++) {
                for (int seed = 1; seed <= 50; seed++) {
                    Random rng = new Random(seed * 31L + slices);
                    byte[] fragmented = DesyncTransformer.splitTlsRecords(tlsGoogle, span, slices, 2, rng);
                    check(fragmented.length > tlsGoogle.length, "multiple 5-byte TLS record headers emitted");

                    // Walk every emitted TLS record and reassemble inner handshake bytes
                    ByteArrayOutputStream reassembled = new ByteArrayOutputStream();
                    StringBuilder shape = new StringBuilder();
                    int pos = 0;
                    int recCount = 0;
                    while (pos < fragmented.length) {
                        check(pos + 5 <= fragmented.length, "complete 5-byte TLS header");
                        check((fragmented[pos] & 0xFF) == 0x16, "Handshake record type 0x16 preserved");
                        check(fragmented[pos + 1] == tlsGoogle[1] && fragmented[pos + 2] == tlsGoogle[2],
                                "TLS version preserved");
                        int rlen = ((fragmented[pos + 3] & 0xFF) << 8) | (fragmented[pos + 4] & 0xFF);
                        check(rlen > 0 && pos + 5 + rlen <= fragmented.length, "valid TLS record length");
                        reassembled.write(fragmented, pos + 5, rlen);
                        shape.append(rlen).append(',');
                        pos += 5 + rlen;
                        recCount++;
                    }
                    check(recCount == slices, "expected " + slices + " TLS records, got " + recCount);
                    check(Arrays.equals(origPayload, reassembled.toByteArray()),
                            "lossless TLS ClientHello reassembly (slices=" + slices + ", seed=" + seed + ")");
                    if (slices == 4) observedShapes.add(shape.toString());
                }
            }
            check(observedShapes.size() >= 10, "jitter produces varied TLS split shapes (got " + observedShapes.size() + ")");
        });

        runTest("DesyncTransformer.planTcpSegments: lossless chunking with jitter across 50 seeds", () -> {
            TlsHttpParser.HostSpan span = TlsHttpParser.parseTlsSni(tlsGoogle);
            for (int seed = 1; seed <= 50; seed++) {
                Random rng = new Random(seed * 997L);
                List<byte[]> segs = DesyncTransformer.planTcpSegments(tlsGoogle, span, 5, 2, rng);
                check(segs.size() >= 5, "at least 5 segments");
                ByteArrayOutputStream joined = new ByteArrayOutputStream();
                for (byte[] seg : segs) {
                    check(seg.length > 0, "no empty TCP segments");
                    joined.write(seg, 0, seg.length);
                }
                check(Arrays.equals(tlsGoogle, joined.toByteArray()), "exact TCP segment concatenation");
            }
        });

        runTest("DesyncTransformer.transformHttpRequest: hostCase, domCase, and unixEol", () -> {
            byte[] http = ("GET / HTTP/1.1\r\nHost: www.youtube.com\r\nAccept: */*\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] mod = DesyncTransformer.transformHttpRequest(http, true, true, true);
            String s = new String(mod, StandardCharsets.US_ASCII);
            check(s.contains("hOsT: WwW.YoUtUbE.CoM\n"), "expected hOsT + alternating domcase + unix EOL, got: " + s);
            check(!s.contains("\r"), "no CR bytes remain with unixEol=true");
        });

        runTest("DesyncTransformer.buildUdpShuffleBurst: real_pos modes, decoys, and QUIC zero-padding", () -> {
            List<byte[]> pool = Arrays.asList(quicGoogle2, quic4pda, stun2);
            for (String mode : Arrays.asList("middle", "first", "last", "random")) {
                Random rng = new Random(42 + mode.hashCode());
                List<DesyncTransformer.UdpBurstItem> burst = DesyncTransformer.buildUdpShuffleBurst(
                        quicGoogle, pool, 6, mode, 16, 48, 1100, 1350, rng);
                check(burst.size() == 7, "6 fakes + 1 real = 7 items");

                int realIdx = -1;
                int realCount = 0;
                for (int i = 0; i < burst.size(); i++) {
                    DesyncTransformer.UdpBurstItem item = burst.get(i);
                    if (item.isReal) {
                        realIdx = i;
                        realCount++;
                        int padLen = item.data.length - quicGoogle.length;
                        check(padLen >= 16 && padLen <= 48, "QUIC padding within [16, 48], got " + padLen);
                        check(Arrays.equals(quicGoogle, Arrays.copyOf(item.data, quicGoogle.length)),
                                "real QUIC bytes preserved");
                        for (int j = quicGoogle.length; j < item.data.length; j++) {
                            check(item.data[j] == 0, "QUIC padding byte must be 0x00");
                        }
                    }
                }
                check(realCount == 1, "exactly 1 real packet in burst");
                if ("first".equals(mode)) check(realIdx == 0, "real_pos=first");
                if ("last".equals(mode)) check(realIdx == 6, "real_pos=last");
                if ("middle".equals(mode)) check(realIdx == 3, "real_pos=middle");
            }
        });

        runTest("DomainMatcher: loads real lists/*.txt with exact ^, subdomain, and exclude precedence", () -> {
            DomainMatcher m = new DomainMatcher();
            try (FileInputStream f1 = new FileInputStream(root.resolve("lists/list-general.txt").toFile());
                 FileInputStream f2 = new FileInputStream(root.resolve("lists/list-google.txt").toFile());
                 FileInputStream f3 = new FileInputStream(root.resolve("lists/list-exclude.txt").toFile())) {
                m.loadIncludeStream(f1);
                m.loadIncludeStream(f2);
                m.loadExcludeStream(f3);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            check(m.getIncludeRuleCount() >= 50, "loaded >= 50 include rules (got " + m.getIncludeRuleCount() + ")");
            check(m.shouldBypass("discord.com", true), "discord.com matched");
            check(m.shouldBypass("cdn.discord.com", true), "subdomain cdn.discord.com matched");
            check(m.shouldBypass("rr1---sn.googlevideo.com", true), "googlevideo.com subdomain matched");
            check(m.shouldBypass("dns.google", true), "exact ^dns.google matched");
            check(!m.shouldBypass("sub.dns.google", true), "exact ^dns.google does not match subdomain");
            check(!m.shouldBypass("unlisted.example.org", true), "unlisted domain skipped when filterByLists=true");
            check(m.shouldBypass("unlisted.example.org", false), "unlisted domain bypassed when filterByLists=false");

            m.addExcludeRules(Collections.singletonList("discord.com"));
            check(!m.shouldBypass("discord.com", true), "exclude takes precedence over include");
            check(!m.shouldBypass("cdn.discord.com", false), "exclude takes precedence even when filterByLists=false");
        });

        runTest("PacketCodec: IPv4/TCP & IPv4/UDP round-trip and RFC 1071 checksums", () -> {
            int srcIp = PacketCodec.parseIpv4Address("10.215.0.1");
            int dstIp = PacketCodec.parseIpv4Address("162.159.135.232");
            byte[] payload = "HELLO_ZAPRET_MOBILE".getBytes(StandardCharsets.US_ASCII);

            byte[] tcpPkt = PacketCodec.buildTcpIpv4(
                    srcIp, dstIp, 54321, 443, 123456789L, 987654321L,
                    PacketCodec.TCP_PSH | PacketCodec.TCP_ACK, 65535,
                    payload, 0, payload.length, 77);
            check(PacketCodec.ipv4HeaderChecksum(tcpPkt, 0, 20) == 0, "IPv4 header checksum verifies to 0");
            check(PacketCodec.transportChecksum(srcIp, dstIp, PacketCodec.PROTO_TCP, tcpPkt, 20, tcpPkt.length - 20) == 0,
                    "TCP pseudo-header checksum verifies to 0");

            PacketCodec.ParsedPacket parsedTcp = PacketCodec.parseIpv4(tcpPkt, tcpPkt.length);
            check(parsedTcp != null && parsedTcp.protocol == PacketCodec.PROTO_TCP, "TCP parsed");
            check(parsedTcp.srcIp == srcIp && parsedTcp.dstIp == dstIp, "IPs match");
            check(parsedTcp.srcPort == 54321 && parsedTcp.dstPort == 443, "ports match");
            check(parsedTcp.seqNum == 123456789L && parsedTcp.ackNum == 987654321L, "seq/ack match");
            check(Arrays.equals(payload, parsedTcp.extractPayload()), "TCP payload round-trips");

            byte[] udpPkt = PacketCodec.buildUdpIpv4(
                    dstIp, srcIp, 443, 54321, payload, 0, payload.length, 78);
            check(PacketCodec.ipv4HeaderChecksum(udpPkt, 0, 20) == 0, "UDP IPv4 checksum verifies to 0");
            check(PacketCodec.transportChecksum(dstIp, srcIp, PacketCodec.PROTO_UDP, udpPkt, 20, udpPkt.length - 20) == 0,
                    "UDP pseudo-header checksum verifies to 0");

            PacketCodec.ParsedPacket parsedUdp = PacketCodec.parseIpv4(udpPkt, udpPkt.length);
            check(parsedUdp != null && parsedUdp.protocol == PacketCodec.PROTO_UDP, "UDP parsed");
            check(Arrays.equals(payload, parsedUdp.extractPayload()), "UDP payload round-trips");
        });

        runTest("DpiStrategy & RuntimeState: presets and bounded log ring buffer", () -> {
            check(DpiStrategy.ALL.size() == 4, "4 mobile strategies defined");
            for (DpiStrategy s : DpiStrategy.ALL) {
                check(DpiStrategy.byId(s.id) == s, "byId resolves " + s.id);
                check(!s.udpBlobFiles.isEmpty(), "strategy has UDP decoy blobs");
            }
            RuntimeState st = RuntimeState.get();
            st.clearLogs();
            for (int i = 0; i < 300; i++) {
                st.log("entry-" + i);
            }
            check(st.snapshotLogs().size() == 250, "log buffer bounded at 250 lines");
            st.clearLogs();
        });

        System.out.println("\nSummary: " + passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
