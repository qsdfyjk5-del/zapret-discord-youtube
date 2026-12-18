package com.qsdfyjk5.zapretshuffle.engine;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.TreeSet;

/**
 * Core packet fragmentation, TLS record splitting, HTTP header desync,
 * and UDP decoy burst shuffling engine.
 *
 * Guarantees lossless payload reconstruction for every TCP/TLS transformation.
 */
public final class DesyncTransformer {

    public static final class UdpBurstItem {
        public final byte[] data;
        public final boolean isReal;

        public UdpBurstItem(byte[] data, boolean isReal) {
            this.data = data;
            this.isReal = isReal;
        }
    }

    private DesyncTransformer() {}

    /**
     * Splits a single TLS Handshake record (ClientHello) into multiple valid TLS records,
     * placing randomized cut points inside the SNI hostname so DPI sees fragmented records
     * while the destination TLS server reassembles the exact handshake stream.
     */
    public static byte[] splitTlsRecords(
            byte[] clientHello,
            TlsHttpParser.HostSpan span,
            int targetSlices,
            int jitter,
            Random rng) {
        if (!TlsHttpParser.isTlsClientHello(clientHello) || targetSlices < 2) {
            return clientHello;
        }

        byte contentType = clientHello[0]; // 0x16
        byte verMajor = clientHello[1];    // 0x03
        byte verMinor = clientHello[2];    // 0x01..0x03
        int recordLen = ((clientHello[3] & 0xFF) << 8) | (clientHello[4] & 0xFF);
        int payloadStart = 5;
        int payloadEnd = payloadStart + recordLen;
        if (recordLen < 4 || payloadEnd > clientHello.length) {
            return clientHello;
        }

        // Inner payload coordinates: [0 .. recordLen]
        TreeSet<Integer> cuts = new TreeSet<>();
        if (span != null && span.hostStart >= payloadStart && span.hostEnd <= payloadEnd) {
            int relHostStart = span.hostStart - payloadStart;
            int relHostEnd = span.hostEnd - payloadStart;
            int relSld = span.sldStart - payloadStart;
            int relMid = span.midSld - payloadStart;

            addJitteredCut(cuts, relMid, jitter, recordLen, rng);
            if (targetSlices >= 3) {
                addJitteredCut(cuts, Math.max(1, relSld + 1), jitter, recordLen, rng);
            }
            if (targetSlices >= 4 && relHostEnd - relHostStart >= 4) {
                addJitteredCut(cuts, Math.max(1, relHostEnd - 2), jitter, recordLen, rng);
            }
            if (targetSlices >= 5 && relHostStart > 2) {
                addJitteredCut(cuts, Math.min(2, relHostStart - 1), jitter, recordLen, rng);
            }
        }

        fillExtraCuts(cuts, recordLen, targetSlices - 1, rng);
        if (cuts.isEmpty()) {
            return clientHello;
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(clientHello.length + cuts.size() * 5);
        int prev = 0;
        List<Integer> sorted = new ArrayList<>(cuts);
        sorted.add(recordLen);

        for (int cut : sorted) {
            int len = cut - prev;
            if (len <= 0) continue;
            out.write(contentType);
            out.write(verMajor);
            out.write(verMinor);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
            out.write(clientHello, payloadStart + prev, len);
            prev = cut;
        }

        // Append any trailing bytes after the first TLS record untouched
        if (payloadEnd < clientHello.length) {
            out.write(clientHello, payloadEnd, clientHello.length - payloadEnd);
        }
        return out.toByteArray();
    }

    /**
     * Slices a TCP application payload into N segments with randomized split offsets
     * (jitter + widest-gap auto-chunking). Concatenating returned segments yields
     * the exact byte-for-byte input payload.
     */
    public static List<byte[]> planTcpSegments(
            byte[] data,
            TlsHttpParser.HostSpan span,
            int targetChunks,
            int jitter,
            Random rng) {
        if (data == null || data.length < 2 || targetChunks < 2) {
            return Collections.singletonList(data == null ? new byte[0] : data);
        }

        TreeSet<Integer> cuts = new TreeSet<>();
        // Always include an early 1..2 byte split to break naive fixed-header parsers
        addJitteredCut(cuts, 1, Math.min(jitter, 1), data.length, rng);

        if (span != null && span.hostStart > 0 && span.hostEnd <= data.length) {
            addJitteredCut(cuts, span.midSld, jitter, data.length, rng);
            if (targetChunks >= 4) {
                addJitteredCut(cuts, span.sldStart + 1, jitter, data.length, rng);
            }
            if (targetChunks >= 5 && span.hostEnd - span.hostStart >= 3) {
                addJitteredCut(cuts, span.hostEnd - 2, jitter, data.length, rng);
            }
        }

        fillExtraCuts(cuts, data.length, Math.min(targetChunks - 1, data.length - 1), rng);
        if (cuts.isEmpty()) {
            return Collections.singletonList(data);
        }

        List<byte[]> segments = new ArrayList<>(cuts.size() + 1);
        int prev = 0;
        for (int cut : cuts) {
            segments.add(Arrays.copyOfRange(data, prev, cut));
            prev = cut;
        }
        if (prev < data.length) {
            segments.add(Arrays.copyOfRange(data, prev, data.length));
        }
        return segments;
    }

    /**
     * Applies HTTP header desynchronization (Host header case, domain alternating case,
     * and optional UNIX EOL normalization) while keeping the request HTTP/1.1 valid.
     */
    public static byte[] transformHttpRequest(
            byte[] httpReq,
            boolean hostCase,
            boolean domCase,
            boolean unixEol) {
        if (!TlsHttpParser.isHttpRequest(httpReq)) {
            return httpReq;
        }

        byte[] copy = Arrays.copyOf(httpReq, httpReq.length);
        TlsHttpParser.HttpHeaderInfo info = TlsHttpParser.parseHttpHost(copy);
        if (info != null) {
            if (hostCase && info.headerNameEnd - info.headerNameStart == 4) {
                // "Host" -> "hOsT"
                byte[] spell = {'h', 'O', 's', 'T'};
                System.arraycopy(spell, 0, copy, info.headerNameStart, 4);
            }
            if (domCase) {
                for (int i = info.hostSpan.hostStart; i < info.hostSpan.hostEnd; i++) {
                    int b = copy[i] & 0xFF;
                    int idx = i - info.hostSpan.hostStart;
                    if (b >= 'a' && b <= 'z' && (idx % 2 == 0)) {
                        copy[i] = (byte) (b - 32);
                    } else if (b >= 'A' && b <= 'Z' && (idx % 2 == 1)) {
                        copy[i] = (byte) (b + 32);
                    }
                }
            }
        }

        if (unixEol) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(copy.length);
            for (int i = 0; i < copy.length; i++) {
                if (copy[i] == '\r' && i + 1 < copy.length && copy[i + 1] == '\n') {
                    continue;
                }
                out.write(copy[i]);
            }
            return out.toByteArray();
        }
        return copy;
    }

    /**
     * Builds a shuffled UDP decoy burst interleaving heterogeneous decoy blobs
     * with the real UDP datagram (and optional RFC-9000 zero padding for QUIC).
     */
    public static List<UdpBurstItem> buildUdpShuffleBurst(
            byte[] realPacket,
            List<byte[]> decoyPool,
            int fakeCount,
            String realPos,
            int padMin,
            int padMax,
            int minPadTargetLen,
            int maxPadTargetLen,
            Random rng) {
        byte[] finalReal = realPacket;
        int effectivePadMax = Math.max(padMin, padMax);
        if (effectivePadMax > 0
                && realPacket.length >= minPadTargetLen
                && realPacket.length <= maxPadTargetLen) {
            int padLen = (padMin == effectivePadMax)
                    ? padMin
                    : (padMin + rng.nextInt(effectivePadMax - padMin + 1));
            if (padLen > 0) {
                // Trailing 0x00 bytes are valid QUIC PADDING frames (RFC 9000 Section 19.1)
                finalReal = Arrays.copyOf(realPacket, realPacket.length + padLen);
            }
        }

        List<UdpBurstItem> schedule = new ArrayList<>(Math.max(1, fakeCount + 1));
        if (decoyPool != null && !decoyPool.isEmpty() && fakeCount > 0) {
            List<byte[]> shuffledPool = new ArrayList<>(decoyPool);
            Collections.shuffle(shuffledPool, rng);
            for (int i = 0; i < fakeCount; i++) {
                byte[] decoy = shuffledPool.get(i % shuffledPool.size());
                schedule.add(new UdpBurstItem(decoy, false));
            }
            Collections.shuffle(schedule, rng);
        }

        String pos = (realPos == null) ? "middle" : realPos;
        int insertAt;
        if ("first".equals(pos)) {
            insertAt = 0;
        } else if ("last".equals(pos)) {
            insertAt = schedule.size();
        } else if ("random".equals(pos)) {
            insertAt = rng.nextInt(schedule.size() + 1);
        } else {
            // default "middle"
            insertAt = schedule.size() / 2;
        }
        schedule.add(insertAt, new UdpBurstItem(finalReal, true));
        return schedule;
    }

    private static void addJitteredCut(TreeSet<Integer> cuts, int basePos, int jitter, int maxLen, Random rng) {
        int delta = (jitter > 0) ? (rng.nextInt(jitter * 2 + 1) - jitter) : 0;
        int cut = basePos + delta;
        if (cut < 1) cut = 1;
        if (cut >= maxLen) cut = maxLen - 1;
        if (cut >= 1 && cut < maxLen) {
            cuts.add(cut);
        }
    }

    private static void fillExtraCuts(TreeSet<Integer> cuts, int totalLen, int targetCutCount, Random rng) {
        int maxPossible = Math.min(targetCutCount, totalLen - 1);
        while (cuts.size() < maxPossible) {
            int bestStart = 0;
            int bestEnd = totalLen;
            int bestGap = 0;
            int prev = 0;
            for (int c : cuts) {
                int gap = c - prev;
                if (gap > bestGap) {
                    bestGap = gap;
                    bestStart = prev;
                    bestEnd = c;
                }
                prev = c;
            }
            int tailGap = totalLen - prev;
            if (tailGap > bestGap) {
                bestGap = tailGap;
                bestStart = prev;
                bestEnd = totalLen;
            }
            if (bestGap < 2) break;

            int lo = bestStart + 1;
            int hi = bestEnd - 1;
            if (bestGap >= 6) {
                int margin = bestGap / 5;
                if (lo + margin <= hi - margin) {
                    lo += margin;
                    hi -= margin;
                }
            }
            int cut = (lo == hi) ? lo : (lo + rng.nextInt(hi - lo + 1));
            cuts.add(cut);
        }
    }
}
