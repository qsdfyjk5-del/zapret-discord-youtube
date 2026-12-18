package com.qsdfyjk5.zapretshuffle.engine;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Matches domains against repository hostlists (list-general.txt, list-google.txt,
 * list-exclude.txt) plus user include/exclude overrides.
 * Supports exact-only rules prefixed with '^' and subdomain suffix matching.
 */
public final class DomainMatcher {

    private final Set<String> includeExact = new HashSet<>();
    private final Set<String> includeSuffix = new HashSet<>();
    private final Set<String> excludeExact = new HashSet<>();
    private final Set<String> excludeSuffix = new HashSet<>();

    public void loadIncludeStream(InputStream in) throws IOException {
        loadStream(in, false);
    }

    public void loadExcludeStream(InputStream in) throws IOException {
        loadStream(in, true);
    }

    public void addIncludeRules(Collection<String> rules) {
        if (rules == null) return;
        for (String r : rules) addRule(r, false);
    }

    public void addExcludeRules(Collection<String> rules) {
        if (rules == null) return;
        for (String r : rules) addRule(r, true);
    }

    private void loadStream(InputStream in, boolean isExclude) throws IOException {
        if (in == null) return;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                addRule(line, isExclude);
            }
        }
    }

    public void addRule(String rawLine, boolean isExclude) {
        if (rawLine == null) return;
        String line = rawLine.trim().toLowerCase(Locale.US);
        if (line.isEmpty() || line.startsWith("#")) return;
        // Strip inline comments
        int hash = line.indexOf('#');
        if (hash >= 0) {
            line = line.substring(0, hash).trim();
            if (line.isEmpty()) return;
        }
        boolean exact = false;
        if (line.startsWith("^")) {
            exact = true;
            line = line.substring(1).trim();
        }
        while (line.startsWith(".")) {
            line = line.substring(1);
        }
        if (line.isEmpty()) return;

        if (isExclude) {
            if (exact) excludeExact.add(line);
            else excludeSuffix.add(line);
        } else {
            if (exact) includeExact.add(line);
            else includeSuffix.add(line);
        }
    }

    public int getIncludeRuleCount() {
        return includeExact.size() + includeSuffix.size();
    }

    public int getExcludeRuleCount() {
        return excludeExact.size() + excludeSuffix.size();
    }

    public boolean isExcluded(String host) {
        if (host == null || host.isEmpty()) return false;
        String h = normalizeHost(host);
        return matchesSet(h, excludeExact, excludeSuffix);
    }

    /**
     * Returns true if DPI bypass should be applied to the given host.
     * Exclusions always take precedence. When filterByLists is false,
     * all non-excluded domains are matched.
     */
    public boolean shouldBypass(String host, boolean filterByLists) {
        if (host == null || host.isEmpty()) {
            return !filterByLists;
        }
        String h = normalizeHost(host);
        if (matchesSet(h, excludeExact, excludeSuffix)) {
            return false;
        }
        if (!filterByLists) {
            return true;
        }
        return matchesSet(h, includeExact, includeSuffix);
    }

    private static String normalizeHost(String host) {
        String h = host.trim().toLowerCase(Locale.US);
        if (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        return h;
    }

    private static boolean matchesSet(String host, Set<String> exact, Set<String> suffix) {
        if (exact.contains(host) || suffix.contains(host)) {
            return true;
        }
        int dot = host.indexOf('.');
        while (dot >= 0 && dot + 1 < host.length()) {
            String parent = host.substring(dot + 1);
            if (suffix.contains(parent)) {
                return true;
            }
            dot = host.indexOf('.', dot + 1);
        }
        return false;
    }
}
