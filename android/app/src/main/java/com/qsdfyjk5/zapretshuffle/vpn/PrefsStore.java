package com.qsdfyjk5.zapretshuffle.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;

import com.qsdfyjk5.zapretshuffle.engine.DomainMatcher;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Local SharedPreferences storage and asset loader (zero cloud sync / telemetry).
 */
public final class PrefsStore {

    private static final String PREFS_NAME = "zapret_shuffle_prefs";

    private static final String KEY_STRATEGY = "strategy_id";
    private static final String KEY_DOMAIN_FILTER = "domain_filter";
    private static final String KEY_UDP_SHUFFLE = "udp_shuffle";
    private static final String KEY_BOOT_AUTOSTART = "boot_autostart";
    private static final String KEY_DNS_SERVER = "dns_server";
    private static final String KEY_USER_INCLUDE = "user_include_domains";
    private static final String KEY_USER_EXCLUDE = "user_exclude_domains";
    private static final String KEY_APP_MODE = "app_filter_mode";
    private static final String KEY_APP_PACKAGES = "app_filter_packages";

    public static final String APP_MODE_ALL = "ALL";
    public static final String APP_MODE_ALLOW = "ALLOW";
    public static final String APP_MODE_DISALLOW = "DISALLOW";

    public static final String DNS_SYSTEM = "";
    public static final List<String> DNS_OPTIONS = Collections.unmodifiableList(Arrays.asList(
            DNS_SYSTEM, "8.8.8.8", "1.1.1.1", "9.9.9.9"
    ));
    public static final List<String> DNS_LABELS = Collections.unmodifiableList(Arrays.asList(
            "Системный DNS",
            "Google DNS (8.8.8.8)",
            "Cloudflare DNS (1.1.1.1)",
            "Quad9 DNS (9.9.9.9)"
    ));

    private final SharedPreferences prefs;

    public PrefsStore(Context ctx) {
        this.prefs = ctx.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public String getStrategyId() {
        return prefs.getString(KEY_STRATEGY, DpiStrategy.SHUFFLE_MOBILE.id);
    }

    public void setStrategyId(String id) {
        prefs.edit().putString(KEY_STRATEGY, id).apply();
    }

    public boolean isDomainFilterEnabled() {
        return prefs.getBoolean(KEY_DOMAIN_FILTER, true);
    }

    public void setDomainFilterEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_DOMAIN_FILTER, enabled).apply();
    }

    public boolean isUdpShuffleEnabled() {
        return prefs.getBoolean(KEY_UDP_SHUFFLE, true);
    }

    public void setUdpShuffleEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_UDP_SHUFFLE, enabled).apply();
    }

    public boolean isBootAutostartEnabled() {
        return prefs.getBoolean(KEY_BOOT_AUTOSTART, false);
    }

    public void setBootAutostartEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_BOOT_AUTOSTART, enabled).apply();
    }

    public String getDnsServer() {
        return prefs.getString(KEY_DNS_SERVER, "8.8.8.8");
    }

    public void setDnsServer(String dns) {
        prefs.edit().putString(KEY_DNS_SERVER, dns == null ? "" : dns).apply();
    }

    public List<String> getUserIncludeDomains() {
        return getSortedList(KEY_USER_INCLUDE);
    }

    public void addUserIncludeDomain(String domain) {
        modifyStringSet(KEY_USER_INCLUDE, domain, true);
    }

    public void removeUserIncludeDomain(String domain) {
        modifyStringSet(KEY_USER_INCLUDE, domain, false);
    }

    public List<String> getUserExcludeDomains() {
        return getSortedList(KEY_USER_EXCLUDE);
    }

    public void addUserExcludeDomain(String domain) {
        modifyStringSet(KEY_USER_EXCLUDE, domain, true);
    }

    public void removeUserExcludeDomain(String domain) {
        modifyStringSet(KEY_USER_EXCLUDE, domain, false);
    }

    public void resetUserDomains() {
        prefs.edit()
                .remove(KEY_USER_INCLUDE)
                .remove(KEY_USER_EXCLUDE)
                .apply();
    }

    public String getAppFilterMode() {
        return prefs.getString(KEY_APP_MODE, APP_MODE_ALL);
    }

    public void setAppFilterMode(String mode) {
        prefs.edit().putString(KEY_APP_MODE, mode).apply();
    }

    public Set<String> getSelectedAppPackages() {
        Set<String> stored = prefs.getStringSet(KEY_APP_PACKAGES, Collections.<String>emptySet());
        return new LinkedHashSet<>(stored);
    }

    public void setSelectedAppPackages(Set<String> pkgs) {
        prefs.edit().putStringSet(KEY_APP_PACKAGES, new LinkedHashSet<>(pkgs)).apply();
    }

    private List<String> getSortedList(String key) {
        Set<String> set = prefs.getStringSet(key, Collections.<String>emptySet());
        List<String> list = new ArrayList<>(set);
        Collections.sort(list);
        return list;
    }

    private void modifyStringSet(String key, String raw, boolean add) {
        if (raw == null) return;
        String clean = raw.trim().toLowerCase(java.util.Locale.US);
        if (clean.isEmpty()) return;
        Set<String> copy = new LinkedHashSet<>(prefs.getStringSet(key, Collections.<String>emptySet()));
        if (add) copy.add(clean);
        else copy.remove(clean);
        prefs.edit().putStringSet(key, copy).apply();
    }

    public DomainMatcher buildDomainMatcher(Context ctx) {
        DomainMatcher matcher = new DomainMatcher();
        AssetManager am = ctx.getAssets();
        try (InputStream in = am.open("lists/list-general.txt")) {
            matcher.loadIncludeStream(in);
        } catch (IOException ignored) {}
        try (InputStream in = am.open("lists/list-google.txt")) {
            matcher.loadIncludeStream(in);
        } catch (IOException ignored) {}
        try (InputStream in = am.open("lists/list-exclude.txt")) {
            matcher.loadExcludeStream(in);
        } catch (IOException ignored) {}

        matcher.addIncludeRules(getUserIncludeDomains());
        matcher.addExcludeRules(getUserExcludeDomains());
        return matcher;
    }

    public static List<byte[]> loadStrategyBlobs(Context ctx, DpiStrategy strategy) {
        List<byte[]> blobs = new ArrayList<>();
        AssetManager am = ctx.getAssets();
        for (String name : strategy.udpBlobFiles) {
            try (InputStream in = am.open("blobs/" + name)) {
                byte[] data = readAllBytes(in);
                if (data.length > 0) {
                    blobs.add(data);
                }
            } catch (IOException ignored) {}
        }
        return blobs;
    }

    public static byte[] readAllBytes(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
