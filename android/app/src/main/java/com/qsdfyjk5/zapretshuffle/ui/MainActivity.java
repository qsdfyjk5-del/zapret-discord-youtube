package com.qsdfyjk5.zapretshuffle.ui;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.qsdfyjk5.zapretshuffle.R;
import com.qsdfyjk5.zapretshuffle.engine.DomainMatcher;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.RuntimeState;
import com.qsdfyjk5.zapretshuffle.vpn.PrefsStore;
import com.qsdfyjk5.zapretshuffle.vpn.StrategyTester;
import com.qsdfyjk5.zapretshuffle.vpn.ZapretVpnService;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Main 4-tab Android GUI for Zapret Shuffle:
 *   1. Home (Hero power toggle, live metrics, strategy cards, quick settings)
 *   2. Strategy Tester (live TLS handshake benchmark with 1-tap recommendation)
 *   3. Lists & Split Tunneling (custom domains + installed app picker)
 *   4. Local Log Console & Autonomy Info
 */
public final class MainActivity extends Activity implements RuntimeState.Listener {

    private static final int REQ_VPN_PERMISSION = 1001;
    private static final int REQ_NOTIF_PERMISSION = 1002;

    private static final String[] PRIORITY_PACKAGES = {
            "com.discord",
            "com.google.android.youtube",
            "app.revanced.android.youtube",
            "org.telegram.messenger",
            "com.android.chrome",
            "org.mozilla.firefox",
            "tv.twitch.android.app"
    };

    private static final class AppEntry {
        final String packageName;
        final String label;
        final Drawable icon;
        final int priority;

        AppEntry(String packageName, String label, Drawable icon, int priority) {
            this.packageName = packageName;
            this.label = label;
            this.icon = icon;
            this.priority = priority;
        }
    }

    private PrefsStore prefs;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService bgExecutor = Executors.newFixedThreadPool(2);

    // Top bar & Tabs
    private TextView tvTopStatusPill;
    private View tabHome, tabTest, tabLists, tabLogs;
    private ImageView ivNavHome, ivNavTest, ivNavLists, ivNavLogs;
    private TextView tvNavHome, tvNavTest, tvNavLists, tvNavLogs;

    // Home views
    private LinearLayout cardHero;
    private FrameLayout btnPower;
    private TextView tvHeroTitle, tvHeroSubtitle, tvHeroMeta;
    private TextView tvStatTcp, tvStatUdp, tvStatDomains;
    private LinearLayout strategyListContainer;
    private Switch swDomainFilter, swUdpShuffle, swBootAutostart;
    private Spinner spDnsServer;

    // Tester views
    private Button btnTestCurrent, btnTestAll, btnApplyBest;
    private ProgressBar pbTestProgress;
    private TextView tvTestStatus, tvBestStrategyName;
    private LinearLayout cardBestStrategy, testResultsContainer;
    private volatile boolean testingInProgress = false;
    private DpiStrategy recommendedBest;

    // Lists & Apps views
    private Button btnSubDomains, btnSubApps;
    private LinearLayout panelDomains, panelApps;
    private TextView tvBuiltinListInfo, tvAppSelectedCount;
    private EditText etIncludeDomain, etExcludeDomain, etAppSearch;
    private LinearLayout userIncludeContainer, userExcludeContainer, appListContainer;
    private Spinner spAppMode;
    private final List<AppEntry> installedApps = new ArrayList<>();
    private boolean appsLoaded = false;

    // Logs views
    private ScrollView svLogs;
    private TextView tvLogConsole;

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            refreshStatusAndMetrics();
            uiHandler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        prefs = new PrefsStore(this);

        bindViews();
        setupNavigation();
        setupHomeTab();
        setupTesterTab();
        setupListsTab();
        setupLogsTab();

        selectTab(0);
        refreshDomainStats();
        refreshStatusAndMetrics();
        refreshLogsView();

        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF_PERMISSION);
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        RuntimeState.get().addListener(this);
        uiHandler.removeCallbacks(ticker);
        uiHandler.post(ticker);
        refreshStatusAndMetrics();
        refreshLogsView();
    }

    @Override
    protected void onPause() {
        RuntimeState.get().removeListener(this);
        uiHandler.removeCallbacks(ticker);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        bgExecutor.shutdownNow();
        super.onDestroy();
    }

    @Override
    public void onStateChanged() {
        uiHandler.post(() -> {
            refreshStatusAndMetrics();
            refreshLogsView();
        });
    }

    private void bindViews() {
        tvTopStatusPill = findViewById(R.id.tvTopStatusPill);

        tabHome = findViewById(R.id.tabHome);
        tabTest = findViewById(R.id.tabTest);
        tabLists = findViewById(R.id.tabLists);
        tabLogs = findViewById(R.id.tabLogs);

        ivNavHome = findViewById(R.id.ivNavHome);
        ivNavTest = findViewById(R.id.ivNavTest);
        ivNavLists = findViewById(R.id.ivNavLists);
        ivNavLogs = findViewById(R.id.ivNavLogs);

        tvNavHome = findViewById(R.id.tvNavHome);
        tvNavTest = findViewById(R.id.tvNavTest);
        tvNavLists = findViewById(R.id.tvNavLists);
        tvNavLogs = findViewById(R.id.tvNavLogs);

        cardHero = findViewById(R.id.cardHero);
        btnPower = findViewById(R.id.btnPower);
        tvHeroTitle = findViewById(R.id.tvHeroTitle);
        tvHeroSubtitle = findViewById(R.id.tvHeroSubtitle);
        tvHeroMeta = findViewById(R.id.tvHeroMeta);
        tvStatTcp = findViewById(R.id.tvStatTcp);
        tvStatUdp = findViewById(R.id.tvStatUdp);
        tvStatDomains = findViewById(R.id.tvStatDomains);
        strategyListContainer = findViewById(R.id.strategyListContainer);
        swDomainFilter = findViewById(R.id.swDomainFilter);
        swUdpShuffle = findViewById(R.id.swUdpShuffle);
        swBootAutostart = findViewById(R.id.swBootAutostart);
        spDnsServer = findViewById(R.id.spDnsServer);

        btnTestCurrent = findViewById(R.id.btnTestCurrent);
        btnTestAll = findViewById(R.id.btnTestAll);
        btnApplyBest = findViewById(R.id.btnApplyBest);
        pbTestProgress = findViewById(R.id.pbTestProgress);
        tvTestStatus = findViewById(R.id.tvTestStatus);
        tvBestStrategyName = findViewById(R.id.tvBestStrategyName);
        cardBestStrategy = findViewById(R.id.cardBestStrategy);
        testResultsContainer = findViewById(R.id.testResultsContainer);

        btnSubDomains = findViewById(R.id.btnSubDomains);
        btnSubApps = findViewById(R.id.btnSubApps);
        panelDomains = findViewById(R.id.panelDomains);
        panelApps = findViewById(R.id.panelApps);
        tvBuiltinListInfo = findViewById(R.id.tvBuiltinListInfo);
        tvAppSelectedCount = findViewById(R.id.tvAppSelectedCount);
        etIncludeDomain = findViewById(R.id.etIncludeDomain);
        etExcludeDomain = findViewById(R.id.etExcludeDomain);
        etAppSearch = findViewById(R.id.etAppSearch);
        userIncludeContainer = findViewById(R.id.userIncludeContainer);
        userExcludeContainer = findViewById(R.id.userExcludeContainer);
        appListContainer = findViewById(R.id.appListContainer);
        spAppMode = findViewById(R.id.spAppMode);

        svLogs = findViewById(R.id.svLogs);
        tvLogConsole = findViewById(R.id.tvLogConsole);
    }

    // ==================== NAVIGATION ====================

    private void setupNavigation() {
        findViewById(R.id.navHome).setOnClickListener(v -> selectTab(0));
        findViewById(R.id.navTest).setOnClickListener(v -> selectTab(1));
        findViewById(R.id.navLists).setOnClickListener(v -> selectTab(2));
        findViewById(R.id.navLogs).setOnClickListener(v -> selectTab(3));
    }

    private void selectTab(int index) {
        tabHome.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        tabTest.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        tabLists.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        tabLogs.setVisibility(index == 3 ? View.VISIBLE : View.GONE);

        int active = getColor(R.color.accent_cyan);
        int inactive = getColor(R.color.text_muted);

        styleNavItem(ivNavHome, tvNavHome, index == 0 ? active : inactive);
        styleNavItem(ivNavTest, tvNavTest, index == 1 ? active : inactive);
        styleNavItem(ivNavLists, tvNavLists, index == 2 ? active : inactive);
        styleNavItem(ivNavLogs, tvNavLogs, index == 3 ? active : inactive);

        if (index == 3) {
            refreshLogsView();
        }
    }

    private static void styleNavItem(ImageView icon, TextView label, int color) {
        icon.setColorFilter(color);
        label.setTextColor(color);
    }

    // ==================== TAB 1: HOME ====================

    private void setupHomeTab() {
        btnPower.setOnClickListener(v -> {
            v.animate().scaleX(0.92f).scaleY(0.92f).setDuration(90).withEndAction(() ->
                    v.animate().scaleX(1f).scaleY(1f).setDuration(120).start()).start();
            toggleVpn();
        });

        renderStrategyCards();

        swDomainFilter.setChecked(prefs.isDomainFilterEnabled());
        swDomainFilter.setOnCheckedChangeListener((btn, checked) -> {
            prefs.setDomainFilterEnabled(checked);
            restartIfRunning("Фильтр доменов: " + (checked ? "по спискам" : "все домены"));
        });

        swUdpShuffle.setChecked(prefs.isUdpShuffleEnabled());
        swUdpShuffle.setOnCheckedChangeListener((btn, checked) -> {
            prefs.setUdpShuffleEnabled(checked);
            restartIfRunning("UDP Shuffle: " + (checked ? "вкл" : "выкл"));
        });

        swBootAutostart.setChecked(prefs.isBootAutostartEnabled());
        swBootAutostart.setOnCheckedChangeListener((btn, checked) -> prefs.setBootAutostartEnabled(checked));

        ArrayAdapter<String> dnsAdapter = createDarkSpinnerAdapter(PrefsStore.DNS_LABELS);
        spDnsServer.setAdapter(dnsAdapter);
        int dnsIdx = Math.max(0, PrefsStore.DNS_OPTIONS.indexOf(prefs.getDnsServer()));
        spDnsServer.setSelection(dnsIdx, false);
        spDnsServer.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                String chosen = PrefsStore.DNS_OPTIONS.get(position);
                if (!chosen.equals(prefs.getDnsServer())) {
                    prefs.setDnsServer(chosen);
                    restartIfRunning("DNS изменён: " + PrefsStore.DNS_LABELS.get(position));
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
    }

    private void renderStrategyCards() {
        strategyListContainer.removeAllViews();
        String selectedId = prefs.getStrategyId();

        for (final DpiStrategy strategy : DpiStrategy.ALL) {
            boolean selected = strategy.id.equals(selectedId);

            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackgroundResource(selected ? R.drawable.bg_card_selected : R.drawable.bg_card);
            int pad = dp(14);
            card.setPadding(pad, pad, pad, pad);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(10);
            card.setLayoutParams(lp);

            // Header row: title + badge + active dot
            LinearLayout header = new LinearLayout(this);
            header.setOrientation(LinearLayout.HORIZONTAL);
            header.setGravity(Gravity.CENTER_VERTICAL);

            TextView tvTitle = new TextView(this);
            tvTitle.setText(strategy.title);
            tvTitle.setTextColor(getColor(R.color.text_primary));
            tvTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            tvTitle.setTypeface(null, Typeface.BOLD);
            LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            tvTitle.setLayoutParams(titleLp);
            header.addView(tvTitle);

            TextView tvBadge = new TextView(this);
            tvBadge.setText(selected ? "✓ " + strategy.badge : strategy.badge);
            tvBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            tvBadge.setTypeface(null, Typeface.BOLD);
            tvBadge.setTextColor(selected ? getColor(R.color.accent_cyan) : getColor(R.color.text_secondary));
            tvBadge.setBackgroundResource(R.drawable.bg_badge);
            tvBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
            header.addView(tvBadge);

            card.addView(header);

            TextView tvDesc = new TextView(this);
            tvDesc.setText(strategy.description);
            tvDesc.setTextColor(getColor(R.color.text_secondary));
            tvDesc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            LinearLayout.LayoutParams descLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            descLp.topMargin = dp(6);
            tvDesc.setLayoutParams(descLp);
            card.addView(tvDesc);

            TextView tvTags = new TextView(this);
            tvTags.setText(strategy.tags);
            tvTags.setTextColor(getColor(R.color.accent_cyan));
            tvTags.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            tvTags.setTypeface(Typeface.MONOSPACE);
            LinearLayout.LayoutParams tagLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            tagLp.topMargin = dp(8);
            tvTags.setLayoutParams(tagLp);
            card.addView(tvTags);

            card.setOnClickListener(v -> {
                if (!strategy.id.equals(prefs.getStrategyId())) {
                    prefs.setStrategyId(strategy.id);
                    RuntimeState.get().setActiveStrategyId(strategy.id);
                    renderStrategyCards();
                    refreshStatusAndMetrics();
                    restartIfRunning("Стратегия переключена на " + strategy.title);
                }
            });

            strategyListContainer.addView(card);
        }
    }

    private void toggleVpn() {
        if (RuntimeState.get().isRunning()) {
            ZapretVpnService.stopService(this);
            return;
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN_PERMISSION);
        } else {
            ZapretVpnService.startService(this);
        }
    }

    private void restartIfRunning(String toastMsg) {
        if (RuntimeState.get().isRunning()) {
            ZapretVpnService.startService(this);
            Toast.makeText(this, toastMsg, Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                ZapretVpnService.startService(this);
            } else {
                Toast.makeText(this, "Разрешение на локальный VPN отклонено", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void refreshStatusAndMetrics() {
        RuntimeState st = RuntimeState.get();
        boolean active = st.isRunning();
        DpiStrategy strategy = DpiStrategy.byId(prefs.getStrategyId());

        if (active) {
            tvTopStatusPill.setText("● Активен");
            tvTopStatusPill.setTextColor(getColor(R.color.accent_emerald));
            tvTopStatusPill.setBackgroundResource(R.drawable.bg_pill_on);

            cardHero.setBackgroundResource(R.drawable.bg_hero_on);
            btnPower.setBackgroundResource(R.drawable.bg_power_on);
            tvHeroTitle.setText(R.string.hero_title_on);
            tvHeroSubtitle.setText(R.string.hero_hint_on);
            tvHeroMeta.setText(strategy.title + " • " + formatUptime(st.getUptimeSeconds()));
            tvHeroMeta.setTextColor(getColor(R.color.accent_emerald));
        } else {
            tvTopStatusPill.setText("● Отключён");
            tvTopStatusPill.setTextColor(getColor(R.color.text_secondary));
            tvTopStatusPill.setBackgroundResource(R.drawable.bg_pill_off);

            cardHero.setBackgroundResource(R.drawable.bg_hero_off);
            btnPower.setBackgroundResource(R.drawable.bg_power_off);
            tvHeroTitle.setText(R.string.hero_title_off);
            tvHeroSubtitle.setText(R.string.hero_hint_off);
            tvHeroMeta.setText(strategy.title + " • готов к запуску");
            tvHeroMeta.setTextColor(getColor(R.color.accent_cyan));
        }

        tvStatTcp.setText(String.valueOf(st.getTcpDesyncCount()));
        tvStatUdp.setText(String.valueOf(st.getUdpBurstCount()));
        tvStatDomains.setText(String.valueOf(st.getDomainRuleCount()));
    }

    private static String formatUptime(long sec) {
        long h = sec / 3600;
        long m = (sec % 3600) / 60;
        long s = sec % 60;
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s);
    }

    // ==================== TAB 2: STRATEGY TESTER ====================

    private void setupTesterTab() {
        btnTestCurrent.setOnClickListener(v -> startStrategyTest(
                Collections.singletonList(DpiStrategy.byId(prefs.getStrategyId()))));
        btnTestAll.setOnClickListener(v -> startStrategyTest(DpiStrategy.ALL));

        btnApplyBest.setOnClickListener(v -> {
            if (recommendedBest != null) {
                prefs.setStrategyId(recommendedBest.id);
                RuntimeState.get().setActiveStrategyId(recommendedBest.id);
                renderStrategyCards();
                refreshStatusAndMetrics();
                if (RuntimeState.get().isRunning()) {
                    ZapretVpnService.startService(this);
                }
                Toast.makeText(this, "Применена стратегия: " + recommendedBest.title, Toast.LENGTH_SHORT).show();
                selectTab(0);
            }
        });
    }

    private void startStrategyTest(final List<DpiStrategy> strategies) {
        if (testingInProgress) return;
        testingInProgress = true;
        recommendedBest = null;

        btnTestCurrent.setEnabled(false);
        btnTestAll.setEnabled(false);
        cardBestStrategy.setVisibility(View.GONE);
        testResultsContainer.removeAllViews();
        pbTestProgress.setVisibility(View.VISIBLE);
        pbTestProgress.setProgress(0);
        tvTestStatus.setText("Загрузка целей из targets.txt…");

        bgExecutor.execute(() -> {
            List<StrategyTester.Target> targets = StrategyTester.loadTargets(this);
            StrategyTester.runBenchmark(strategies, targets, new StrategyTester.Callback() {
                @Override
                public void onProgress(int completed, int total, StrategyTester.ProbeResult latest) {
                    uiHandler.post(() -> {
                        int pct = (total > 0) ? (completed * 100 / total) : 100;
                        pbTestProgress.setProgress(pct);
                        tvTestStatus.setText(String.format(Locale.US,
                                "Проверка %s → %s (%d/%d): %s",
                                latest.strategyId, latest.target.name, completed, total, latest.detail));
                    });
                }

                @Override
                public void onCompleted(List<StrategyTester.StrategySummary> summaries, DpiStrategy best) {
                    uiHandler.post(() -> {
                        testingInProgress = false;
                        btnTestCurrent.setEnabled(true);
                        btnTestAll.setEnabled(true);
                        pbTestProgress.setProgress(100);
                        tvTestStatus.setText("Тестирование завершено");
                        recommendedBest = best;

                        if (best != null) {
                            tvBestStrategyName.setText(best.title);
                            cardBestStrategy.setVisibility(View.VISIBLE);
                        }
                        renderTestSummaries(summaries);
                    });
                }
            });
        });
    }

    private void renderTestSummaries(List<StrategyTester.StrategySummary> summaries) {
        testResultsContainer.removeAllViews();
        for (StrategyTester.StrategySummary summary : summaries) {
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackgroundResource(R.drawable.bg_card);
            int pad = dp(14);
            card.setPadding(pad, pad, pad, pad);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(10);
            card.setLayoutParams(lp);

            LinearLayout head = new LinearLayout(this);
            head.setOrientation(LinearLayout.HORIZONTAL);
            head.setGravity(Gravity.CENTER_VERTICAL);

            TextView tvName = new TextView(this);
            tvName.setText(summary.strategy.title);
            tvName.setTextColor(getColor(R.color.text_primary));
            tvName.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
            tvName.setTypeface(null, Typeface.BOLD);
            tvName.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            head.addView(tvName);

            TextView tvScore = new TextView(this);
            String scoreText = summary.passed + "/" + summary.total + " • "
                    + (summary.passed > 0 ? (summary.avgLatencyMs + " ms") : "—");
            tvScore.setText(scoreText);
            tvScore.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            tvScore.setTypeface(null, Typeface.BOLD);
            tvScore.setTextColor(summary.passed == summary.total
                    ? getColor(R.color.accent_emerald)
                    : (summary.passed > 0 ? getColor(R.color.accent_amber) : getColor(R.color.accent_red)));
            head.addView(tvScore);
            card.addView(head);

            for (StrategyTester.ProbeResult r : summary.results) {
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                rlp.topMargin = dp(6);
                row.setLayoutParams(rlp);

                TextView tvTarget = new TextView(this);
                tvTarget.setText(r.target.name + " (" + r.target.host + ")");
                tvTarget.setTextColor(getColor(R.color.text_secondary));
                tvTarget.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
                tvTarget.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                row.addView(tvTarget);

                TextView tvRes = new TextView(this);
                tvRes.setText(r.ok ? ("OK " + r.latencyMs + "ms") : "FAIL");
                tvRes.setTextColor(r.ok ? getColor(R.color.accent_emerald) : getColor(R.color.accent_red));
                tvRes.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
                tvRes.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                row.addView(tvRes);

                card.addView(row);
            }
            testResultsContainer.addView(card);
        }
    }

    // ==================== TAB 3: LISTS & APPS ====================

    private void setupListsTab() {
        btnSubDomains.setOnClickListener(v -> selectListsSubPanel(true));
        btnSubApps.setOnClickListener(v -> {
            selectListsSubPanel(false);
            if (!appsLoaded) loadInstalledAppsAsync();
        });

        findViewById(R.id.btnAddInclude).setOnClickListener(v -> {
            String dom = etIncludeDomain.getText().toString().trim();
            if (!dom.isEmpty()) {
                prefs.addUserIncludeDomain(dom);
                etIncludeDomain.setText("");
                refreshDomainStats();
                renderUserDomainLists();
                restartIfRunning("Добавлен домен: " + dom);
            }
        });

        findViewById(R.id.btnAddExclude).setOnClickListener(v -> {
            String dom = etExcludeDomain.getText().toString().trim();
            if (!dom.isEmpty()) {
                prefs.addUserExcludeDomain(dom);
                etExcludeDomain.setText("");
                refreshDomainStats();
                renderUserDomainLists();
                restartIfRunning("Добавлено исключение: " + dom);
            }
        });

        findViewById(R.id.btnResetDomains).setOnClickListener(v -> {
            prefs.resetUserDomains();
            refreshDomainStats();
            renderUserDomainLists();
            restartIfRunning("Пользовательские домены очищены");
        });

        renderUserDomainLists();

        final List<String> appModes = Arrays.asList(
                PrefsStore.APP_MODE_ALL, PrefsStore.APP_MODE_ALLOW, PrefsStore.APP_MODE_DISALLOW);
        final List<String> appModeLabels = Arrays.asList(
                "Все приложения (кроме Zapret)",
                "Только выбранные приложения",
                "Все приложения, кроме выбранных");
        spAppMode.setAdapter(createDarkSpinnerAdapter(appModeLabels));
        int modeIdx = Math.max(0, appModes.indexOf(prefs.getAppFilterMode()));
        spAppMode.setSelection(modeIdx, false);
        spAppMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                String chosen = appModes.get(position);
                if (!chosen.equals(prefs.getAppFilterMode())) {
                    prefs.setAppFilterMode(chosen);
                    restartIfRunning("Режим приложений обновлён");
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });

        etAppSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                renderInstalledApps(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });
    }

    private void selectListsSubPanel(boolean domains) {
        panelDomains.setVisibility(domains ? View.VISIBLE : View.GONE);
        panelApps.setVisibility(domains ? View.GONE : View.VISIBLE);

        btnSubDomains.setBackgroundResource(domains ? R.drawable.bg_button_primary : android.R.color.transparent);
        btnSubDomains.setTextColor(domains ? Color.parseColor("#04101A") : getColor(R.color.text_secondary));

        btnSubApps.setBackgroundResource(!domains ? R.drawable.bg_button_primary : android.R.color.transparent);
        btnSubApps.setTextColor(!domains ? Color.parseColor("#04101A") : getColor(R.color.text_secondary));
    }

    private void refreshDomainStats() {
        DomainMatcher matcher = prefs.buildDomainMatcher(this);
        RuntimeState.get().setDomainRuleCount(matcher.getIncludeRuleCount());
        tvBuiltinListInfo.setText(String.format(Locale.US,
                "Правил обхода: %d  •  Исключений: %d\n(list-general.txt + list-google.txt + list-exclude.txt + свои)",
                matcher.getIncludeRuleCount(), matcher.getExcludeRuleCount()));
    }

    private void renderUserDomainLists() {
        renderDomainChipList(userIncludeContainer, prefs.getUserIncludeDomains(), false);
        renderDomainChipList(userExcludeContainer, prefs.getUserExcludeDomains(), true);
    }

    private void renderDomainChipList(LinearLayout container, List<String> domains, boolean isExclude) {
        container.removeAllViews();
        if (domains.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("Список пуст");
            empty.setTextColor(getColor(R.color.text_muted));
            empty.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            container.addView(empty);
            return;
        }
        for (final String domain : domains) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setBackgroundResource(R.drawable.bg_input);
            row.setPadding(dp(12), dp(8), dp(8), dp(8));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(6);
            row.setLayoutParams(lp);

            TextView tvDom = new TextView(this);
            tvDom.setText(domain);
            tvDom.setTextColor(getColor(R.color.text_primary));
            tvDom.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            tvDom.setTypeface(Typeface.MONOSPACE);
            tvDom.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(tvDom);

            TextView btnDel = new TextView(this);
            btnDel.setText("✕");
            btnDel.setTextColor(getColor(R.color.accent_red));
            btnDel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            btnDel.setPadding(dp(10), dp(2), dp(10), dp(2));
            btnDel.setOnClickListener(v -> {
                if (isExclude) prefs.removeUserExcludeDomain(domain);
                else prefs.removeUserIncludeDomain(domain);
                refreshDomainStats();
                renderUserDomainLists();
                restartIfRunning("Удалён домен: " + domain);
            });
            row.addView(btnDel);

            container.addView(row);
        }
    }

    private void loadInstalledAppsAsync() {
        appsLoaded = true;
        appListContainer.removeAllViews();
        TextView loading = new TextView(this);
        loading.setText("Загрузка списка приложений…");
        loading.setTextColor(getColor(R.color.text_secondary));
        loading.setPadding(dp(8), dp(12), dp(8), dp(12));
        appListContainer.addView(loading);

        bgExecutor.execute(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            List<AppEntry> result = new ArrayList<>();
            String myPkg = getPackageName();
            for (ApplicationInfo ai : apps) {
                if (myPkg.equals(ai.packageName)) continue;
                // Show launchable apps & priority apps
                boolean launchable = (pm.getLaunchIntentForPackage(ai.packageName) != null);
                int prio = priorityRank(ai.packageName);
                if (!launchable && prio == 999) continue;
                String label = String.valueOf(pm.getApplicationLabel(ai));
                Drawable icon = pm.getApplicationIcon(ai);
                result.add(new AppEntry(ai.packageName, label, icon, prio));
            }
            Collections.sort(result, (a, b) -> {
                if (a.priority != b.priority) return Integer.compare(a.priority, b.priority);
                return a.label.compareToIgnoreCase(b.label);
            });
            uiHandler.post(() -> {
                installedApps.clear();
                installedApps.addAll(result);
                renderInstalledApps(etAppSearch.getText().toString());
            });
        });
    }

    private static int priorityRank(String pkg) {
        for (int i = 0; i < PRIORITY_PACKAGES.length; i++) {
            if (PRIORITY_PACKAGES[i].equals(pkg)) return i;
        }
        return 999;
    }

    private void renderInstalledApps(String query) {
        appListContainer.removeAllViews();
        String q = (query == null) ? "" : query.trim().toLowerCase(Locale.US);
        final Set<String> selected = prefs.getSelectedAppPackages();
        tvAppSelectedCount.setText("Выбрано приложений: " + selected.size());

        int shown = 0;
        for (final AppEntry app : installedApps) {
            if (!q.isEmpty()
                    && !app.label.toLowerCase(Locale.US).contains(q)
                    && !app.packageName.toLowerCase(Locale.US).contains(q)) {
                continue;
            }
            shown++;

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setBackgroundResource(R.drawable.bg_card);
            row.setPadding(dp(12), dp(10), dp(12), dp(10));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(8);
            row.setLayoutParams(lp);

            ImageView iv = new ImageView(this);
            iv.setImageDrawable(app.icon);
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(34), dp(34));
            ilp.rightMargin = dp(12);
            iv.setLayoutParams(ilp);
            row.addView(iv);

            LinearLayout info = new LinearLayout(this);
            info.setOrientation(LinearLayout.VERTICAL);
            info.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView tvLabel = new TextView(this);
            tvLabel.setText(app.label);
            tvLabel.setTextColor(getColor(R.color.text_primary));
            tvLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            tvLabel.setTypeface(null, Typeface.BOLD);
            info.addView(tvLabel);

            TextView tvPkg = new TextView(this);
            tvPkg.setText(app.packageName);
            tvPkg.setTextColor(getColor(R.color.text_muted));
            tvPkg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            info.addView(tvPkg);
            row.addView(info);

            final CheckBox cb = new CheckBox(this);
            cb.setChecked(selected.contains(app.packageName));
            cb.setOnCheckedChangeListener((buttonView, isChecked) -> {
                Set<String> updated = prefs.getSelectedAppPackages();
                if (isChecked) updated.add(app.packageName);
                else updated.remove(app.packageName);
                prefs.setSelectedAppPackages(updated);
                tvAppSelectedCount.setText("Выбрано приложений: " + updated.size());
            });
            row.addView(cb);
            row.setOnClickListener(v -> cb.setChecked(!cb.isChecked()));

            appListContainer.addView(row);
        }

        if (shown == 0) {
            TextView empty = new TextView(this);
            empty.setText("Приложения не найдены");
            empty.setTextColor(getColor(R.color.text_muted));
            empty.setPadding(dp(8), dp(12), dp(8), dp(12));
            appListContainer.addView(empty);
        }
    }

    // ==================== TAB 4: LOGS ====================

    private void setupLogsTab() {
        findViewById(R.id.btnClearLogs).setOnClickListener(v -> RuntimeState.get().clearLogs());
        findViewById(R.id.btnCopyLogs).setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Zapret Logs", tvLogConsole.getText()));
                Toast.makeText(this, "Логи скопированы", Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void refreshLogsView() {
        List<String> lines = RuntimeState.get().snapshotLogs();
        if (lines.isEmpty()) {
            tvLogConsole.setText("Журнал пуст. Нажмите кнопку питания на главной вкладке для запуска.");
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(lines.get(i));
        }
        tvLogConsole.setText(sb.toString());
        svLogs.post(() -> svLogs.fullScroll(View.FOCUS_DOWN));
    }

    // ==================== HELPERS ====================

    private ArrayAdapter<String> createDarkSpinnerAdapter(List<String> items) {
        return new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(getColor(R.color.text_primary));
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
                return tv;
            }

            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                tv.setBackgroundColor(getColor(R.color.bg_card));
                tv.setTextColor(getColor(R.color.text_primary));
                tv.setPadding(dp(14), dp(12), dp(14), dp(12));
                return tv;
            }
        };
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }
}
