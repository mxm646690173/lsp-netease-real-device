package com.example.lspreadevice;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.util.HashSet;
import java.util.Set;

/**
 * 模拟器端日志查看器 + 当前参数核对面板。
 * 关键修复：日志累积保存，不因单次读到空而清空（模块日志只在启动瞬间产生）。
 */
public class LogViewerActivity extends Activity {

    private static final String PROFILE_PATH = "/data/local/tmp/lsp_device_profile.json";
    private static final String CACHE_FILE = "/data/local/tmp/lsp_log_cache.txt";
    private static final String ANTI_EMU_DISABLED_FLAG = "/data/local/tmp/lsp_anti_emulator.disabled";

    private TextView profileText;
    private TextView logText;
    private ScrollView logScroll;
    private boolean autoRefresh = true;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Set<String> seenLines = new HashSet<>();
    private final StringBuilder logBuilder = new StringBuilder();

    private final Runnable refreshRunnable = new Runnable() {
        @Override public void run() {
            if (autoRefresh) { refreshLogs(); refreshProfile(); }
            handler.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        PropRestore.restore();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(14, 14, 14, 14);

        TextView title = new TextView(this);
        title.setText("LSP-RealDevice 日志与参数核对");
        title.setTextSize(18);
        root.addView(title);

        TextView profileTitle = new TextView(this);
        profileTitle.setText("当前设备参数 (来自 " + PROFILE_PATH + ")");
        profileTitle.setTextSize(14);
        profileTitle.setPadding(0, 8, 0, 4);
        root.addView(profileTitle);

        profileText = new TextView(this);
        profileText.setTextSize(11);
        profileText.setTextIsSelectable(true);
        ScrollView profileScroll = new ScrollView(this);
        profileScroll.addView(profileText, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        profileScroll.setBackgroundColor(0xFFF5F5F5);
        root.addView(profileScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button btnProfile = new Button(this);
        btnProfile.setText("刷新参数");
        btnProfile.setOnClickListener(v -> refreshProfile());
        btnRow.addView(btnProfile);
        Button btnRefresh = new Button(this);
        btnRefresh.setText("刷新日志");
        btnRefresh.setOnClickListener(v -> refreshLogs());
        btnRow.addView(btnRefresh);
        Button btnClear = new Button(this);
        btnClear.setText("清空日志");
        btnClear.setOnClickListener(v -> {
            logBuilder.setLength(0);
            seenLines.clear();
            deleteCacheFile();
            logText.setText("");
        });
        btnRow.addView(btnClear);
        CheckBox cbAuto = new CheckBox(this);
        cbAuto.setText("自动刷新(3s)");
        cbAuto.setChecked(true);
        cbAuto.setOnCheckedChangeListener((b, c) -> autoRefresh = c);
        btnRow.addView(cbAuto);
        root.addView(btnRow);

        Button btnAntiEmu = new Button(this);
        root.addView(btnAntiEmu);
        refreshAntiEmuButton(btnAntiEmu);
        btnAntiEmu.setOnClickListener(v -> {
            // app uid cannot write /data/local/tmp (drwxrwx--x shell:shell);
            // use root su to toggle the flag. Fallback to direct write for rooted-in-app builds.
            boolean done = false;
            try {
                String cmd = (new File(ANTI_EMU_DISABLED_FLAG).exists()
                    ? "rm -f " : "touch ") + ANTI_EMU_DISABLED_FLAG;
                Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/sh","-c","su -c \"" + cmd + "\""});
                int rc = p.waitFor();
                done = (rc == 0);
            } catch (Throwable ignore) {}
            if (!done) {
                try {
                    File flag = new File(ANTI_EMU_DISABLED_FLAG);
                    if (flag.exists()) flag.delete(); else flag.createNewFile();
                } catch (Throwable ignore) {}
            }
            // flag 切换后尝试即时同步 native property 与恢复脚本；app 进程 su 可能失败，
            // 仅记录 rc，不阻断按钮状态；Zygisk 与 Python 侧仍会兜底。
            try {
                String value = new File(ANTI_EMU_DISABLED_FLAG).exists() ? "generic" : "phone";
                String syncCmd = "su -c \"resetprop ro.build.characteristics " + value + " && sed -i 's/^resetprop ro.build.characteristics .*/resetprop ro.build.characteristics " + value + "/' /data/local/tmp/lsp_restore_props.sh\"";
                Process sp = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", syncCmd});
                int src = sp.waitFor();
                de.robv.android.xposed.XposedBridge.log("[LSP-RealDevice] GUI characteristics sync value=" + value + " rc=" + src);
            } catch (Throwable t) {
                de.robv.android.xposed.XposedBridge.log("[LSP-RealDevice] GUI characteristics sync failed: " + t.getMessage());
            }
            refreshAntiEmuButton(btnAntiEmu);
        });

        TextView logTitle = new TextView(this);
        logTitle.setText("实时日志 (累积保存):");
        logTitle.setTextSize(14);
        logTitle.setPadding(0, 8, 0, 4);
        root.addView(logTitle);

        logText = new TextView(this);
        logText.setTextSize(11);
        logText.setTextIsSelectable(true);
        logScroll = new ScrollView(this);
        logScroll.addView(logText, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(logScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
        loadCachedLogs();
        refreshProfile();
        refreshLogs();
        handler.post(refreshRunnable);
    }

    @Override protected void onDestroy() {
        autoRefresh = false;
        handler.removeCallbacks(refreshRunnable);
        super.onDestroy();
    }

    /** 每台设备独立开关：disabled标志不存在=开启，存在=关闭 */
    private boolean isAntiEmuEnabled() {
        return !new File(ANTI_EMU_DISABLED_FLAG).exists();
    }

    private void refreshAntiEmuButton(Button btn) {
        boolean on = isAntiEmuEnabled();
        btn.setText("屏蔽本地模拟器识别: " + (on ? "开启(识别为真机)" : "关闭(恢复默认)"));
        btn.setBackgroundColor(on ? 0xFF4CAF50 : 0xFF9E9E9E);
    }

    private void loadCachedLogs() {
        try {
            File f = new File(CACHE_FILE);
            if (!f.exists()) return;
            BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) {
                if (seenLines.add(line)) logBuilder.append(line).append('\n');
            }
            br.close();
            logText.setText(logBuilder.toString());
        } catch (Exception ignore) {}
    }

    private void saveCachedLogs() {
        try {
            java.io.FileWriter fw = new java.io.FileWriter(CACHE_FILE, false);
            fw.write(logBuilder.toString());
            fw.close();
        } catch (Exception ignore) {}
    }

    private void deleteCacheFile() {
        try { new File(CACHE_FILE).delete(); } catch (Exception ignore) {}
    }

    private void refreshProfile() {
        new Thread(() -> {
            final String result = readProfile();
            handler.post(() -> profileText.setText(result));
        }).start();
    }

    private String readProfile() {
        StringBuilder sb = new StringBuilder();
        sb.append("路径: ").append(PROFILE_PATH).append('\n');
        File f = new File(PROFILE_PATH);
        if (!f.exists()) {
            sb.append("状态: 文件不存在！请先在 GUI 推送参数。\n");
            return sb.toString();
        }
        sb.append("状态: 存在 (").append(f.length()).append(" 字节)\n");
        sb.append("修改时间: ").append(new java.util.Date(f.lastModified())).append("\n\n");
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            br.close();
        } catch (Exception e) {
            sb.append("读取失败: ").append(e.getMessage()).append('\n');
        }
        return sb.toString();
    }

    private void refreshLogs() {
        new Thread(() -> {
            final boolean[] changed = {false};
            Process p = null;
            try {
                // 先尝试放大 logcat buffer，再读取
                try { Runtime.getRuntime().exec(new String[]{"su","-c","logcat -b all -v time"}); } catch (Exception ignore) {}
                p = Runtime.getRuntime().exec(new String[]{"su", "-c", "logcat -d -b main -b system -v time"});
                BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"));
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.contains("[LSP-RealDevice]") && seenLines.add(line)) {
                        synchronized (logBuilder) { logBuilder.append(line).append('\n'); }
                        changed[0] = true;
                    }
                }
                br.close();
            } catch (Exception e) {
                synchronized (logBuilder) {
                    if (logBuilder.length() == 0) {
                        logBuilder.append("读取日志失败: ").append(e.getMessage()).append('\n');
                        changed[0] = true;
                    }
                }
            } finally {
                if (p != null) p.destroy();
            }
            final boolean didChange = changed[0];
            handler.post(() -> {
                if (didChange) {
                    logText.setText(logBuilder.toString());
                    saveCachedLogs();
                    logScroll.post(() -> logScroll.fullScroll(ScrollView.FOCUS_DOWN));
                }
            });
        }).start();
    }
}
