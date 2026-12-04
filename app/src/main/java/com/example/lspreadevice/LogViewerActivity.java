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

/**
 * 模拟器端日志查看器 + 当前参数核对面板。
 * - 上方显示 /data/local/tmp/lsp_device_profile.json 的路径与内容（GUI 推送的档案）
 * - 下方实时显示 logcat 中 [LSP-RealDevice] 日志
 */
public class LogViewerActivity extends Activity {

    private static final String PROFILE_PATH = "/data/local/tmp/lsp_device_profile.json";

    private TextView profileText;
    private TextView logText;
    private ScrollView logScroll;
    private boolean autoRefresh = true;
    private final Handler handler = new Handler(Looper.getMainLooper());

    private final Runnable refreshRunnable = new Runnable() {
        @Override public void run() {
            if (autoRefresh) {
                refreshLogs();
                refreshProfile();
            }
            handler.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = 14;
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("LSP-RealDevice 日志与参数核对");
        title.setTextSize(18);
        root.addView(title);

        // ===== 当前参数面板（固定高度，可滚动） =====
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

        // ===== 按钮区 =====
        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button btnRefreshProfile = new Button(this);
        btnRefreshProfile.setText("刷新参数");
        btnRefreshProfile.setOnClickListener(v -> refreshProfile());
        btnRow.addView(btnRefreshProfile);

        Button btnRefresh = new Button(this);
        btnRefresh.setText("刷新日志");
        btnRefresh.setOnClickListener(v -> refreshLogs());
        btnRow.addView(btnRefresh);

        Button btnClear = new Button(this);
        btnClear.setText("清空日志");
        btnClear.setOnClickListener(v -> logText.setText(""));
        btnRow.addView(btnClear);

        CheckBox cbAuto = new CheckBox(this);
        cbAuto.setText("自动刷新(3s)");
        cbAuto.setChecked(true);
        cbAuto.setOnCheckedChangeListener((b, c) -> autoRefresh = c);
        btnRow.addView(cbAuto);
        root.addView(btnRow);

        // ===== 日志区 =====
        TextView logTitle = new TextView(this);
        logTitle.setText("实时日志:");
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
        refreshProfile();
        refreshLogs();
        handler.post(refreshRunnable);
    }

    @Override
    protected void onDestroy() {
        autoRefresh = false;
        handler.removeCallbacks(refreshRunnable);
        super.onDestroy();
    }

    private void refreshProfile() {
        new Thread(() -> {
            final String result = readProfile();
            handler.post(() -> profileText.setText(result));
        }).start();
    }

    private String readProfile() {
        StringBuilder sb = new StringBuilder();
        File f = new File(PROFILE_PATH);
        sb.append("路径: ").append(PROFILE_PATH).append('\n');
        if (!f.exists()) {
            sb.append("状态: 文件不存在！请先在 GUI 推送参数。\n");
            return sb.toString();
        }
        sb.append("状态: 存在 (").append(f.length()).append(" 字节)\n");
        sb.append("修改时间: ").append(new java.util.Date(f.lastModified())).append("\n\n");
        try {
            FileInputStream fis = new FileInputStream(f);
            BufferedReader br = new BufferedReader(new InputStreamReader(fis, "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            br.close();
        } catch (Exception e) {
            sb.append("读取失败: ").append(e.getMessage()).append('\n');
        }
        return sb.toString();
    }

    private void refreshLogs() {
        new Thread(() -> {
            final String result = readLogs();
            handler.post(() -> {
                logText.setText(result);
                logScroll.post(() -> logScroll.fullScroll(ScrollView.FOCUS_DOWN));
            });
        }).start();
    }

    private String readLogs() {
        StringBuilder sb = new StringBuilder();
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", "logcat -d -v time"});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains("[LSP-RealDevice]")) {
                    sb.append(line).append('\n');
                }
            }
            br.close();
        } catch (Exception e) {
            sb.append("读取日志失败: ").append(e.getMessage()).append('\n');
            sb.append("需要 root 权限执行 su -c logcat\n");
        } finally {
            if (p != null) p.destroy();
        }
        if (sb.length() == 0) {
            sb.append("暂无 LSP-RealDevice 日志。\n请先启动网易云音乐。\n");
        }
        return sb.toString();
    }
}
