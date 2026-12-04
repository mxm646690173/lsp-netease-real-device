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
import java.io.InputStreamReader;

/**
 * 模拟器端日志查看器。
 * 读取 logcat 中包含 [LSP-RealDevice] 的行，实时显示。
 * 设备已 root，使用 su -c logcat 读取全局日志。
 */
public class LogViewerActivity extends Activity {

    private TextView logText;
    private ScrollView scrollView;
    private boolean autoRefresh = true;
    private final Handler handler = new Handler(Looper.getMainLooper());

    private final Runnable refreshRunnable = new Runnable() {
        @Override
        public void run() {
            if (autoRefresh) refreshLogs();
            handler.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = 16;
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("LSP-RealDevice 日志查看器");
        title.setTextSize(18);
        root.addView(title);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button btnRefresh = new Button(this);
        btnRefresh.setText("刷新");
        btnRefresh.setOnClickListener(v -> refreshLogs());
        btnRow.addView(btnRefresh);

        Button btnClear = new Button(this);
        btnClear.setText("清空显示");
        btnClear.setOnClickListener(v -> logText.setText(""));
        btnRow.addView(btnClear);

        CheckBox cbAuto = new CheckBox(this);
        cbAuto.setText("自动刷新(3s)");
        cbAuto.setChecked(true);
        cbAuto.setOnCheckedChangeListener((buttonView, isChecked) -> autoRefresh = isChecked);
        btnRow.addView(cbAuto);
        root.addView(btnRow);

        logText = new TextView(this);
        logText.setTextSize(12);
        logText.setTextIsSelectable(true);
        scrollView = new ScrollView(this);
        scrollView.addView(logText, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scrollView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
        refreshLogs();
        handler.post(refreshRunnable);
    }

    @Override
    protected void onDestroy() {
        autoRefresh = false;
        handler.removeCallbacks(refreshRunnable);
        super.onDestroy();
    }

    private void refreshLogs() {
        new Thread(() -> {
            final String result = readLogs();
            handler.post(() -> {
                logText.setText(result);
                scrollView.post(() -> scrollView.fullScroll(ScrollView.FOCUS_DOWN));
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
                if (line.contains("[LSP-RealDevice]") || line.contains("LSPosedFramework")) {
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
