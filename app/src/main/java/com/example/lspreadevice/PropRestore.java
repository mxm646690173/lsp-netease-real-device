package com.example.lspreadevice;

import android.util.Log;
import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public final class PropRestore {
    private static final String TAG = "PropRestore";
    private static final String PROFILE = "/data/local/tmp/lsp_device_profile.json";

    private static final String[][] MAP = {
        {"model","ro.product.model"},{"brand","ro.product.brand"},
        {"device","ro.product.device"},{"product","ro.product.name"},
        {"board","ro.board.platform"},{"board","ro.product.board"},{"hardware","ro.hardware"},
        {"fingerprint","ro.build.fingerprint"},
        {"release","ro.build.version.release"},{"baseband","gsm.version.baseband"}
    };

    public static void restore() {
        // 优先执行 GUI 推送生成的完整脚本（含 ABI 伪装），它在 BOOT_COMPLETED 后执行是安全的。
        File guiScript = new File("/data/local/tmp/lsp_restore_props.sh");
        if (guiScript.exists()) {
            try {
                String cmd = "chmod 755 " + guiScript.getAbsolutePath() + " && sh " + guiScript.getAbsolutePath();
                Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/sh","-c","su -c \"" + cmd + "\""});
                int rc = p.waitFor();
                Log.i(TAG, "GUI script executed rc=" + rc);
                return;
            } catch (Throwable t) { Log.e(TAG, "GUI script failed: " + t); }
        }
        try {
            File f = new File(PROFILE);
            Log.i(TAG, "restore start, profile exists=" + f.exists());
            if (!f.exists()) return;
            String json = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            StringBuilder script = new StringBuilder("#!/system/bin/sh\n");
            // 只恢复安全的品牌/型号/版本属性；ABI/arch/cpu.abi 绝不能在这里改，
            // 否则系统启动时 Zygote 加载错误架构库会导致无法开机。
            boolean emuDisabled = new File("/data/local/tmp/lsp_anti_emulator.disabled").exists();
            script.append("resetprop ro.build.characteristics ").append(emuDisabled ? "generic" : "phone").append("\n");
            script.append("resetprop ro.boot.qemu 0\n");
            script.append("resetprop ro.kernel.qemu 0\n");
            for (String[] pair : MAP) {
                String val = jsonValue(json, pair[0]);
                if (val != null && !val.isEmpty()) script.append("resetprop ").append(pair[1]).append(" ").append(shellQuote(val)).append("\n");
            }
            // build.id 必须与 fingerprint 的 ID 段一致（真机自洽），不能用独立随机 buildId
            String fp = jsonValue(json, "fingerprint");
            if (fp != null) {
                int a = fp.indexOf(":", fp.indexOf(":") + 1);
                int b = fp.indexOf(":", a + 1);
                if (a > 0 && b > a) {
                    String buildId = fp.substring(a + 1, b);
                    String dev = jsonValue(json, "device");
                    String rel = jsonValue(json, "release");
                    script.append("resetprop ro.build.id ").append(shellQuote(buildId)).append("\n");
                    script.append("resetprop ro.build.version.incremental ").append(shellQuote(buildId)).append("\n");
                    script.append("resetprop ro.build.display.id ").append(shellQuote(buildId + " release-keys")).append("\n");
                    if (dev != null && rel != null) script.append("resetprop ro.build.description ").append(shellQuote(dev + "-user " + rel + " " + buildId + " " + dev + " release-keys")).append("\n");
                }
            }
            String serial = jsonValue(json, "serial");
            if (serial != null && !serial.isEmpty()) script.append("resetprop ro.boot.serialno ").append(shellQuote(serial)).append("\n");
            // 写到 app 私有目录（一定可写），再用 su 复制到 /data/local/tmp 并执行
            File priv = new File("/data/data/com.example.lspreadevice/lsp_restore.sh");
            FileWriter fw = new FileWriter(priv, false);
            fw.write(script.toString()); fw.close();
            Log.i(TAG, "script written to " + priv + " size=" + priv.length());
            String cmd = "cp " + priv.getAbsolutePath() + " /data/local/tmp/lsp_self_restore.sh; chmod 755 /data/local/tmp/lsp_self_restore.sh; sh /data/local/tmp/lsp_self_restore.sh";
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "su -c \"" + cmd + "\""});
            int rc = p.waitFor();
            Log.i(TAG, "restore done rc=" + rc);
        } catch (Throwable t) {
            Log.e(TAG, "restore failed: " + t);
        }
    }

    private static String jsonValue(String json, String key) {
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle); if (i < 0) return null;
        int c = json.indexOf(':', i + needle.length()); if (c < 0) return null;
        int q1 = json.indexOf('"', c + 1); if (q1 < 0) return null;
        int q2 = json.indexOf('"', q1 + 1); if (q2 < 0) return null;
        return json.substring(q1 + 1, q2);
    }

    private static String shellQuote(String v) {
        return "'" + v.replace("'", "'\\''") + "'";
    }
}