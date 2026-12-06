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
        {"buildId","ro.build.id"},{"fingerprint","ro.build.fingerprint"},
        {"release","ro.build.version.release"},{"baseband","gsm.version.baseband"}
    };

    public static void restore() {
        try {
            File f = new File(PROFILE);
            Log.i(TAG, "restore start, profile exists=" + f.exists());
            if (!f.exists()) return;
            String json = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            StringBuilder script = new StringBuilder("#!/system/bin/sh\n");
            script.append("resetprop ro.build.characteristics phone\n");
            script.append("resetprop ro.boot.qemu 0\n");
            script.append("resetprop ro.kernel.qemu 0\n");
            script.append("resetprop ro.product.cpu.abi arm64-v8a\n");
            script.append("resetprop ro.product.cpu.abilist arm64-v8a,armeabi-v7a,armeabi\n");
            script.append("resetprop ro.product.cpu.abi64 arm64-v8a\n");
            script.append("resetprop ro.product.cpu.abilist64 arm64-v8a\n");
            for (String[] pair : MAP) {
                String val = jsonValue(json, pair[0]);
                if (val != null && !val.isEmpty()) script.append("resetprop ").append(pair[1]).append(" ").append(shellQuote(val)).append("\n");
            }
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