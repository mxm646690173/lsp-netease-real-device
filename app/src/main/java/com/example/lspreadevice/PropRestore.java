package com.example.lspreadevice;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 从 profile 直接生成 resetprop 命令并执行（LSP 自身 UID 10079 已获 Magisk root 授权）。 */
public final class PropRestore {
    private static final String PROFILE = "/data/local/tmp/lsp_device_profile.json";
    private static final String DISABLED = "/data/local/tmp/lsp_anti_emulator.disabled";

    // profile 字段 -> 系统属性（与 GUI sync_props.PROP_MAP 一致；SDK 故意不覆盖）
    private static final String[][] MAP = {
        {"model","ro.product.model"}, {"brand","ro.product.brand"},
        {"device","ro.product.device"}, {"product","ro.product.name"},
        {"board","ro.board.platform"}, {"board","ro.product.board"},
        {"buildId","ro.build.id"}, {"fingerprint","ro.build.fingerprint"},
        {"release","ro.build.version.release"}, {"baseband","gsm.version.baseband"},
    };

    public static void restore() {
        try {
            File f = new File(PROFILE);
            if (!f.exists()) return;
            String json = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            StringBuilder script = new StringBuilder("#!/system/bin/sh\n");
            // 固定属性（反检测；与之前 sync_props.FIXED_PROPS 一致）
            script.append("resetprop ro.build.characteristics phone\n");
            script.append("resetprop ro.boot.qemu 0\n");
            script.append("resetprop ro.kernel.qemu 0\n");
            script.append("resetprop ro.product.cpu.abi arm64-v8a\n");
            script.append("resetprop ro.product.cpu.abilist arm64-v8a,armeabi-v7a,armeabi\n");
            script.append("resetprop ro.product.cpu.abi64 arm64-v8a\n");
            script.append("resetprop ro.product.cpu.abilist64 arm64-v8a\n");
            for (String[] pair : MAP) {
                String val = jsonValue(json, pair[0]);
                if (val != null && !val.isEmpty()) {
                    script.append("resetprop ").append(pair[1]).append(" ").append(shellQuote(val)).append("\n");
                }
            }
            File scriptFile = new File("/data/local/tmp/lsp_self_restore.sh");
            Files.write(scriptFile.toPath(), script.toString().getBytes(StandardCharsets.UTF_8));
            scriptFile.setExecutable(true, false);
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c",
                "su -c \"sh " + scriptFile.getAbsolutePath() + "\""});
            p.waitFor();
        } catch (Throwable ignore) {}
    }

    private static String jsonValue(String json, String key) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\s*:\s*\"([^\"]*)\"");
        Matcher m = p.matcher(json);
        return m.find() ? m.group(1) : null;
    }

    // 值中可能含括号/空格，单引号包裹并转义内部单引号
    private static String shellQuote(String v) {
        return "'" + v.replace("'", "'\\''") + "'";
    }
}
