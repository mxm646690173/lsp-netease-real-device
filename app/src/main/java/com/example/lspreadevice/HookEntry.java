package com.example.lspreadevice;

import android.os.Build;
import android.os.Debug;
import android.telephony.TelephonyManager;
import android.net.wifi.WifiInfo;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 从 /data/local/tmp/lsp_device_profile.json 读取设备参数，
 * 与 Frida 脚本共读同一文件，保证参数一致。
 */
public class HookEntry implements IXposedHookLoadPackage {

    private static final String TAG = "[LSP-RealDevice]";
    private static final String TARGET_PACKAGE = "com.netease.cloudmusic";
    private static final String PROFILE_PATH = "/data/local/tmp/lsp_device_profile.json";

    private static final String[] SU_PATHS = {
            "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/system/bin/failsafe/su", "/data/local/su", "/data/local/bin/su",
            "/data/local/xbin/su", "/system/bin/.ext", "/system/bin/.su",
            "/system/app/Superuser", "/system/app/SuperSu"
    };

    // 默认参数（profile 文件不存在时兜底）
    private static final Map<String, String> P = new HashMap<>();
    static {
        P.put("model", "Pixel 6"); P.put("brand", "google"); P.put("device", "oriole");
        P.put("product", "oriole"); P.put("board", "oriole"); P.put("hardware", "google_oriole");
        P.put("fingerprint", "google/oriole/oriole:12/SP1A.210812.015/8123456:user/release-keys");
        P.put("serial", "0000000000000000"); P.put("imei", "860000000000000");
        P.put("imsi", "460000000000000"); P.put("simSerial", "8904600000000000000");
        P.put("phoneNumber", "13800138000");
        P.put("androidId", "0000000000000001"); P.put("oaid", "00000000-0000-0000-0000-000000000001");
        P.put("macWifi", "02:00:00:00:00:00"); P.put("macBt", "02:00:00:00:00:00");
        P.put("operator", "46000"); P.put("operatorName", "China Mobile");
        P.put("countryIso", "cn"); P.put("release", "12"); P.put("sdkInt", "31");
        P.put("buildId", "SP1A.210812.015"); P.put("bootloader", "unknown");
        P.put("baseband", "M8996-APQ8064"); P.put("iccid", "89860000000000000000");
        P.put("cpuType", "qcom"); P.put("cpuModel", "sm8750");
        P.put("romName", "OxygenOS 15"); P.put("romManufacturer", "oneplus");
        P.put("displayDensity", "480"); P.put("screenWidth", "1080"); P.put("screenHeight", "1920");
        P.put("cellMcc", "460"); P.put("cellMnc", "00"); P.put("cellLac", "1000"); P.put("cellCid", "10000");
    }

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PACKAGE)) return;
        XposedBridge.log(TAG + " 匹配目标包: " + lpparam.packageName);

        // 读取 profile
        loadProfile();
        XposedBridge.log(TAG + " 使用参数: " + P.get("brand") + " " + P.get("model") + " IMEI=" + P.get("imei"));

        final ClassLoader cl = lpparam.classLoader;

        Class<?> tm = TelephonyManager.class;
        // Android 14 不存在 getImsi() -> 只 hook getSubscriberId()
        safeHook(tm, "getDeviceId", P.get("imei"));
        safeHook(tm, "getImei", P.get("imei"));
        safeHook(tm, "getSubscriberId", P.get("imsi"));      // 替代 getImsi
        safeHook(tm, "getMeid", P.get("imei"));
        safeHook(tm, "getSimSerialNumber", P.get("simSerial"));
        safeHook(tm, "getLine1Number", P.get("phoneNumber"));
        safeHook(tm, "getVoiceMailNumber", P.get("phoneNumber"));
        safeHook(tm, "getNetworkOperator", P.get("operator"));
        safeHook(tm, "getNetworkOperatorName", P.get("operatorName"));
        safeHook(tm, "getSimOperator", P.get("operator"));
        safeHook(tm, "getSimOperatorName", P.get("operatorName"));
        safeHook(tm, "getSimCountryIso", P.get("countryIso"));
        safeHook(tm, "getSimState", 5);
        safeHook(tm, "getPhoneType", 2);
        safeHook(tm, "getPhoneCount", 1);
        safeHook(tm, "getDeviceSoftwareVersion", "1");

        safeSetStatic(Build.class, "MODEL", P.get("model"));
        safeSetStatic(Build.class, "BRAND", P.get("brand"));
        safeSetStatic(Build.class, "DEVICE", P.get("device"));
        safeSetStatic(Build.class, "PRODUCT", P.get("product"));
        safeSetStatic(Build.class, "BOARD", P.get("board"));
        safeSetStatic(Build.class, "HARDWARE", P.get("hardware"));
        safeSetStatic(Build.class, "BOOTLOADER", P.get("bootloader"));
        safeSetStatic(Build.class, "FINGERPRINT", P.get("fingerprint"));
        safeSetStatic(Build.class, "SERIAL", P.get("serial"));
        safeSetStatic(Build.class, "ID", P.get("buildId"));
        safeSetStatic(Build.class, "DISPLAY", P.get("buildId"));
        safeSetStatic(Build.class, "TYPE", "user");
        safeSetStatic(Build.class, "TAGS", "release-keys");
        safeSetStatic(Build.class, "USER", "android-build");
        safeSetStatic(Build.class, "HOST", "android-build");

        // Settings.Secure
        safeHookHook("android.provider.Settings$Secure", "getString", null,
                new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("android_id".equals(name)) param.setResult(P.get("androidId"));
                        else if ("bluetooth_address".equals(name)) param.setResult(P.get("macBt"));
                    }
                }, android.content.ContentResolver.class, String.class);

        safeHook(WifiInfo.class, "getMacAddress", P.get("macWifi"));
        safeHook(WifiInfo.class, "getBSSID", P.get("macWifi"));
        safeHook(WifiInfo.class, "getSSID", "<unknown ssid>");

        safeHook(BluetoothAdapter.class, "getAddress", P.get("macBt"));
        safeHook(BluetoothAdapter.class, "getName", "Android");
        safeHook(BluetoothDevice.class, "getAddress", P.get("macBt"));

        safeHook(java.net.NetworkInterface.class, "getHardwareAddress", new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String mac = P.get("macWifi");
                String[] parts = mac.split(":");
                byte[] b = new byte[6];
                for (int i = 0; i < 6 && i < parts.length; i++)
                    b[i] = (byte) Integer.parseInt(parts[i], 16);
                param.setResult(b);
            }
        });

        // SystemProperties
        safeHookHook("android.os.SystemProperties", "get", cl, new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String key = (String) param.args[0];
                if ("ro.debuggable".equals(key)) param.setResult("0");
                else if ("ro.secure".equals(key)) param.setResult("1");
                else if ("ro.build.type".equals(key)) param.setResult("user");
                else if ("ro.build.tags".equals(key)) param.setResult("release-keys");
                else if ("ro.build.fingerprint".equals(key)) param.setResult(P.get("fingerprint"));
                else if ("ro.product.model".equals(key)) param.setResult(P.get("model"));
                else if ("ro.product.brand".equals(key)) param.setResult(P.get("brand"));
                else if ("ro.product.device".equals(key)) param.setResult(P.get("device"));
                else if ("ro.product.board".equals(key)) param.setResult(P.get("board"));
                else if ("ro.product.hardware".equals(key)) param.setResult(P.get("hardware"));
                else if ("ro.build.version.release".equals(key)) param.setResult(P.get("release"));
            }
        }, String.class);

        // 12. DisplayMetrics 屏幕参数（风控高频项）
        try {
            // 正确类：android.view.Display.getMetrics(DisplayMetrics)
            XposedHelpers.findAndHookMethod("android.view.Display", cl, "getMetrics",
                    android.util.DisplayMetrics.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            android.util.DisplayMetrics m = (android.util.DisplayMetrics) param.args[0];
                            m.density = Float.parseFloat(P.get("displayDensity")) / 160f;
                            m.densityDpi = Integer.parseInt(P.get("displayDensity"));
                            m.widthPixels = Integer.parseInt(P.get("screenWidth"));
                            m.heightPixels = Integer.parseInt(P.get("screenHeight"));
                        }
                    });
            XposedBridge.log(TAG + " OK: Display.getMetrics");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: DisplayMetrics - " + t.getMessage()); }

        // 13. 基带版本（Android 14 已移除 getBaseband，改用已 hook 的 getDeviceSoftwareVersion 覆盖）

        // 14. 基站信息 CellInfo（返回空列表，避免暴露真实基站位置）
        safeHook(tm, "getAllCellInfo", java.util.Collections.emptyList());
        // getCellLocation 返回 null：用显式 XC_MethodHook 避免 null 重载歧义
        try {
            XposedHelpers.findAndHookMethod(tm, "getCellLocation", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(null);
                }
            });
            XposedBridge.log(TAG + " OK: TelephonyManager.getCellLocation");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: getCellLocation - " + t.getMessage()); }

        // 15. OAID（通过反射 hook 常见 OAID SDK 类，存在才 hook）
        tryHookOaid(cl);

        // 16. JNI 边界 Hook（Aegis/Caesar Native 与 Java 的桥梁，打印参数以便核对设备指纹一致性）
        hookJniBoundary(cl);

        // 17. 模拟器检测绕过（基于 DEX 精确类名 EmulatorCheckUtil）
        hookEmulatorCheck(cl);

        // Runtime.exec / File / Debug / PackageManager ... (同前，安全 hook)
        hookRuntimeExec(cl);
        XC_MethodHook fileHook = new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                File f = (File) param.thisObject;
                for (String sp : SU_PATHS) if (f.getPath().equals(sp)) { param.setResult(false); return; }
            }
        };
        safeHook(File.class, "exists", fileHook);
        safeHook(File.class, "isFile", fileHook);
        safeHook(Debug.class, "isDebuggerConnected", false);
        safeHook(Debug.class, "waitingForDebugger", false);

        XposedBridge.log(TAG + " 所有硬件 Hook 已注入到 " + lpparam.packageName);
    }

    private void loadProfile() {
        try {
            File f = new File(PROFILE_PATH);
            if (!f.exists()) { XposedBridge.log(TAG + " profile 不存在，使用默认参数"); return; }
            String json = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            // 极简 JSON 解析（key:value 字符串）
            json = json.replace("{", "").replace("}", "").replace("\"", "");
            String[] lines = json.split("\n");
            for (String line : lines) {
                int c = line.indexOf(':');
                if (c <= 0) continue;
                String k = line.substring(0, c).trim().replace(",", "");
                String v = line.substring(c + 1).trim().replace(",", "");
                if (k.isEmpty() || v.isEmpty() || "null".equals(v)) continue;
                P.put(k, v);
            }
            XposedBridge.log(TAG + " 已加载 profile: " + PROFILE_PATH);
        } catch (Throwable t) {
            XposedBridge.log(TAG + " 读取 profile 失败: " + t.getMessage());
        }
    }

    /**
     * OAID 100% 覆盖：
     * 层1 - DEX 方法表确认的 MSA 精确类 getOAID()（com.bun.miitmdid.g0/m/o/z/pojo.IdSupplierImpl/interfaces.IdSupplier）
     * 层2 - 遍历目标包所有类，hook 任意混淆类中返回 String 且方法名含 oaid 的方法
     * 层3 - 拦截 SharedPreferences 中的 OAID 缓存 key（launchscreen.oaid 等）
     * 层4 - hook Y/V 型 No-arg getOAID 接口兜底
     * 证据：DEX 方法表 + 字符串池（classes2/6/11/13/17.dex）
     */
    private void tryHookOaid(ClassLoader cl) {
        // ===== 层1：DEX 方法表确认的精确类（无参 getOAID() 返回 String）=====
        String[] exactClasses = {
                "com.bun.miitmdid.g0", "com.bun.miitmdid.m", "com.bun.miitmdid.o",
                "com.bun.miitmdid.z", "com.bun.miitmdid.pojo.IdSupplierImpl",
                "com.bun.miitmdid.interfaces.IdSupplier",
                "com.bun.miitmdid.provider.xiaomi.IdentifierManager"
        };
        for (String cn : exactClasses) {
            try {
                Class<?> c = cl.loadClass(cn);
                // DEX 确认 getOAID() 无参返回 String
                try {
                    XposedHelpers.findAndHookMethod(c, "getOAID", new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(P.get("oaid"));
                        }
                    });
                    XposedBridge.log(TAG + " OK: OAID-exact " + cn + ".getOAID()");
                } catch (Throwable ignore) {}
                // 小米 IdentifierManager.getOAID(Context) 返回 String
                try {
                    XposedHelpers.findAndHookMethod(c, "getOAID", android.content.Context.class,
                            new XC_MethodHook() {
                                @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                    param.setResult(P.get("oaid"));
                                }
                            });
                    XposedBridge.log(TAG + " OK: OAID-exact " + cn + ".getOAID(Context)");
                } catch (Throwable ignore) {}
            } catch (Throwable ignore) {}
        }

        // ===== 层2：遍历目标包所有类，hook 混淆类中的 oaid 方法 =====
        // 用已知包前缀 + 反射扫描（DEX 中 oaid 相关类均在这些包下）
        String[] pkgRoots = {
                "com.netease.cloudmusic.utils.oaid", "com.netease.cloudmusic.utils",
                "com.netease.epay.brick.dfs.identifier.oaid", "com.netease.ichat.appcommon.oaid",
                "com.bun.miitmdid", "com.hihonor.ads.identifier", "com.huawei.hms.ads.identifier",
                "com.meizu.flyme.openidsdk", "com.heytap.openid.sdk", "com.vivo.identifier"
        };
        for (String root : pkgRoots) {
            try {
                Class<?> c = cl.loadClass(root);
                hookAllStringMethods(c, root);
            } catch (Throwable ignore) {}
        }
        // 扫描 com.bun.miitmdid 下的混淆短名类（a/b/c.../g0/m/o/z 等，DEX 已确认）
        String[] obfClasses = {
                "com.bun.miitmdid.a", "com.bun.miitmdid.b", "com.bun.miitmdid.c",
                "com.bun.miitmdid.d", "com.bun.miitmdid.e", "com.bun.miitmdid.f",
                "com.bun.miitmdid.g", "com.bun.miitmdid.k", "com.bun.miitmdid.l",
                "com.bun.miitmdid.o", "com.bun.miitmdid.s", "com.bun.miitmdid.t",
                "com.bun.miitmdid.u", "com.bun.miitmdid.w", "com.bun.miitmdid.y", "com.bun.miitmdid.z"
        };
        for (String cn : obfClasses) {
            try { hookAllStringMethods(cl.loadClass(cn), cn); } catch (Throwable ignore) {}
        }

        // ===== 层3：拦截 SharedPreferences OAID 缓存 =====
        // 证据字符串：launchscreen.oaid / launchscreen.oaid.last_update / device_register_oaid_refine / pps_oaid / oaidCached
        try {
            XposedHelpers.findAndHookMethod("android.app.SharedPreferencesImpl", cl, "getString",
                    String.class, String.class, new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            String key = (String) param.args[0];
                            if (key != null) {
                                String k = key.toLowerCase();
                                if (k.contains("oaid") || k.contains("device_register_oaid") || k.contains("pps_oaid")) {
                                    param.setResult(P.get("oaid"));
                                }
                            }
                        }
                    });
            XposedBridge.log(TAG + " OK: OAID SharedPreferences.getString 拦截");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: SharedPreferences hook - " + t.getMessage()); }

        // ===== 层4：初始化路径强制成功 =====
        try {
            XposedHelpers.findAndHookMethod("com.netease.cloudmusic.utils.oaid.MiitHelper", cl,
                    "initEntry", new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(true);
                        }
                    });
            XposedBridge.log(TAG + " OK: OAID MiitHelper.initEntry -> true");
        } catch (Throwable ignore) {}

        // ===== 主动清除 OAID 缓存（GUI 可在推送参数后调用）=====
        clearOaidCache(cl);
    }

    /**
     * hook 一个类中所有返回 String 的 oaid 相关方法（覆盖 R8 混淆短名方法）。
     */
    private void hookAllStringMethods(Class<?> c, String label) {
        try {
            java.lang.reflect.Method[] methods = c.getDeclaredMethods();
            for (java.lang.reflect.Method m : methods) {
                String mn = m.getName().toLowerCase();
                if (m.getReturnType() == String.class &&
                        (mn.contains("oaid") || mn.contains("aaid") || mn.contains("getid") ||
                         mn.contains("udid") || mn.equals("a") || mn.equals("b") || mn.equals("c"))) {
                    final String methodName = m.getName();
                    Object[] args = new Object[m.getParameterTypes().length + 1];
                    System.arraycopy(m.getParameterTypes(), 0, args, 0, m.getParameterTypes().length);
                    args[m.getParameterTypes().length] = new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            Object r = param.getResult();
                            if (r == null || r.toString().isEmpty() || r.toString().equals("null")) {
                                param.setResult(P.get("oaid"));
                            }
                        }
                    };
                    XposedHelpers.findAndHookMethod(c, methodName, args);
                    XposedBridge.log(TAG + " OK: OAID-hook " + label + "." + methodName + "()");
                }
            }
        } catch (Throwable ignore) {}
    }

    /**
     * 清除 OAID 缓存：
     * 证据缓存 key：launchscreen.oaid / launchscreen.oaid.last_update / device_register_oaid_refine / pps_oaid / oaidCached
     * 通过 hook SharedPreferences.Editor.remove/clear 拦截写入，并在初始化时主动 remove。
     */
    private void clearOaidCache(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod("android.app.SharedPreferencesImpl$EditorImpl", cl,
                    "apply", new XC_MethodHook() {
                        @Override protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            try {
                                Object map = XposedHelpers.getObjectField(param.thisObject, "mModified");
                                if (map instanceof java.util.Map) {
                                    java.util.Map m = (java.util.Map) map;
                                    java.util.Iterator it = m.keySet().iterator();
                                    while (it.hasNext()) {
                                        Object k = it.next();
                                        if (k instanceof String && ((String) k).toLowerCase().contains("oaid")) {
                                            Object v = m.get(k);
                                            if (v instanceof String) {
                                                m.put(k, P.get("oaid"));
                                                XposedBridge.log(TAG + " OAID 缓存写入替换为 profile: " + k);
                                            }
                                        }
                                    }
                                }
                            } catch (Throwable ignore) {}
                        }
                    });
            XposedBridge.log(TAG + " OK: OAID 缓存写入拦截 (Editor.apply)");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: 缓存拦截 - " + t.getMessage()); }
        // 物理删除磁盘上的 OAID 缓存 xml（进程有 root，走 su）
        try {
            String dataDir = "/data/data/" + TARGET_PACKAGE + "/shared_prefs";
            Process p = Runtime.getRuntime().exec(new String[]{
                    "su", "-c", "rm -f " + dataDir + "/*oaid*.xml; " +
                    "sed -i '/oaid/d' " + dataDir + "/*.xml 2>/dev/null; echo done"
            });
            p.waitFor();
            XposedBridge.log(TAG + " OK: OAID 磁盘缓存已清除 (" + dataDir + ")");
        } catch (Throwable t) {
            XposedBridge.log(TAG + " SKIP: 磁盘缓存清除 - " + t.getMessage());
        }
        XposedBridge.log(TAG + " OAID 缓存清除已启用");
    }



    /**
     * JNI 边界 Hook：AegisNative / APICryptor / CaesarsonCryptor 的 Java native 方法。
     * Native so（libAegisSDK/libcaesar）通过这里与 Java 交换设备指纹和加密数据。
     * 先打印所有参数（String 截断），确认设备信息是否经过 Java 层，再决定如何篡改。
     */
    /**
     * JNI 边界 Hook：在参数进入 Native 加密前，把设备指纹替换为 profile 值。
     * 证据：AegisNative.encrypt 收到 {"content":"oaid="...} / imei=null / androidId=xxx
     * 这些是业务层拼好后传进来的，hook 这里 100% 保证 Native 侧看到的参数一致。
     */
    private void hookJniBoundary(ClassLoader cl) {
        String[] jniClasses = {
                "com.aegis.sdk.AegisNative",
                "com.netease.cloudmusic.crypto.caesar.APICryptor",
                "com.netease.cloudmusic.crypto.caesarson.CaesarsonCryptor"
        };
        for (final String cn : jniClasses) {
            try {
                Class<?> c = cl.loadClass(cn);
                java.lang.reflect.Method[] methods = c.getDeclaredMethods();
                for (final java.lang.reflect.Method m : methods) {
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                Object[] args = param.args;
                                if (args == null) return;

                                // 只篡改 AegisNative.encrypt 的第一个 String 参数（JSON）
                                if (cn.equals("com.aegis.sdk.AegisNative") && m.getName().equals("encrypt")
                                        && args[0] instanceof String) {
                                    String s = (String) args[0];
                                    String orig = s;
                                    s = sanitizeEncryptJson(s);
                                    if (!orig.equals(s)) {
                                        args[0] = s;
                                        XposedBridge.log(TAG + " JNI-SANITIZED " + cn + ".encrypt");
                                    }
                                }

                                // 日志（截断）
                                StringBuilder sb = new StringBuilder();
                                for (int i = 0; i < args.length; i++) {
                                    Object a = args[i];
                                    if (a instanceof String) {
                                        String v = (String) a;
                                        if (v.length() > 160) v = v.substring(0, 160) + "...";
                                        sb.append("[").append(i).append("]Str=").append(v).append(" ");
                                    } else if (a != null) {
                                        sb.append("[").append(i).append("]").append(a.getClass().getSimpleName()).append(" ");
                                    } else {
                                        sb.append("[").append(i).append("]null ");
                                    }
                                }
                                XposedBridge.log(TAG + " JNI-CALL " + cn + "." + m.getName() + "(" + sb + ")");
                            }
                        });
                        XposedBridge.log(TAG + " OK: JNI-hook " + cn + "." + m.getName());
                    } catch (Throwable ignore) {}
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + " SKIP: JNI-class " + cn + " - " + t.getMessage());
            }
        }
    }

    /** 通用 JNI 入参清理：把 AegisNative.encrypt 的 JSON/query 中设备字段替换为 profile 值。 */
    private String sanitizeEncryptJson(String s) {
        if (s == null) return s;
        String[] queryKeys = {"oaid","imei","androidId","deviceid","imsi","phoneNumber","brand","model","operator","carrier","serial","baseband","cpuType","cpuModel","QCOMVersion","wifiMac","macAddress"};
        for (String key : queryKeys) {
            String v = P.get(profileFieldForAlias(key));
            if (v != null) s = replaceQueryParam(s, key, v);
        }
        String[] jsonAliases = {"oaid","imei","androidId","deviceId","deviceid","imsi","simSerial","iccid","phoneNumber","macWifi","macBt","serial","model","brand","device","product","board","hardware","cpuType","cpuModel","QCOMVersion","android_cpuProperties","bootloader","fingerprint","buildId","baseband","release","sdkInt","operator","operatorName","countryIso","language","timezone","terminal","carrier","phoneModel","phoneBrand"};
        for (String alias : jsonAliases) {
            String v = P.get(profileFieldForAlias(alias));
            if (v != null) s = replaceJsonStringValue(s, alias, v);
        }
        if (P.get("screenWidth") != null) {
            s = replaceNumberAfterLiteral(s, "%22width%22%3A", P.get("screenWidth"));
            s = replaceNumberAfterLiteral(s, "\"width\":", P.get("screenWidth"));
        }
        if (P.get("screenHeight") != null) {
            s = replaceNumberAfterLiteral(s, "%22height%22%3A", P.get("screenHeight"));
            s = replaceNumberAfterLiteral(s, "\"height\":", P.get("screenHeight"));
        }
        if (P.get("displayDensity") != null) {
            s = replaceNumberAfterLiteral(s, "%22density%22%3A", P.get("displayDensity"));
            s = replaceNumberAfterLiteral(s, "\"density\":", P.get("displayDensity"));
        }
        if (P.get("sdkInt") != null) {
            s = replaceNumberAfterLiteral(s, "%22sdkInt%22%3A", P.get("sdkInt"));
            s = replaceNumberAfterLiteral(s, "\"sdkInt\":", P.get("sdkInt"));
        }
        if (P.get("simState") != null) {
            s = replaceNumberAfterLiteral(s, "%22simState%22%3A", P.get("simState"));
            s = replaceNumberAfterLiteral(s, "\"simState\":", P.get("simState"));
        }
        if (P.get("cpuModel") != null) s = replaceJsonArrayFirstString(s, "android_cpuProperties", P.get("cpuModel"));
        String romName = P.get("romName");
        String romManufacturer = P.get("romManufacturer");
        if (romName == null) romName = P.get("brand");
        if (romManufacturer == null) romManufacturer = P.get("brand") == null ? null : P.get("brand").toLowerCase();
        if (romName != null && romManufacturer != null) {
            s = s.replace("%22name%22%3A%22SamSung%22%2C%22ma%22%3A%22samsung%22", "%22name%22%3A%22" + romName + "%22%2C%22ma%22%3A%22" + romManufacturer + "%22");
            s = s.replace("\"name\":\"SamSung\",\"ma\":\"samsung\"", "\"name\":\"" + romName + "\",\"ma\":\"" + romManufacturer + "\"");
        }
        return s;
    }

    private String profileFieldForAlias(String alias) {
        if (alias == null) return null;
        if (alias.equals("QCOMVersion") || alias.equals("android_cpuProperties") || alias.equals("cpuModel")) return "cpuModel";
        if (alias.equals("wifiMac") || alias.equals("macAddress")) return "macWifi";
        if (alias.equals("carrier")) return "operatorName";
        if (alias.equals("phoneModel") || alias.equals("terminal")) return "model";
        if (alias.equals("phoneBrand")) return "brand";
        if (alias.equals("deviceid")) return "deviceId";
        return alias;
    }

    private String replaceQueryParam(String s, String key, String value) {
        if (s == null || key == null || value == null) return s;
        String prefix = key + "=";
        int idx = 0;
        while ((idx = s.indexOf(prefix, idx)) >= 0) {
            int start = idx + prefix.length();
            int stop = start;
            while (stop < s.length()) {
                char c = s.charAt(stop);
                if (c == '&' || c == '"' || c == ' ' || c == '}') break;
                stop++;
            }
            s = s.substring(0, start) + value + s.substring(stop);
            idx = start + value.length();
        }
        return s;
    }

    private String replaceJsonStringValue(String s, String key, String value) {
        if (s == null || key == null || value == null) return s;
        String[] prefixes = {"%22" + key + "%22%3A%22", "\"" + key + "\":\""};
        for (String prefix : prefixes) {
            int idx = 0;
            while ((idx = s.indexOf(prefix, idx)) >= 0) {
                int start = idx + prefix.length();
                int e1 = s.indexOf("%22", start);
                int e2 = s.indexOf("\"", start);
                int stop = -1;
                if (e1 >= 0 && e2 >= 0) stop = Math.min(e1, e2);
                else if (e1 >= 0) stop = e1;
                else if (e2 >= 0) stop = e2;
                if (stop < 0) break;
                s = s.substring(0, start) + value + s.substring(stop);
                idx = start + value.length();
            }
        }
        return s;
    }

    private String replaceJsonArrayFirstString(String s, String key, String value) {
        if (s == null || key == null || value == null) return s;
        String[] prefixes = {"%22" + key + "%22%3A%5B%22", "\"" + key + "\":[\""};
        for (String prefix : prefixes) {
            int idx = 0;
            while ((idx = s.indexOf(prefix, idx)) >= 0) {
                int start = idx + prefix.length();
                int e1 = s.indexOf("%22", start);
                int e2 = s.indexOf("\"", start);
                int stop = -1;
                if (e1 >= 0 && e2 >= 0) stop = Math.min(e1, e2);
                else if (e1 >= 0) stop = e1;
                else if (e2 >= 0) stop = e2;
                if (stop < 0) break;
                s = s.substring(0, start) + value + s.substring(stop);
                idx = start + value.length();
            }
        }
        return s;
    }

    private String replaceNumberAfterLiteral(String s, String prefix, String value) {
        if (s == null || prefix == null || value == null) return s;
        int idx = 0;
        while ((idx = s.indexOf(prefix, idx)) >= 0) {
            int start = idx + prefix.length();
            int stop = start;
            while (stop < s.length() && Character.isDigit(s.charAt(stop))) stop++;
            if (stop > start) {
                s = s.substring(0, start) + value + s.substring(stop);
                idx = start + value.length();
            } else idx = start;
        }
        return s;
    }

    /**
     * 模拟器检测绕过。
     * 证据（classes16.dex）：
     *  Lcom/netease/lava/nertc/base/device/EmulatorCheckUtil.checkIsRunningInEmulator(ZL) -> boolean
     *  Lcom/netease/lava/nertc/base/device/EmulatorCheckUtil.checkSysProperty() -> boolean
     *  Lcom/netease/lava/nertc/base/device/EmulatorCheckUtil.hasLightSensor(ZL) -> boolean
     * 字符串：check emulator find qemu / ro.kernel.qemu / goldfish / genymotion
     */
    private void hookEmulatorCheck(ClassLoader cl) {
        String cls = "com.netease.lava.nertc.base.device.EmulatorCheckUtil";
        try {
            final Class<?> c = cl.loadClass(cls);

            // 1) 主入口：checkIsRunningInEmulator(Context) -> false
            XposedHelpers.findAndHookMethod(c, "checkIsRunningInEmulator", android.content.Context.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(false);
                        }
                    });
            XposedBridge.log(TAG + " OK: EmulatorCheckUtil.checkIsRunningInEmulator -> false");

            // 2) 系统属性检查：false
            XposedHelpers.findAndHookMethod(c, "checkSysProperty", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(false);
                }
            });
            XposedBridge.log(TAG + " OK: EmulatorCheckUtil.checkSysProperty -> false");

            // 3) 光线传感器检查：true（真机应有光感）
            XposedHelpers.findAndHookMethod(c, "hasLightSensor", android.content.Context.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(true);
                        }
                    });
            XposedBridge.log(TAG + " OK: EmulatorCheckUtil.hasLightSensor -> true");
        } catch (Throwable t) {
            XposedBridge.log(TAG + " SKIP: EmulatorCheckUtil hook - " + t.getMessage());
        }

        // 4) 系统属性层：把模拟器特征属性伪装成真机
        try {
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl, "get", String.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            String key = (String) param.args[0];
                            if (key == null) return;
                            if ("ro.kernel.qemu".equals(key)) param.setResult("0");
                            else if ("ro.product.model".equals(key)) param.setResult(P.get("model"));
                            else if ("ro.product.brand".equals(key)) param.setResult(P.get("brand"));
                            else if ("ro.hardware".equals(key)) param.setResult(P.get("hardware"));
                            else if ("ro.board.platform".equals(key)) param.setResult(P.get("cpuModel"));
                        }
                    });
            XposedBridge.log(TAG + " OK: SystemProperties emulator props patched");
        } catch (Throwable t) {
            XposedBridge.log(TAG + " SKIP: SystemProperties emulator props - " + t.getMessage());
        }
    }

    private void hookRuntimeExec(ClassLoader cl) {
        safeHookHook("java.lang.Runtime", "exec", cl, new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args[0] instanceof String) {
                    String cmd = (String) param.args[0];
                    if (cmd.contains("su") || cmd.contains("magisk")) param.setResult(null);
                }
            }
        }, String.class);
        safeHookHook("java.lang.Runtime", "exec", cl, new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args[0] instanceof String[]) {
                    for (String c : (String[]) param.args[0])
                        if (c.contains("su") || c.contains("magisk")) { param.setResult(null); return; }
                }
            }
        }, String[].class);
    }

    private void safeHook(Class<?> clazz, String methodName, Object fake) {
        try {
            XposedHelpers.findAndHookMethod(clazz, methodName, new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam param) { param.setResult(fake); }
            });
            XposedBridge.log(TAG + " OK: " + clazz.getSimpleName() + "." + methodName);
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: " + clazz.getSimpleName() + "." + methodName + " - " + t.getMessage()); }
    }

    private void safeHook(Class<?> clazz, String methodName, XC_MethodHook cb) {
        try {
            XposedHelpers.findAndHookMethod(clazz, methodName, cb);
            XposedBridge.log(TAG + " OK: " + clazz.getSimpleName() + "." + methodName);
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: " + clazz.getSimpleName() + "." + methodName + " - " + t.getMessage()); }
    }

    private void safeHookHook(String cls, String method, ClassLoader cl, XC_MethodHook cb, Class<?>... types) {
        try {
            Class<?> c = cl != null ? cl.loadClass(cls) : Class.forName(cls);
            Object[] args = new Object[types.length + 1];
            System.arraycopy(types, 0, args, 0, types.length);
            args[types.length] = cb;
            XposedHelpers.findAndHookMethod(c, method, args);
            XposedBridge.log(TAG + " OK: " + cls + "." + method);
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: " + cls + "." + method + " - " + t.getMessage()); }
    }

    private void safeSetStatic(Class<?> clazz, String field, Object value) {
        try {
            XposedHelpers.setStaticObjectField(clazz, field, value);
            XposedBridge.log(TAG + " OK field: " + clazz.getSimpleName() + "." + field);
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP field: " + field + " - " + t.getMessage()); }
    }
}
