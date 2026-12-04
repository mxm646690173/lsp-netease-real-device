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
            Class<?> dm = Class.forName("android.util.DisplayMetrics");
            XposedHelpers.findAndHookMethod(dm, "getMetrics",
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
            XposedBridge.log(TAG + " OK: DisplayMetrics.getMetrics");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: DisplayMetrics - " + t.getMessage()); }

        // 13. 基带版本
        safeHook(tm, "getBaseband", P.get("baseband"));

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

    private void tryHookOaid(ClassLoader cl) {
        // 基于 APK DEX 真实证据的 OAID 类：
        //  - 网易自研：com.netease.cloudmusic.utils.OaidHelper / OaidManager / OaidMananger
        //  - 网易自研：com.netease.cloudmusic.utils.oaid.MiitHelper (initEntry)
        //  - 自研 identifier 框架：com.netease.epay.brick.dfs.identifier.oaid.impl.*Impl.doGet
        //  - MSA 底层接口：com.bun.miitmdid.interfaces.IdSupplier / core.MdidSdkHelper
        //  - 其他厂商：com.huawei.hms...opendevice / com.meizu.flyme.openidsdk / com.zuoyebang.iot.oaid
        String[] oaidClasses = {
                "com.netease.cloudmusic.utils.OaidHelper",
                "com.netease.cloudmusic.utils.OaidManager",
                "com.netease.cloudmusic.utils.OaidMananger",
                "com.netease.cloudmusic.utils.oaid.MiitHelper",
                "com.netease.epay.brick.dfs.identifier.oaid.impl.VivoImpl",
                "com.netease.epay.brick.dfs.identifier.oaid.impl.OppoImpl",
                "com.netease.epay.brick.dfs.identifier.oaid.impl.HuaweiImpl",
                "com.netease.epay.brick.dfs.identifier.oaid.impl.XiaomiImpl",
                "com.bun.miitmdid.interfaces.IdSupplier",
                "com.bun.miitmdid.core.MdidSdk",
                "com.bun.miitmdid.core.MdidSdkHelper",
                "com.meizu.flyme.openidsdk.OpenIdHelper",
                "com.zuoyebang.iot.oaid.OaidApi",
                "com.heytap.openid.sdk.OpenIDSDK"
        };

        for (String cn : oaidClasses) {
            try {
                final Class<?> c = cl.loadClass(cn);
                java.lang.reflect.Method[] methods = c.getDeclaredMethods();
                for (java.lang.reflect.Method m : methods) {
                    String mn = m.getName().toLowerCase();
                    Class<?> rt = m.getReturnType();
                    // 返回 String 且方法名含 oaid/getid/identifier/doGet 的，强制返回 profile.oaid
                    if (rt == String.class && (mn.contains("oaid") || mn.contains("getid") || mn.contains("identifier") || mn.contains("doget"))) {
                        Object[] args = new Object[m.getParameterTypes().length + 1];
                        System.arraycopy(m.getParameterTypes(), 0, args, 0, m.getParameterTypes().length);
                        args[m.getParameterTypes().length] = new XC_MethodHook() {
                            @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(P.get("oaid"));
                            }
                        };
                        XposedHelpers.findAndHookMethod(c, m.getName(), args);
                        XposedBridge.log(TAG + " OK: OAID " + cn + "." + m.getName());
                    }
                }
            } catch (Throwable ignore) {
                // 类不存在属正常，静默跳过
            }
        }

        // 额外：hook MiitHelper.initEntry() 返回 true，确保 SDK 初始化成功路径
        try {
            XposedHelpers.findAndHookMethod("com.netease.cloudmusic.utils.oaid.MiitHelper", cl,
                    "initEntry", new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(true);
                        }
                    });
            XposedBridge.log(TAG + " OK: OAID MiitHelper.initEntry -> true");
        } catch (Throwable ignore) {}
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
