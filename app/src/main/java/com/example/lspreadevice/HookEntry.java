package com.example.lspreadevice;

import android.content.ContentResolver;
import android.os.Build;
import android.os.Debug;
import android.os.SystemProperties;
import android.telephony.TelephonyManager;
import android.net.wifi.WifiInfo;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import java.io.File;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookEntry implements IXposedHookLoadPackage {

    private static final String TARGET_PACKAGE = "com.netease.cloudmusic";

    private static final String REAL_MODEL = "Pixel 6";
    private static final String REAL_BRAND = "google";
    private static final String REAL_DEVICE = "oriole";
    private static final String REAL_PRODUCT = "oriole";
    private static final String REAL_BOARD = "oriole";
    private static final String REAL_HARDWARE = "google_oriole";
    private static final String REAL_BOOTLOADER = "unknown";
    private static final String REAL_FINGERPRINT = "google/oriole/oriole:12/SP1A.210812.015/8123456:user/release-keys";
    private static final String REAL_SERIAL = "0000000000000000";
    private static final String REAL_ID = "SP1A.210812.015";
    private static final String REAL_DISPLAY = "SP1A.210812.015";

    private static final String REAL_IMEI = "860000000000000";
    private static final String REAL_IMSI = "460000000000000";
    private static final String REAL_SIM_SERIAL = "8900000000000000000";
    private static final String REAL_ANDROID_ID = "0000000000000001";
    private static final String REAL_OAID = "00000000-0000-0000-0000-000000000001";
    private static final String REAL_MAC_WIFI = "02:00:00:00:00:00";
    private static final String REAL_MAC_BT = "02:00:00:00:00:00";
    private static final int REAL_IP = 0x0A000001;

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PACKAGE)) {
            return;
        }

        XposedBridge.log("[LSP-RealDevice] 匹配目标包: " + lpparam.packageName);

        Class<?> tm = TelephonyManager.class;
        hook(tm, "getDeviceId", REAL_IMEI);
        hook(tm, "getImei", REAL_IMEI);
        hook(tm, "getImsi", REAL_IMSI);
        hook(tm, "getSimSerial", REAL_SIM_SERIAL);
        hook(tm, "getLine1Number", null);
        hook(tm, "getVoiceMailNumber", null);
        hook(tm, "getNetworkOperator", "46000");
        hook(tm, "getNetworkOperatorName", "China Mobile");
        hook(tm, "getSimOperator", "46000");
        hook(tm, "getSimOperatorName", "China Mobile");
        hook(tm, "getSimCountryIso", "cn");
        hook(tm, "getSimState", 5);
        hook(tm, "getPhoneType", 2);
        hook(tm, "getPhoneCount", 1);
        hook(tm, "getDeviceSoftwareVersion", "1");

        setStatic(Build.class, "MODEL", REAL_MODEL);
        setStatic(Build.class, "BRAND", REAL_BRAND);
        setStatic(Build.class, "DEVICE", REAL_DEVICE);
        setStatic(Build.class, "PRODUCT", REAL_PRODUCT);
        setStatic(Build.class, "BOARD", REAL_BOARD);
        setStatic(Build.class, "HARDWARE", REAL_HARDWARE);
        setStatic(Build.class, "BOOTLOADER", REAL_BOOTLOADER);
        setStatic(Build.class, "FINGERPRINT", REAL_FINGERPRINT);
        setStatic(Build.class, "SERIAL", REAL_SERIAL);
        setStatic(Build.class, "ID", REAL_ID);
        setStatic(Build.class, "DISPLAY", REAL_DISPLAY);
        setStatic(Build.class, "TYPE", "user");
        setStatic(Build.class, "TAGS", "release-keys");
        setStatic(Build.class, "USER", "android-build");
        setStatic(Build.class, "HOST", "android-build");

        Class<?> settingsSecure = Class.forName("android.provider.Settings\$Secure");
        Class<?> contentResolver = ContentResolver.class;
        XposedHelpers.findAndHookMethod(settingsSecure, "getString", contentResolver, String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("android_id".equals(name)) {
                            param.setResult(REAL_ANDROID_ID);
                        } else if ("bluetooth_address".equals(name)) {
                            param.setResult(REAL_MAC_BT);
                        }
                    }
                });

        hook(WifiInfo.class, "getMacAddress", REAL_MAC_WIFI);
        hook(WifiInfo.class, "getBSSID", REAL_MAC_WIFI);
        hook(WifiInfo.class, "getSSID", "<unknown ssid>");
        hook(WifiInfo.class, "getIpAddress", REAL_IP);
        hook(WifiInfo.class, "getNetworkId", -1);
        hook(WifiInfo.class, "getLinkSpeed", -1);
        hook(WifiInfo.class, "getRssi", -1);

        hook(BluetoothAdapter.class, "getAddress", REAL_MAC_BT);
        hook(BluetoothAdapter.class, "getName", "Android");
        hook(BluetoothAdapter.class, "getState", BluetoothAdapter.STATE_OFF);

        Class<?> btDevice = BluetoothDevice.class;
        hook(btDevice, "getAddress", REAL_MAC_BT);
        hook(btDevice, "getName", "Android");

        XposedHelpers.findAndHookMethod(java.net.NetworkInterface.class, "getHardwareAddress",
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(new byte[]{0x02, 0x00, 0x00, 0x00, 0x00, 0x00});
                    }
                });

        XposedHelpers.findAndHookMethod("android.os.SystemProperties", lpparam.classLoader, "get",
                String.class, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        String key = (String) param.args[0];
                        switch (key) {
                            case "ro.debuggable": param.setResult("0"); break;
                            case "ro.secure": param.setResult("1"); break;
                            case "ro.build.type": param.setResult("user"); break;
                            case "ro.build.tags": param.setResult("release-keys"); break;
                            case "ro.build.user": param.setResult("android-build"); break;
                            case "ro.build.host": param.setResult("android-build"); break;
                            case "ro.build.fingerprint": param.setResult(REAL_FINGERPRINT); break;
                            case "ro.build.description": param.setResult("oriole-user 12 SP1A.210812.015 8123456 release-keys"); break;
                            case "ro.product.model": param.setResult(REAL_MODEL); break;
                            case "ro.product.brand": param.setResult(REAL_BRAND); break;
                            case "ro.product.device": param.setResult(REAL_DEVICE); break;
                            case "ro.product.board": param.setResult(REAL_BOARD); break;
                            case "ro.product.hardware": param.setResult(REAL_HARDWARE); break;
                        }
                    }
                });

        XposedHelpers.findAndHookMethod("java.lang.Runtime", lpparam.classLoader, "exec",
                String.class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        Object arg = param.args[0];
                        if (arg instanceof String) {
                            String cmd = (String) arg;
                            if (cmd.contains("su") || cmd.contains("magisk") || cmd.contains("which")) {
                                XposedBridge.log("[LSP-RealDevice] 拦截 Runtime.exec: " + cmd);
                                param.setResult(null);
                            }
                        }
                    }
                });
        XposedHelpers.findAndHookMethod("java.lang.Runtime", lpparam.classLoader, "exec",
                String[].class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        Object arg = param.args[0];
                        if (arg instanceof String[]) {
                            String[] cmds = (String[]) arg;
                            StringBuilder sb = new StringBuilder();
                            for (String c : cmds) sb.append(c).append(" ");
                            if (sb.toString().contains("su") || sb.toString().contains("magisk")) {
                                XposedBridge.log("[LSP-RealDevice] 拦截 Runtime.exec(String[]): " + sb);
                                param.setResult(null);
                            }
                        }
                    }
                });

        XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
            @Override
            protected boolean beforeHookedMethod(MethodHookParam param) throws Throwable {
                File f = (File) param.thisObject;
                String path = f.getPath();
                String[] suPaths = {"/sbin/su", "/system/bin/su", "/system/xbin/su",
                        "/system/bin/failsafe/su", "/data/local/su", "/data/local/bin/su",
                        "/data/local/xbin/su", "/system/bin/.ext", "/system/bin/.su",
                        "/system/app/Superuser", "/system/app/SuperSu"};
                for (String sp : suPaths) if (path.equals(sp)) return false;
                return true;
            }
        });
        XposedHelpers.findAndHookMethod(File.class, "isFile", new XC_MethodHook() {
            @Override
            protected boolean beforeHookedMethod(MethodHookParam param) throws Throwable {
                File f = (File) param.thisObject;
                String path = f.getPath();
                String[] suPaths = {"/sbin/su", "/system/bin/su", "/system/xbin/su",
                        "/system/bin/failsafe/su", "/data/local/su", "/data/local/bin/su",
                        "/data/local/xbin/su", "/system/bin/.ext", "/system/bin/.su",
                        "/system/app/Superuser", "/system/app/SuperSu"};
                for (String sp : suPaths) if (path.equals(sp)) return false;
                return true;
            }
        });

        XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected",
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(false);
                    }
                });
        XposedHelpers.findAndHookMethod(Debug.class, "waitingForDebugger",
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(false);
                    }
                });

        Class<?> pm = Class.forName("android.content.pm.PackageManager");
        XposedHelpers.findAndHookMethod(pm, "getInstalledPackages", int.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(java.util.Collections.emptyList());
                    }
                });
        XposedHelpers.findAndHookMethod(pm, "getInstallerPackageName", String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult("com.android.vending");
                    }
                });
        XposedHelpers.findAndHookMethod(pm, "checkSignatures", String.class, String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(android.content.pm.PackageManager.SIGNATURE_MATCH);
                    }
                });

        XposedBridge.log("[LSP-RealDevice] 所有硬件 Hook 已注入到 " + lpparam.packageName);
    }

    private void hook(Class<?> clazz, String methodName, Object fakeResult) throws Throwable {
        XposedHelpers.findAndHookMethod(clazz, methodName, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                param.setResult(fakeResult);
            }
        });
    }

    private void setStatic(Class<?> clazz, String fieldName, Object value) throws Throwable {
        XposedHelpers.setStaticObjectField(clazz, fieldName, value);
    }
}
