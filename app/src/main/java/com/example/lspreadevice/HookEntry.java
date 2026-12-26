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
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.Collections;
import java.util.concurrent.ConcurrentHashMap;
import org.json.JSONArray;
import org.json.JSONObject;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "[LSP-RealDevice]";
    private static final String TARGET_PACKAGE = "com.netease.cloudmusic";
    private static final String PROFILE_PATH = "/data/local/tmp/lsp_device_profile.json";
    private static final String SENSOR_PROFILE_PATH = "/data/local/tmp/lsp_sensor_profile.json";
    private static final String PULL_PORT_FILE = "/data/local/tmp/lsp_pull_port.txt";
    private static final String PULLED_FILE = "/data/local/tmp/lsp_device_profile.pulled.json";
    // 反模拟器识别开关：disabled标记不存在=开启(默认)，存在=关闭恢复默认
    private static final String ANTI_EMU_DISABLED_FLAG = "/data/local/tmp/lsp_anti_emulator.disabled";
    // 全量显示参数接管开关：文件存在=启用（网易云读 profile 显示值），不存在=默认关闭零风险
    private static final String FULL_DISPLAY_FLAG = "/data/local/tmp/enable_full_display_spoof";
    // 只读观测开关（Location + PackageManager）：文件存在=启用，默认关闭
    private static final String PM_OBSERVE_FLAG = "/data/local/tmp/enable_pm_observe";
    // 中风险呈现覆盖+只读观测总开关：文件存在才安装，默认关闭
    private static final String MID_PRESENTATION_FLAG = "/data/local/tmp/enable_mid_presentation_spoof";
    // hash6 A/B 观测：只记录白名单 header 的 sha256 前6位+长度，不打印原文、不替换值
    private static final String[] HASH_PROBE_HEADERS = {"x-music-a","x-login-chain-id","MConfig-Info",
        "X-APM-User","X-APM-UserConfigVer","X-APM-ProductKey","X-APM-PdtConfigVer","X-MUSIC-LOC-SITE",
        "cm_no_encrypt_native_tag_20220105"};
    private static final java.util.concurrent.ConcurrentHashMap<String, Long> HASH_PROBE_AT = new java.util.concurrent.ConcurrentHashMap<>();
    private static final Set<Class<?>> HOOKED_WEB_SETTINGS_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<Class<?>, Boolean>());

    private static final String[] SU_PATHS = {
            "/sbin/su", "/system/bin/su", "/system/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
            "/system/bin/.ext", "/system/bin/.su", "/system/app/Superuser", "/system/app/SuperSu"
    };

    private static final Map<String, String> P = new HashMap<>();
    static {
        P.put("model","Pixel 6"); P.put("brand","google"); P.put("device","oriole");
        P.put("product","oriole"); P.put("board","oriole"); P.put("hardware","google_oriole");
        P.put("fingerprint","google/oriole/oriole:12/SP1A.210812.015/8123456:user/release-keys");
        P.put("serial","0000000000000000"); P.put("imei","860000000000000"); P.put("imsi","460000000000000");
        P.put("simSerial","8904600000000000000"); P.put("phoneNumber","13800138000");
        P.put("androidId","0000000000000001"); P.put("oaid","00000000-0000-0000-0000-000000000001");
        P.put("macWifi","02:00:00:00:00:00"); P.put("macBt","02:00:00:00:00:00");
        P.put("operator","46000"); P.put("operatorName","China Mobile"); P.put("countryIso","cn");
        P.put("release","12"); P.put("sdkInt","31"); P.put("buildId","SP1A.210812.015");
        P.put("bootloader","unknown"); P.put("baseband","M8996-APQ8064"); P.put("iccid","89860000000000000000");
        P.put("cpuType","qcom"); P.put("cpuModel","sm8750");
        P.put("romName","OxygenOS 15"); P.put("romManufacturer","oneplus");
        P.put("displayDensity","480"); P.put("screenWidth","1080"); P.put("screenHeight","1920");
        P.put("cellMcc","460"); P.put("cellMnc","00"); P.put("cellLac","1000"); P.put("cellCid","10000");
    }

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PACKAGE)) return;
        XposedBridge.log(TAG + " 匹配目标包: " + lpparam.packageName);
        loadProfile();
        startProfilePull();
        loadSensorProfile();
        fixOaidCache();
        fixOaidEverywhere();
        XposedBridge.log(TAG + " 使用参数: " + P.get("brand") + " " + P.get("model") + " IMEI=" + P.get("imei"));
        final ClassLoader cl = lpparam.classLoader;

        Class<?> tm = TelephonyManager.class;
        safeHook(tm,"getDeviceId",P.get("imei"));
        safeHook(tm,"getImei",P.get("imei"));
        safeHook(tm,"getSubscriberId",P.get("imsi"));
        safeHook(tm,"getMeid",P.get("imei"));
        safeHook(tm,"getSimSerialNumber",P.get("simSerial"));
        safeHook(tm,"getLine1Number",P.get("phoneNumber"));
        safeHook(tm,"getVoiceMailNumber",P.get("phoneNumber"));
        safeHook(tm,"getNetworkOperator",P.get("operator"));
        safeHook(tm,"getNetworkOperatorName",P.get("operatorName"));
        safeHook(tm,"getSimOperator",P.get("operator"));
        safeHook(tm,"getSimOperatorName",P.get("operatorName"));
        safeHook(tm,"getSimCountryIso",P.get("countryIso"));
        // 身份参数始终来自推送 profile：关闭「屏蔽本地模拟器识别」只影响模拟器探测/UI 形态，
        // 不能把 SIM/PhoneType 等指纹退回模拟器真实值。
        safeHook(tm,"getSimState",parseIntSafe(P.get("simState"),5));
        safeHook(tm,"getPhoneType",parseIntSafe(P.get("phoneType"),2));
        safeHook(tm,"getPhoneCount",1);
        safeHookHook("android.telephony.TelephonyManager","getActiveModemCount",null,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(1); }
        });
        safeHookHook("android.telephony.TelephonyManager","getSupportedModemCount",null,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(1); }
        });
        // Android 10+ 多卡重载（slot 0 = 唯一卡槽）。只覆盖 no-arg 会漏掉 getImei(0)/getDeviceId(0) 等取值路径。
        hookTelephonySlot(tm,"getDeviceId",P.get("imei"));
        hookTelephonySlot(tm,"getImei",P.get("imei"));
        hookTelephonySlot(tm,"getMeid",P.get("imei"));
        hookTelephonySlot(tm,"getSubscriberId",P.get("imsi"));
        hookTelephonySlot(tm,"getSimSerialNumber",P.get("simSerial"));
        hookTelephonySlot(tm,"getLine1Number",P.get("phoneNumber"));
        hookTelephonySlot(tm,"getVoiceMailNumber",P.get("phoneNumber"));
        hookTelephonySlot(tm,"getDeviceSoftwareVersion","1");
        hookTelephonySlot(tm,"getSimOperator",P.get("operator"));
        hookTelephonySlot(tm,"getSimOperatorName",P.get("operatorName"));
        hookTelephonySlot(tm,"getSimCountryIso",P.get("countryIso"));
        hookTelephonySlot(tm,"getSimState",String.valueOf(parseIntSafe(P.get("simState"),5)));
        // 数据网络/语音网络类型：模拟器经常返回 UNKNOWN(0)，真机旗舰至少是 LTE(13)。
        final int networkType=parseIntSafe(P.get("networkType"),13);
        safeHook(tm,"getNetworkType",networkType);
        safeHook(tm,"getDataNetworkType",networkType);
        safeHook(tm,"getVoiceNetworkType",parseIntSafe(P.get("voiceNetworkType"),networkType));
        safeHook(tm,"getDataState",2);   // TelephonyManager.DATA_CONNECTED
        safeHook(tm,"getCallState",0);   // TelephonyManager.CALL_STATE_IDLE
        safeHook(tm,"getDeviceSoftwareVersion","1");
        // 补多卡/ICC 身份 getter：方法可能存在性差异，逐个 try-catch，不影响其它 hook
        try { safeHook(tm,"getIccid",P.get("iccid")); } catch(Throwable ignore){}
        try { safeHook(tm,"getIccSerialNumber",P.get("iccid")); } catch(Throwable ignore){}
        try { safeHook(tm,"getNetworkCountryIso",P.get("countryIso")); } catch(Throwable ignore){}
        try {
            XposedHelpers.findAndHookMethod(tm,"getPhoneTypeForSlot",int.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(parseIntSafe(P.get("phoneType"),1)); }
            });
        } catch(Throwable ignore){}
        // profile 无 msisdn/serviceState 字段：只只读观测，不改写返回值
        String[] obs={"getServiceState","getMsisdn"};
        for(final String mn:obs){
            try{
                XposedHelpers.findAndHookMethod(tm,mn,new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try{ Object r=p.getResult(); XposedBridge.log(TAG+" TEL_OBSERVE "+mn+" resultType="+(r==null?"null":r.getClass().getSimpleName())+" argc="+(p.args==null?0:p.args.length)); }catch(Throwable ignore){}
                    }
                });
                XposedBridge.log(TAG+" OK: TEL_OBSERVE "+mn);
            }catch(Throwable ignore){ XposedBridge.log(TAG+" SKIP: TEL_OBSERVE "+mn); }
        }

        safeSetStatic(Build.class,"MODEL",identityOr("model",""));
        safeSetStatic(Build.class,"BRAND",identityOr("brand",""));
        safeSetStatic(Build.class,"DEVICE",identityOr("device",""));
        safeSetStatic(Build.class,"PRODUCT",identityOr("product",""));
        safeSetStatic(Build.class,"BOARD",identityOr("board",""));
        safeSetStatic(Build.class,"HARDWARE",identityOr("hardware",""));
        safeSetStatic(Build.class,"BOOTLOADER",identityOr("bootloader","unknown"));
        safeSetStatic(Build.class,"FINGERPRINT",identityOr("fingerprint",""));
        safeSetStatic(Build.class,"SERIAL",identityOr("serial",""));
        safeSetStatic(Build.class,"ID",identityOr("buildId",""));
        safeSetStatic(Build.class,"DISPLAY",identityOr("buildId",""));
        safeSetStatic(Build.class,"TYPE","user");
        safeSetStatic(Build.class,"TAGS","release-keys");
        safeSetStatic(Build.class,"USER",buildUserValue());
        safeSetStatic(Build.class,"HOST",buildHostValue());
        safeSetStatic(Build.class,"MANUFACTURER",identityOr("brand",""));
        safeSetStatic(Build.class,"RADIO",identityOr("baseband",""));
        safeSetStatic(Build.class,"CHARACTERISTICS",characteristicsValue());
        // Build.SOC_*（API31+）/分区 SKU：模拟器多为空或 ranch u/AOSP，统一由 profile 派生。
        safeSetStatic(Build.class,"SOC_MODEL",socModelValue());
        safeSetStatic(Build.class,"SOC_MANUFACTURER",socManufacturerValue());
        safeSetStatic(Build.class,"SKU",identityOr("sku","unknown"));
        safeSetStatic(Build.class,"ODM_SKU",identityOr("odmSku","unknown"));
        String abi=identityOr("cpuAbi","arm64-v8a");
        safeSetStatic(Build.class,"CPU_ABI",abi);
        String abi2="armeabi-v7a";
        if("armeabi-v7a".equals(abi))abi2="armeabi";
        safeSetStatic(Build.class,"CPU_ABI2",abi2);
        // SUPPORTED_ABIS/SUPPORTED_32_BIT_ABIS/SUPPORTED_64_BIT_ABIS 是 String[]，旧代码只改 CPU_ABI 会留下 x86 列表。
        safeSetStatic(Build.class,"SUPPORTED_ABIS",abiArray(identityOr("cpuAbiList",abi+",armeabi-v7a,armeabi")));
        safeSetStatic(Build.class,"SUPPORTED_32_BIT_ABIS",abiArray("armeabi-v7a,armeabi"));
        safeSetStatic(Build.class,"SUPPORTED_64_BIT_ABIS",abiArray("arm64-v8a"));
        if(P.get("incremental")!=null&&!P.get("incremental").isEmpty())safeSetStatic(android.os.Build.VERSION.class,"INCREMENTAL",P.get("incremental"));
        safeSetStatic(android.os.Build.VERSION.class,"RELEASE",identityOr("release",""));
        safeSetStatic(android.os.Build.VERSION.class,"RELEASE_OR_CODENAME",identityOr("release",""));
        safeSetStatic(android.os.Build.VERSION.class,"RELEASE_OR_PREVIEW_DISPLAY",identityOr("release",""));
        safeSetStatic(android.os.Build.VERSION.class,"CODENAME","REL");
        safeSetStatic(android.os.Build.VERSION.class,"SECURITY_PATCH",securityPatchValue());
        safeSetStatic(android.os.Build.VERSION.class,"PREVIEW_SDK_INT",0);
        // Build.getRadioVersion()/getSerial() 在部分版本直接读系统属性，静态字段之外再挂 getter。
        hookStaticReturn(Build.class,"getRadioVersion",identityOr("baseband",""));
        hookStaticReturn(Build.class,"getSerial",identityOr("serial",""));

        safeHookHook("android.provider.Settings$Secure","getString",null,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                String n=(String)p.args[1];
                if("android_id".equals(n)) p.setResult(P.get("androidId"));
                else if("bluetooth_address".equals(n)) p.setResult(P.get("macBt"));
            }
        }, android.content.ContentResolver.class, String.class);

        safeHook(WifiInfo.class,"getMacAddress",identityOr("macWifi",""));
        // BSSID 是路由器 MAC，不能与设备自身 macWifi 相同（旧实现两者同值，属于可关联的假指纹）。
        safeHook(WifiInfo.class,"getBSSID",identityOr("bssid",identityOr("macWifi","")));
        String ssidRaw=P.get("wifiSsid");
        safeHook(WifiInfo.class,"getSSID",(ssidRaw==null||ssidRaw.isEmpty())?"<unknown ssid>":("\""+ssidRaw+"\""));
        safeHook(WifiInfo.class,"getLinkSpeed",parseIntSafe(P.get("linkSpeed"),866));
        safeHook(WifiInfo.class,"getFrequency",parseIntSafe(P.get("wifiFrequency"),5180));
        safeHook(WifiInfo.class,"getRssi",parseIntSafe(P.get("wifiRssi"),-47));
        safeHook(BluetoothAdapter.class,"getAddress",identityOr("macBt",""));
        safeHook(BluetoothAdapter.class,"getName",identityOr("bluetoothName",identityOr("model","Android")));
        safeHook(BluetoothDevice.class,"getAddress",identityOr("macBt",""));

        safeHook(java.net.NetworkInterface.class,"getHardwareAddress",new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                try{
                    Object self=p.thisObject;
                    if(self!=null){
                        String name=((java.net.NetworkInterface)self).getName();
                        if("lo".equals(name)){p.setResult(null);return;}
                    }
                }catch(Throwable ignore){}
                String mac=P.get("macWifi"); String[] a=mac.split(":"); byte[] b=new byte[6];
                for(int i=0;i<6&&i<a.length;i++) b[i]=(byte)Integer.parseInt(a[i],16);
                p.setResult(b);
            }
        });

        // SystemProperties 一参/两参 get 无条件安装：全部读路径统一映射 profile，不受 antiEmu 门控。
        safeHookHook("android.os.SystemProperties","get",cl,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                if(p.args==null||p.args.length<1||!(p.args[0] instanceof String))return;
                String v=systemPropertyValue((String)p.args[0]);
                if(v!=null)p.setResult(v);
            }
        }, String.class);
        safeHookHook("android.os.SystemProperties","get",cl,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                if(p.args==null||p.args.length<1||!(p.args[0] instanceof String))return;
                String v=systemPropertyValue((String)p.args[0]);
                if(v!=null)p.setResult(v);
            }
        }, String.class, String.class);

        // [已禁用] 无条件 Display.getMetrics hook 会篡改 UI 布局输入，违反"只改呈现字符串"边界。
        // 显示上报仍由 sanitize 中 width/height/density 的 replaceNum 字符串替换负责；DISPLAY_PROBE 只读日志保留。

        try{ XposedBridge.log(TAG+" TEL_OBSERVE cellProfile mccLen="+(P.get("cellMcc")==null?0:P.get("cellMcc").length())+" mncLen="+(P.get("cellMnc")==null?0:P.get("cellMnc").length())+" lacLen="+(P.get("cellLac")==null?0:P.get("cellLac").length())+" cidLen="+(P.get("cellCid")==null?0:P.get("cellCid").length())); }catch(Throwable ignore){}
        hookTelephonyCells(cl);

        hookOaid(cl);
        hookJni(cl);
        hookMobSecToken(cl);
        hookUrlOaid();
        hookResponseCapture(cl);
        hookNetResponseBody(cl);
        hookOkHttpFields(cl);
        hookHideSuPaths(cl);
        if (new File(PM_OBSERVE_FLAG).exists()) hookObserveApis(cl);
        // 呈现/性能 getter 是无布局副作用的只读指纹：默认常开；enable_mid_presentation_spoof 仅保留旧开关兼容。
        hookMidPresentation(cl);
        boolean fullDisplay = new File(FULL_DISPLAY_FLAG).exists();
        XposedBridge.log(TAG + " 全量显示参数接管=" + (fullDisplay ? "开启" : "关闭"));
        if (fullDisplay) hookFullDisplay(cl);
        boolean antiEmu = isAntiEmuEnabled();
        XposedBridge.log(TAG + " 反模拟器识别=" + (antiEmu ? "开启" : "关闭"));
        if (antiEmu) {
            hookEmulatorCheck(cl);
            hookExtraEmulatorChecks(cl);
            hookAntiDetectionExtras(cl);
        }
        hookOnePass(cl);
        hookMobsecDeviceSources(cl);
        hookJavaRuntimeFingerprint(cl);
        hookGraphicsFingerprint(cl);
        hookMemoryFingerprint(cl);
        hookUiTabletClassification(cl);
        hookRuntime(cl);
        hookSensorManager(cl);

        if (antiEmu) {
            XC_MethodHook fileHook=new XC_MethodHook(){
                @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    File f=(File)p.thisObject; String path=f.getPath();
                    for(String s:SU_PATHS) if(path.equals(s)){p.setResult(false);return;}
                }
            };
            safeHook(File.class,"exists",fileHook);
            safeHook(File.class,"isFile",fileHook);
            safeHook(Debug.class,"isDebuggerConnected",false);
            safeHook(Debug.class,"waitingForDebugger",false);
        }
        XposedBridge.log(TAG+" 所有硬件 Hook 已注入到 "+lpparam.packageName);
    }

    /** 抓取登录/注册接口的服务端响应体，用于定位风险码来源 */
    private void hookResponseCapture(ClassLoader cl) {
        // 网易云登录响应/错误经过 BI Log：抓 onLog/onError 的字符串
        String[] logClasses = {
            "com.netease.cloudmusic.log.bilog.LoggerListenerWrapper",
            "com.netease.cloudmusic.log.bilog.b",
        };
        for (String cn : logClasses) {
            try {
                Class<?> c = XposedHelpers.findClass(cn, cl);
                XposedBridge.hookAllMethods(c, "onLog", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            if (p.args != null && p.args.length > 0 && p.args[0] instanceof String) {
                                String s = (String) p.args[0];
                                if (s.length() > 1500) s = s.substring(0, 1500);
                                XposedBridge.log(TAG + " BILOG=" + s);
                            }
                        } catch (Throwable ignore) {}
                    }
                });
                XposedBridge.hookAllMethods(c, "onError", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            StringBuilder sb = new StringBuilder("BILOG_ERROR ");
                            if (p.args != null) for (Object o : p.args) if (o != null) sb.append(String.valueOf(o)).append(" | ");
                            String s = sb.toString(); if (s.length() > 1500) s = s.substring(0, 1500);
                            XposedBridge.log(TAG + " " + s);
                        } catch (Throwable ignore) {}
                    }
                });
                XposedBridge.log(TAG + " OK: response capture hook " + cn);
            } catch (Throwable t) { XposedBridge.log(TAG + " SKIP response capture " + cn + ": " + t.getMessage()); }
        }
    }

    /** libnetdev::IsRoot/IsMagisk 通过 JNI CallBooleanMethod(File.exists) 检查 su 路径；让这些路径返回不存在 */
    /** 把 DisplayMetrics 统一改成 profile 显示值（真实显示不动，仅 App 进程内读取值）。 */
    private void applyProfileMetrics(android.util.DisplayMetrics m) {
        try {
            m.density=Float.parseFloat(P.get("displayDensity"))/160f;
            m.densityDpi=Integer.parseInt(P.get("displayDensity"));
            m.scaledDensity=m.density;
            m.widthPixels=Integer.parseInt(P.get("screenWidth"));
            m.heightPixels=Integer.parseInt(P.get("screenHeight"));
            m.xdpi=m.ydpi=(float)Integer.parseInt(P.get("displayDensity"));
        } catch(Throwable ignore) {}
    }

    /** G1 Display.getRealMetrics / G2 WindowMetrics / G3 Resources.getConfiguration：仅在 fullDisplay 开关开启时安装。 */
    private void hookFullDisplay(ClassLoader cl) {
        // G1: Display.getRealMetrics
        try {
            XposedHelpers.findAndHookMethod("android.view.Display", cl, "getRealMetrics", android.util.DisplayMetrics.class,
                new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try { if (p.args!=null && p.args.length>0 && p.args[0]!=null) applyProfileMetrics((android.util.DisplayMetrics)p.args[0]); } catch(Throwable ignore){}
                    }
                });
            XposedBridge.log(TAG+" OK: Display.getRealMetrics");
        } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: Display.getRealMetrics"); }

        // G2: WindowMetrics.getBounds / getDensity（精确无参签名，返回类型校验后才替换）
        try {
            Class<?> c = XposedHelpers.findClass("android.view.WindowMetrics", cl);
            final int w = Integer.parseInt(P.get("screenWidth"));
            final int h = Integer.parseInt(P.get("screenHeight"));
            final int d = Integer.parseInt(P.get("displayDensity"));
            try {
                XposedHelpers.findAndHookMethod(c, "getBounds", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            Object r = p.getResult();
                            if (r instanceof android.graphics.Rect) p.setResult(new android.graphics.Rect(0,0,w,h));
                        } catch(Throwable ignore){}
                    }
                });
                XposedBridge.log(TAG+" OK: WindowMetrics.getBounds");
            } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: WindowMetrics.getBounds"); }
            try {
                XposedHelpers.findAndHookMethod(c, "getDensity", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            Object r = p.getResult();
                            if (r instanceof Integer) p.setResult(d);
                        } catch(Throwable ignore){}
                    }
                });
                XposedBridge.log(TAG+" OK: WindowMetrics.getDensity");
            } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: WindowMetrics.getDensity"); }
        } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: WindowMetrics class"); }

        // G3: Resources.getConfiguration（改副本，不污染 Resources 内部真实对象）
        try {
            XposedHelpers.findAndHookMethod("android.content.res.Resources", cl, "getConfiguration", new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object r = p.getResult();
                        if (!(r instanceof android.content.res.Configuration)) return;
                        android.content.res.Configuration orig = (android.content.res.Configuration) r;
                        android.content.res.Configuration copy = new android.content.res.Configuration(orig);
                        int d = Integer.parseInt(P.get("displayDensity"));
                        int w = Integer.parseInt(P.get("screenWidth"));
                        int h = Integer.parseInt(P.get("screenHeight"));
                        copy.densityDpi=d;
                        copy.screenWidthDp=Math.round(w/(d/160f));
                        copy.screenHeightDp=Math.round(h/(d/160f));
                        copy.smallestScreenWidthDp=Math.min(copy.screenWidthDp,copy.screenHeightDp);
                        copy.screenLayout=(copy.screenLayout & ~android.content.res.Configuration.SCREENLAYOUT_SIZE_MASK)|android.content.res.Configuration.SCREENLAYOUT_SIZE_NORMAL;
                        copy.screenLayout=(copy.screenLayout & ~android.content.res.Configuration.SCREENLAYOUT_LONG_MASK)|android.content.res.Configuration.SCREENLAYOUT_LONG_NO;
                        p.setResult(copy);
                    } catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: Resources.getConfiguration");
        } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: Resources.getConfiguration"); }
    }

    /** P2(收紧)+P3: 只读观测——Location 与 PackageManager 只记录方法名/参数个数/返回类型信息，不打印值、不改返回值、不伪造签名。 */
    /** 中风险呈现覆盖 + 只读观测：独立 flag 控制，默认关闭；A 覆盖字符串/呈现 getter，B 只观测不 setResult。 */
    private void midProfileGetter(Class<?> c, final String method, final String key) {
        try {
            XposedBridge.hookAllMethods(c, method, new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object r = p.getResult();
                        String v = P.get(key);
                        // 旧档案没有 CPU/存储派生字段时，从同一 profile 的机型规格补齐，绝不回落模拟器真实值。
                        if (v == null || v.isEmpty()) {
                            if ("cpuCores".equals(key)) v = cpuCoresValue();
                            else if ("cpuMaxFreq".equals(key)) v = cpuMaxFreqValue();
                            else if ("cpuMinFreq".equals(key)) v = cpuMinFreqValue();
                            else if ("totalStorage".equals(key)) v = totalStorageValue();
                            else if ("availableStorage".equals(key)) v = availableStorageValue();
                        }
                        if (v == null || v.isEmpty()) {
                            if ("totalStorage".equals(key) || "availableStorage".equals(key))
                                XposedBridge.log(TAG+" STORAGE_PROFILE_MISSING keep original");
                            XposedBridge.log(TAG+" MID_OBSERVE "+method+" resultType="+(r==null?"null":r.getClass().getSimpleName())+" argc="+(p.args==null?0:p.args.length)+" noProfile");
                            return;
                        }
                        if (r instanceof Long) p.setResult(Long.parseLong(v));
                        else if (r instanceof Integer) p.setResult(Integer.parseInt(v));
                        else if (r instanceof String) p.setResult(v);
                        else XposedBridge.log(TAG+" MID_OBSERVE "+method+" resultType="+r.getClass().getSimpleName()+" argc="+(p.args==null?0:p.args.length)+" unknownType");
                    } catch (Throwable ignore) {}
                }
            });
            XposedBridge.log(TAG+" OK: MID getter "+method);
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID getter "+method); }
    }

    private void midObserve(ClassLoader cl, String className, String[] methods) {
        try {
            Class<?> c = XposedHelpers.findClass(className, cl);
            for (final String mn : methods) {
                try {
                    XposedBridge.hookAllMethods(c, mn, new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            try {
                                Object r = p.getResult();
                                StringBuilder sb=new StringBuilder(" MID_OBSERVE ").append(mn)
                                    .append(" argc=").append(p.args==null?0:p.args.length)
                                    .append(" resultType=").append(r==null?"null":r.getClass().getSimpleName());
                                if (r instanceof java.util.List) sb.append(" size=").append(((java.util.List)r).size());
                                XposedBridge.log(TAG+sb.toString());
                            } catch (Throwable ignore) {}
                        }
                    });
                    XposedBridge.log(TAG+" OK: MID_OBSERVE "+mn);
                } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID_OBSERVE "+mn); }
            }
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID_OBSERVE class "+className); }
    }

    private void hookMidPresentation(ClassLoader cl) {
        // A1: WebSettings 是抽象类，Xposed 不能直接 hook。改在 WebView.getSettings() 返回后对其具体实现类
        // （如 com.android.webview.chromium.ContentSettingsAdapter）动态安装 UA 字符串覆盖。
        try {
            XposedBridge.hookAllMethods(android.webkit.WebView.class, "getSettings", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object settings=p.getResult();
                        if(settings==null)return;
                        Class<?> impl=settings.getClass();
                        if(HOOKED_WEB_SETTINGS_CLASSES.add(impl)){
                            XposedBridge.hookAllMethods(impl,"getUserAgentString",webSettingsUaHook());
                            XposedBridge.log(TAG+" OK: MID WebSettings.getUserAgentString (impl="+impl.getName()+")");
                        }
                    } catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: MID WebView.getSettings -> concrete UA hook installed");
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID WebSettings.getUserAgentString - "+t.getMessage()); }
        // A2: DeviceInfo 5 getter（profile 优先，缺值/不可解析透传 + OBSERVE）
        try {
            Class<?> c = cl.loadClass("com.netease.mam.agent.performance.common.DeviceInfo");
            midProfileGetter(c, "getMaxCpuFreq", "cpuMaxFreq");
            midProfileGetter(c, "getMinCpuFreq", "cpuMinFreq");
            midProfileGetter(c, "getNumCores", "cpuCores");
            midProfileGetter(c, "getTotalInnerStorage", "totalStorage");
            midProfileGetter(c, "getAvailableInnerStorage", "availableStorage");
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID DeviceInfo class"); }
        // B 组是高频诊断日志，仅在显式开启旧观测开关时注册，常开模式保持低开销。
        if(!new File(MID_PRESENTATION_FLAG).exists())return;
        // B: 只观测，绝不 setResult
        midObserve(cl, "android.telephony.SubscriptionManager", new String[]{"getActiveSubscriptionInfoList","getActiveSubscriptionInfo"});
        midObserve(cl, "android.net.ConnectivityManager", new String[]{"getActiveNetworkInfo","getAllNetworkInfo","getNetworkCapabilities"});
        midObserve(cl, "android.nfc.NfcAdapter", new String[]{"getDefaultAdapter","isEnabled"});
        // BatteryManager.getIntProperty(int): 记 id，不记值
        try {
            Class<?> bm = XposedHelpers.findClass("android.os.BatteryManager", cl);
            XposedBridge.hookAllMethods(bm, "getIntProperty", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object r=p.getResult();
                        int id=(p.args!=null&&p.args.length>0&&p.args[0] instanceof Integer)?(Integer)p.args[0]:-1;
                        XposedBridge.log(TAG+" MID_OBSERVE getIntProperty id="+id+" argc="+(p.args==null?0:p.args.length)+" resultType="+(r==null?"null":r.getClass().getSimpleName()));
                    } catch (Throwable ignore) {}
                }
            });
            XposedBridge.log(TAG+" OK: MID_OBSERVE getIntProperty");
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID_OBSERVE getIntProperty"); }
        // PackageManager.getPackageInfo: 记 flags，不碰 firstInstallTime
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            XposedBridge.hookAllMethods(apm, "getPackageInfo", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object r=p.getResult();
                        int flags=(p.args!=null&&p.args.length>1&&p.args[1] instanceof Integer)?(Integer)p.args[1]:-1;
                        XposedBridge.log(TAG+" MID_OBSERVE getPackageInfo argc="+(p.args==null?0:p.args.length)+" resultType="+(r==null?"null":r.getClass().getSimpleName())+" flags="+flags);
                    } catch (Throwable ignore) {}
                }
            });
            XposedBridge.log(TAG+" OK: MID_OBSERVE getPackageInfo");
        } catch (Throwable t) { XposedBridge.log(TAG+" SKIP: MID_OBSERVE getPackageInfo"); }
    }

    private void hookObserveApis(ClassLoader cl) {
        if (!new File("/data/local/tmp/enable_pm_observe").exists()) return;
        // P2: LocationManager.getLastKnownLocation(String) 只读日志，不造坐标
        try {
            Class<?> lm = XposedHelpers.findClass("android.location.LocationManager", cl);
            XposedHelpers.findAndHookMethod(lm, "getLastKnownLocation", String.class, new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    try { XposedBridge.log(TAG + " LOC_OBSERVE getLastKnownLocation argc=" + (p.args == null ? 0 : p.args.length)); } catch (Throwable ignore) {}
                }
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try { Object r = p.getResult(); XposedBridge.log(TAG + " LOC_OBSERVE getLastKnownLocation resultType=" + (r == null ? "null" : r.getClass().getSimpleName())); } catch (Throwable ignore) {}
                }
            });
            XposedBridge.log(TAG + " OK: Location observe");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: Location observe"); }
        // P3: ApplicationPackageManager 只读观测，不改返回值/不伪造 installer/签名
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            String[] methods = {"getInstalledPackages", "getInstalledApplications", "getPackageInfo", "getInstallerPackageName", "checkSignatures"};
            for (final String mn : methods) {
                try {
                    XposedBridge.hookAllMethods(apm, mn, new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            try {
                                Object r = p.getResult();
                                String info = (r == null) ? "null" : r.getClass().getSimpleName();
                                XposedBridge.log(TAG + " PM_OBSERVE " + mn + " argc=" + (p.args == null ? 0 : p.args.length) + " resultType=" + info);
                            } catch (Throwable ignore) {}
                        }
                    });
                    XposedBridge.log(TAG + " OK: PM observe " + mn);
                } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: PM observe " + mn); }
            }
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: PM observe class"); }
    }

    private void hookHideSuPaths(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(java.io.File.class, "exists",
                new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            Object self = p.thisObject;
                            String path = String.valueOf(XposedHelpers.callMethod(self, "getPath"));
                            if (path == null) return;
                            String low = path.toLowerCase();
                            if (low.equals("/bin/su") || low.equals("/sbin/su") || low.equals("/system/bin/su") ||
                                low.equals("/system/xbin/su") || low.equals("/system/bin/magisk") ||
                                low.contains("magisk.db") || low.endsWith("/su")) {
                                XposedBridge.log(TAG + " HIDDEN-SU-PATH " + path);
                                p.setResult(false);
                            }
                        } catch (Throwable ignore) {}
                    }
                });
            XposedBridge.log(TAG + " OK: hide su paths hook");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP hide su paths: " + t.getMessage()); }
    }

    /** 抓取易盾 WatchMan/NEDevice/NTESCSDevice 的 getToken 返回值，定位 checkToken 来源 */
    private void hookMobSecToken(ClassLoader cl) {
        String[][] tgts = {
            {"com.netease.mobsec.WatchMan","getToken"},
            {"com.netease.mobsec.xs.NEDevice","getToken"},
            {"com.netease.mobsec.xs.NTESCSDevice","getToken"},
        };
        for (String[] t : tgts) {
            try {
                Class<?> c = cl.loadClass(t[0]);
                XposedBridge.hookAllMethods(c, t[1], new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            Object r = p.getResult();
                            String s = String.valueOf(r);
                            if (s.length() > 300) s = s.substring(0,300);
                            XposedBridge.log(TAG + " MOBSEC_TOKEN " + t[0] + "." + t[1] + " => " + s);
                        } catch (Throwable ignore) {}
                    }
                });
                XposedBridge.log(TAG + " OK: mobsec token hook " + t[0]);
            } catch (Throwable e) { XposedBridge.log(TAG + " SKIP mobsec " + t[0] + ": " + e.getMessage()); }
        }
        // Result.getToken / WatchManResult.getCode,getMsg: 暴露易盾实际 token 与风险码
        String[][] getters = {
            {"com.netease.mobsec.xs.network.Result","getToken"},
            {"com.netease.mobsec.WatchManResult","getCode"},
            {"com.netease.mobsec.WatchManResult","getMsg"}
        };
        for (String[] g : getters) {
            try {
                Class<?> c = cl.loadClass(g[0]);
                XposedBridge.hookAllMethods(c, g[1], new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try { Object r=p.getResult(); String s=String.valueOf(r);
                            if(s.length()>300) s=s.substring(0,300);
                            XposedBridge.log(TAG + " MOBSEC_RESULT " + g[1] + " => " + s);
                        } catch (Throwable ignore) {}
                    }
                });
            } catch (Throwable ignore) {}
        }
    }

    /** 抓取网络响应体：hook OkHttp ResponseBody.string() 与网易云响应记录构造，定位登录拦截的服务端返回 */
    private void hookNetResponseBody(ClassLoader cl) {
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("okhttp3.ResponseBody", cl), "string",
                new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            Object r = p.getResult();
                            if (r instanceof String) {
                                String s = (String) r;
                                if (s.length() > 4000) s = s.substring(0, 4000);
                                XposedBridge.log(TAG + " RESP_BODY=" + s);
                            }
                        } catch (Throwable ignore) {}
                    }
                });
            XposedBridge.log(TAG + " OK: net response body hook");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP net response body: " + t.getMessage()); }
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("com.netease.cloudmusic.network.utils.ResponseBasic", cl), "<init>",
                new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try {
                            StringBuilder sb = new StringBuilder(" RESP_BASIC ");
                            if (p.args != null) for (Object o : p.args) {
                                if (o == null) { sb.append("null | "); continue; }
                                String v = String.valueOf(o); if (v.length() > 500) v = v.substring(0, 500);
                                sb.append(v).append(" | ");
                            }
                            XposedBridge.log(TAG + sb.toString());
                        } catch (Throwable ignore) {}
                    }
                });
            XposedBridge.log(TAG + " OK: ResponseBasic hook");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP ResponseBasic: " + t.getMessage()); }
    }


    /** 只读字段可观测：只记录 URL path/query 参数名与 value 长度、header 名与 value 长度，绝不记录任何值原文。 */
    private void hashProbeHeader(String name, Object vo) {
        try {
            if (name == null || vo == null) return;
            boolean hit = false;
            for (String key : HASH_PROBE_HEADERS) { if (key.equalsIgnoreCase(name)) { hit = true; break; } }
            if (!hit) return;
            long now = System.currentTimeMillis();
            Long last = HASH_PROBE_AT.get(name);
            if (last != null && now - last < 2000L) return;
            HASH_PROBE_AT.put(name, now);
            String vs = String.valueOf(vo);
            byte[] dig = java.security.MessageDigest.getInstance("SHA-256").digest(vs.getBytes("UTF-8"));
            StringBuilder hs = new StringBuilder();
            for (int j = 0; j < dig.length && hs.length() < 6; j++) hs.append(String.format("%02x", dig[j] & 0xff));
            XposedBridge.log(TAG + " HASH_PROBE name=" + name + " len=" + vs.length() + " sha6=" + hs.substring(0, 6));
        } catch (Throwable ignore) {}
    }

    private void hookOkHttpFields(ClassLoader cl) {
        try {
            Class<?> builder = XposedHelpers.findClass("okhttp3.Request$Builder", cl);
            XposedHelpers.findAndHookMethod(builder, "build", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try {
                        Object req = p.getResult();
                        if (req == null) return;
                        StringBuilder sb = new StringBuilder(" REQ_FIELDS=");
                        try {
                            Object url = XposedHelpers.callMethod(req, "url");
                            String us = String.valueOf(url);
                            int q = us.indexOf('?');
                            sb.append("path=").append(q >= 0 ? us.substring(0, q) : us);
                            if (q >= 0) {
                                sb.append(" query=");
                                for (String pair : us.substring(q + 1).split("&")) {
                                    int eq = pair.indexOf('=');
                                    String name = eq >= 0 ? pair.substring(0, eq) : pair;
                                    int vlen = eq >= 0 ? pair.length() - eq - 1 : 0;
                                    sb.append(name).append(':').append(vlen).append(',');
                                }
                            }
                        } catch (Throwable ignore) {}
                        try {
                            Object headers = XposedHelpers.callMethod(req, "headers");
                            int size = (Integer) XposedHelpers.callMethod(headers, "size");
                            sb.append(" headers=");
                            for (int i = 0; i < size; i++) {
                                String name = String.valueOf(XposedHelpers.callMethod(headers, "name", i));
                                Object vo = XposedHelpers.callMethod(headers, "value", i);
                                hashProbeHeader(name, vo);
                                sb.append(name).append(':').append(vo == null ? 0 : String.valueOf(vo).length()).append(',');
                            }
                        } catch (Throwable ignore) {}
                        String log = sb.toString();
                        if (log.length() > 1500) log = log.substring(0, 1500);
                        XposedBridge.log(TAG + log);
                    } catch (Throwable ignore) {}
                }
            });
            XposedBridge.log(TAG + " OK: okhttp REQ_FIELDS hook");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP okhttp REQ_FIELDS: " + t.getMessage()); }
    }
    /** 全局 URL OAID 替换：hook URL 构造，把任意 oaid 参数替换为 profile 值 */
    private void hookUrlOaid() {
        try {
            XposedHelpers.findAndHookConstructor(java.net.URL.class, String.class,
                new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        if (p.args[0] instanceof String) p.args[0] = replaceUrlOaid((String) p.args[0]);
                    }
                });
            XposedBridge.log(TAG + " OK: URL OAID hook");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP URL OAID hook: " + t.getMessage()); }
    }

    private String replaceUrlOaid(String url) {
        String target = P.get("oaid");
        if (url == null || target == null || !url.contains("oaid")) return url;
        // 纯字符串扫描：把 oaid= 或 oaid%3D 后面的 36 位 UUID 替换为 profile 值
        String[] prefixes = {"oaid=", "oaid%3D", "oaid%3d"};
        for (String pre : prefixes) {
            int from = 0;
            while (true) {
                int i = url.indexOf(pre, from);
                if (i < 0) break;
                int st = i + pre.length();
                int en = st;
                while (en < url.length() && url.charAt(en) != '&' && url.charAt(en) != '"' && url.charAt(en) != '%' && url.charAt(en) != '}') en++;
                String val = url.substring(st, en);
                if (isUuidLike(val) && !val.equals(target)) {
                    url = url.substring(0, st) + target + url.substring(en);
                    from = st + target.length();
                } else {
                    from = en;
                }
            }
        }
        return url;
    }

    private boolean isUuidLike(String s) {
        if (s == null || s.length() != 36) return false;
        for (int i = 0; i < 36; i++) {
            char c = s.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != '-') return false; }
            else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    /** 修正广告 SDK 缓存的 OAID：ad.xml key_oaid 是明文旧值，会导致登录接口泄漏 */
    private void fixOaidCache() {
        String target = P.get("oaid");
        if (target == null || target.isEmpty()) return;
        String[] paths = {
            "/data/data/com.netease.cloudmusic/shared_prefs/ad.xml",
            "/data/data/com.netease.cloudmusic/shared_prefs/ab_test_config.xml"
        };
        for (String path : paths) {
            try {
                File f = new File(path);
                if (!f.exists()) continue;
                String s = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
                String fixed = s.replaceAll("(<string name=\"key_oaid\">)[^<]*(</string>)", "$1" + target + "$2");
                if (!fixed.equals(s)) {
                    Files.write(f.toPath(), fixed.getBytes(StandardCharsets.UTF_8));
                    XposedBridge.log(TAG + " 已修正 OAID 缓存: " + path);
                }
            } catch (Throwable ignore) {}
        }
    }

    /** 全盘字节替换所有缓存中的旧 OAID（MMKV/XML/DB/cookie 中的 UUID 等长，直接替换） */
    private void fixOaidEverywhere() {
        String target = P.get("oaid");
        if (target == null || target.length() != 36) return;
        String[] knownOld = {"23044b6e-aac7-0244-08f2-79e5b56f52d8"};
        File base = new File("/data/data/com.netease.cloudmusic");
        File[] dirs = {new File(base,"shared_prefs"), new File(base,"files/mmkv"), new File(base,"databases"), new File(base,"app_webview/Default")};
        for (String old : knownOld) {
            if (old.equals(target)) continue;
            byte[] from = old.getBytes(StandardCharsets.UTF_8);
            byte[] to = target.getBytes(StandardCharsets.UTF_8);
            if (from.length != to.length) continue;
            for (File dir : dirs) {
                File[] fs = dir.listFiles();
                if (fs == null) continue;
                for (File f : fs) {
                    if (!f.isFile() || f.length() > 20 * 1024 * 1024) continue;
                    try {
                        byte[] data = Files.readAllBytes(f.toPath());
                        boolean hit = false;
                        for (int i = 0; i + from.length <= data.length; i++) {
                            boolean m = true;
                            for (int j = 0; j < from.length; j++) { if (data[i+j] != from[j]) { m = false; break; } }
                            if (m) { System.arraycopy(to, 0, data, i, to.length); hit = true; i += to.length - 1; }
                        }
                        if (hit) {
                            Files.write(f.toPath(), data);
                            XposedBridge.log(TAG + " OAID缓存已修正: " + f.getPath());
                        }
                    } catch (Throwable ignore) {}
                }
            }
        }
    }


    // ===== P1 LSP 端：后台拉取 profile 到独立 pulled.json（零风险验证链路，不改正式 profile/P/sensor）=====
    private void startProfilePull() {
        try {
            File pf = new File(PULL_PORT_FILE);
            if (!pf.exists()) return;
            String raw = new String(Files.readAllBytes(pf.toPath()), StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) return;
            int port = -1;
            if (raw.matches("\\d+")) {
                port = Integer.parseInt(raw);
            } else {
                try {
                    JSONObject jo = new JSONObject(raw);
                    port = jo.optInt("port", -1);
                } catch (Throwable ignore) {}
            }
            if (port < 0) return;
            final int p = port;
            Thread t = new Thread(new Runnable() {
                @Override public void run() { doPull(p); }
            });
            t.setDaemon(true);
            t.start();
        } catch (Throwable t) {
            try { XposedBridge.log(TAG + " PULL_FAIL " + (t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage())); } catch (Throwable ignore) {}
        }
    }

    private void doPull(final int port) {
        java.net.HttpURLConnection conn = null;
        try {
            int idx = (port >= 18080 && port < 18130) ? (port - 18080) : -1;
            if (idx < 0) { XposedBridge.log(TAG + " PULL_FAIL code=idx:" + port); return; }
            java.net.URL url = new java.net.URL("http://127.0.0.1:" + port + "/profile?instance=" + idx);
            conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("GET");
            conn.setInstanceFollowRedirects(false);
            int code = conn.getResponseCode();
            if (code != 200) { XposedBridge.log(TAG + " PULL_FAIL code=" + code); return; }
            java.io.InputStream in = conn.getInputStream();
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n, total = 0;
            final int LIMIT = 2 * 1024 * 1024;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > LIMIT) {
                    XposedBridge.log(TAG + " PULL_FAIL body>2MB, drop");
                    in.close();
                    return;
                }
                bos.write(buf, 0, n);
            }
            in.close();
            byte[] body = bos.toByteArray();
            int len = body.length;
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(body);
            StringBuilder hs = new StringBuilder();
            for (int i = 0; i < 3; i++) hs.append(String.format("%02x", digest[i] & 0xff));
            String hash6 = hs.toString();
            File tmp = new File(PULLED_FILE + ".tmp");
            Files.write(tmp.toPath(), body);
            File dst = new File(PULLED_FILE);
            if (!tmp.renameTo(dst)) { XposedBridge.log(TAG + " PULL_FAIL rename"); return; }
            XposedBridge.log(TAG + " PULL_OK idx=" + idx + " len=" + len + " hash6=" + hash6);
        } catch (Throwable t) {
            try { XposedBridge.log(TAG + " PULL_FAIL " + (t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage())); } catch (Throwable ignore) {}
        } finally {
            if (conn != null) { try { conn.disconnect(); } catch (Throwable ignore) {} }
        }
    }

    private void loadProfile() {
        try {
            File f=new File(PROFILE_PATH);
            if(!f.exists()){XposedBridge.log(TAG+" profile 不存在，使用默认参数");return;}
            String j=new String(Files.readAllBytes(f.toPath()),StandardCharsets.UTF_8);
            j=j.replace("{","").replace("}","").replace("\"","");
            String[] lines=j.split("\n");
            for(String line:lines){
                int c=line.indexOf(':'); if(c<=0)continue;
                String k=line.substring(0,c).trim().replace(",","");
                String v=line.substring(c+1).trim().replace(",","");
                if(k.isEmpty()||v.isEmpty()||"null".equals(v))continue;
                P.put(k,v);
            }
            XposedBridge.log(TAG+" 已加载 profile: "+PROFILE_PATH);
        } catch(Throwable t){XposedBridge.log(TAG+" 读取 profile 失败: "+t.getMessage());}
    }

    // ===== 传感器规格/读数（2026-12-09）：type -> [name,vendor,resolution,maxRange,minDelay,power] =====
    private static final Map<Integer, Object[]> SENSOR_SPECS = new HashMap<>();
    // type -> 基准值数组 / 噪声幅度
    private static final Map<Integer, float[]> SENSOR_BASE = new HashMap<>();
    private static final Map<Integer, Float> SENSOR_NOISE = new HashMap<>();
    private static final Set<Integer> SENSOR_TYPES = new HashSet<>();
    // 2026-12-09: 已 hook 的 SensorEventListener 具体实现类，避免 registerListener
    // 多次注册同一类实例时重复 hook 抛异常/刷日志（线程安全，多线程注册也可能并发）。
    private static final Set<Class<?>> HOOKED_SENSOR_LISTENER_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<Class<?>, Boolean>());

    /** 读 /data/local/tmp/lsp_sensor_profile.json（org.json 为 Android framework 自带，无额外依赖）。 */
    private void loadSensorProfile() {
        try {
            File f = new File(SENSOR_PROFILE_PATH);
            if (!f.exists()) { XposedBridge.log(TAG + " sensor profile 不存在，跳过传感器 spoof"); return; }
            JSONObject root = new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
            JSONArray arr = root.optJSONArray("sensors");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject s = arr.getJSONObject(i);
                    int type = s.getInt("type");
                    SENSOR_SPECS.put(type, new Object[]{
                            s.optString("name"), s.optString("vendor"),
                            (float) s.optDouble("resolution", 1.0),
                            (float) s.optDouble("maxRange", 1.0),
                            s.optInt("minDelay", 0), (float) s.optDouble("power", 0.0)});
                    SENSOR_TYPES.add(type);
                }
            }
            JSONObject vals = root.optJSONObject("sensorValues");
            if (vals != null) {
                java.util.Iterator<String> it = vals.keys();
                while (it.hasNext()) {
                    String k = it.next();
                    try {
                        int type = Integer.parseInt(k);
                        JSONObject v = vals.getJSONObject(k);
                        JSONArray base = v.optJSONArray("base");
                        float[] bf = new float[base == null ? 0 : base.length()];
                        if (base != null) for (int i = 0; i < base.length(); i++) bf[i] = (float) base.optDouble(i, 0.0);
                        SENSOR_BASE.put(type, bf);
                        SENSOR_NOISE.put(type, (float) v.optDouble("noise", 0.0));
                    } catch (Throwable ignore) {}
                }
            }
            XposedBridge.log(TAG + " 已加载 sensor profile: " + SENSOR_TYPES.size() + " 类传感器");
        } catch (Throwable t) { XposedBridge.log(TAG + " 读取 sensor profile 失败: " + t.getMessage()); }
    }

    /**
     * SensorManager 层 spoof（2026-12-09）：getter 按 type 返回 profile 规格（不 new Sensor）；
     * getSensorList/getDefaultSensor 反射改真机对象私有字段，失败降级为 getter hook；
     * onSensorChanged 改写 event.values（基准值+小噪声）。全程 try/catch，只 log 不影响启动。
     * 仅 TARGET_PACKAGE 调用（handleLoadPackage 开头包过滤）。
     */
    private void hookSensorManager(final ClassLoader cl) {
        if (SENSOR_TYPES.isEmpty()) return;
        try {
            Class<?> sensorCls = android.hardware.Sensor.class;
            XposedHelpers.findAndHookMethod(sensorCls, "getName", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[0]);
                }
            });
            XposedHelpers.findAndHookMethod(sensorCls, "getVendor", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[1]);
                }
            });
            XposedHelpers.findAndHookMethod(sensorCls, "getResolution", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[2]);
                }
            });
            XposedHelpers.findAndHookMethod(sensorCls, "getMaximumRange", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[3]);
                }
            });
            XposedHelpers.findAndHookMethod(sensorCls, "getMinDelay", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[4]);
                }
            });
            XposedHelpers.findAndHookMethod(sensorCls, "getPower", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object[] o = SENSOR_SPECS.get(((android.hardware.Sensor) p.thisObject).getType());
                    if (o != null) p.setResult(o[5]);
                }
            });
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: Sensor getter hooks - " + t.getMessage()); }

        try {
            XposedHelpers.findAndHookMethod(android.hardware.SensorManager.class, "getSensorList", int.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            retrofitSensorList(p.getResult());
                        }
                    });
            XposedHelpers.findAndHookMethod(android.hardware.SensorManager.class, "getDefaultSensor", int.class,
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            retrofitSensor(p.getResult());
                        }
                    });
            XposedBridge.log(TAG + " OK: SensorManager.getSensorList/getDefaultSensor");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: SensorManager list hooks - " + t.getMessage()); }

        try {
            // 2026-12-09 真机修复：Xposed 不允许 hook 接口抽象方法（原直接 hook
            // SensorEventListener.onSensorChanged 报 "Cannot hook abstract methods"）。
            // 改为 hook SensorManager.registerListener 所有重载，从实参中找出具体 listener
            // 实现类，再 hook 该实现类的 onSensorChanged（非抽象，可 hook）。
            XposedBridge.hookAllMethods(android.hardware.SensorManager.class, "registerListener",
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            if (p.args == null) return;
                            for (Object arg : p.args) {
                                if (arg == null) continue;
                                try {
                                    if (!android.hardware.SensorEventListener.class.isAssignableFrom(arg.getClass())) continue;
                                    Class<?> lc = arg.getClass();
                                    if (HOOKED_SENSOR_LISTENER_CLASSES.contains(lc)) continue;
                                    XposedBridge.hookAllMethods(lc, "onSensorChanged", sensorEventHook());
                                    HOOKED_SENSOR_LISTENER_CLASSES.add(lc);
                                    XposedBridge.log(TAG + " OK: SensorEventListener.onSensorChanged (via registerListener): " + lc.getName());
                                } catch (Throwable ignore) {}
                            }
                        }
                    });
            XposedBridge.log(TAG + " OK: SensorManager.registerListener hook installed");
        } catch (Throwable t) { XposedBridge.log(TAG + " SKIP: registerListener hook - " + t.getMessage()); }
    }

    /** onSensorChanged 的 values 改写逻辑：基准值+小噪声、accuracy=HIGH（供具体 listener 类复用）。 */
    private XC_MethodHook sensorEventHook() {
        return new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                if (p.args == null || p.args.length < 1 || p.args[0] == null) return;
                android.hardware.SensorEvent e = (android.hardware.SensorEvent) p.args[0];
                if (e == null || e.sensor == null) return;
                int type = e.sensor.getType();
                float[] base = SENSOR_BASE.get(type);
                if (base == null) return;
                Float nf = SENSOR_NOISE.get(type);
                float noise = nf == null ? 0f : nf;
                if (e.values != null) {
                    int n = Math.min(e.values.length, base.length);
                    for (int i = 0; i < n; i++) {
                        e.values[i] = base[i] + (noise > 0f ? (float) (Math.random() - 0.5) * 2f * noise : 0f);
                    }
                }
                e.accuracy = android.hardware.SensorManager.SENSOR_STATUS_ACCURACY_HIGH;
            }
        };
    }

    /** 反射改 Sensor 私有字段（各版本字段名不同，逐个 try/catch，失败由 getter hook 兜底）。 */
    private void retrofitSensor(Object sensor) {
        if (sensor == null) return;
        try {
            int type = ((android.hardware.Sensor) sensor).getType();
            Object[] o = SENSOR_SPECS.get(type);
            if (o == null) return;
            safeSetField(sensor, "mName", o[0]);
            safeSetField(sensor, "mVendor", o[1]);
        } catch (Throwable ignore) {}
    }

    private void retrofitSensorList(Object list) {
        if (list == null) return;
        try {
            java.util.List<?> ls = (java.util.List<?>) list;
            for (Object s : ls) retrofitSensor(s);
        } catch (Throwable ignore) {}
    }

    private void safeSetField(Object obj, String field, Object val) {
        try { XposedHelpers.setObjectField(obj, field, val); } catch (Throwable ignore) {}
    }

    private void hookOaid(ClassLoader cl) {
        // MSA OAID SDK 的 native 方法 com.bun.miitmdid.e.b() 在 houdini x86_64 下
        // 动态注册失败，MdidSdkHelper.<clinit> 抛 UnsatisfiedLinkError 触发风控拦截。
        // 用 replacement 替掉这个 native 方法，返回 0（初始化成功路径），消除崩溃链。
        // stub 掉 MSA SDK 在 houdini 下动态注册失败的所有 native 方法，
        // 避免 UnsatisfiedLinkError -> MdidSdkHelper.<clinit> 崩溃 -> 风控拦截。
        String[][] msaStubs = {
            {"com.bun.miitmdid.e", "b"},
            {"com.bun.miitmdid.q0", "a"},
            {"com.bun.miitmdid.q0", "b"},
            {"com.bun.miitmdid.e", "a"}
        };
        for (String[] st : msaStubs) {
            try {
                Class<?> sc = cl.loadClass(st[0]);
                // hook 所有同名重载，返回 0 / false / null 按返回类型
                XposedBridge.hookAllMethods(sc, st[1], new XC_MethodHook(){
                    @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        Class<?> rt = ((java.lang.reflect.Method) p.method).getReturnType();
                        if (rt == int.class || rt == long.class || rt == short.class || rt == byte.class) p.setResult(0);
                        else if (rt == boolean.class) p.setResult(false);
                        else if (rt == void.class) p.setResult(null);
                        else p.setResult(null);
                    }
                });
                XposedBridge.log(TAG + " OK: stub " + st[0] + "." + st[1]);
            } catch (Throwable t) { XposedBridge.log(TAG + " SKIP stub " + st[0] + "." + st[1] + ": " + t.getMessage()); }
        }
        String[] classes={"com.bun.miitmdid.g0","com.bun.miitmdid.m","com.bun.miitmdid.o","com.bun.miitmdid.z",
            "com.bun.miitmdid.pojo.IdSupplierImpl","com.bun.miitmdid.interfaces.IdSupplier"};
        for(String cn:classes){
            try{
                Class<?> c=cl.loadClass(cn);
                XposedHelpers.findAndHookMethod(c,"getOAID",new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(P.get("oaid"));}});
                XposedBridge.log(TAG+" OK: OAID-exact "+cn+".getOAID()");
            }catch(Throwable ignore){}
        }
        try{
            XposedHelpers.findAndHookMethod("android.app.SharedPreferencesImpl",cl,"getString",String.class,String.class,
                new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        String k=(String)p.args[0];
                        if(k!=null&&k.toLowerCase().contains("oaid"))p.setResult(P.get("oaid"));
                    }
                });
            XposedBridge.log(TAG+" OK: OAID SharedPreferences 拦截");
        }catch(Throwable t){}
    }

    private void hookJni(ClassLoader cl) {
        String[] classes={"com.aegis.sdk.AegisNative","com.netease.cloudmusic.crypto.caesar.APICryptor",
            "com.netease.cloudmusic.crypto.caesarson.CaesarsonCryptor"};
        for(String cn:classes){
            try{
                Class<?> c=cl.loadClass(cn);
                java.lang.reflect.Method[] ms=c.getDeclaredMethods();
                for(final java.lang.reflect.Method m:ms){
                    try{
                        XposedBridge.hookMethod(m,new XC_MethodHook(){
                            @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                                Object[] a=p.args; if(a==null||a.length==0)return;
                                if(cn.equals("com.aegis.sdk.AegisNative")&&m.getName().equals("encrypt")&&a[0] instanceof String){
                                    String s=sanitize((String)a[0]); a[0]=s;
                                    XposedBridge.log(TAG+" JNI-SANITIZED AegisNative.encrypt");
                                    // 显示宽高密度上报验证：只记录字段名+长度，不打印值
                                    try{
                                        String src=(String)a[0]; String low=src.toLowerCase();
                                        String[] probe={"width","height","density","1316","2832","520","1200","2670"};
                                        for(String key:probe){
                                            int idx=low.indexOf(key);
                                            if(idx>=0){ XposedBridge.log(TAG+" DISPLAY_PROBE "+key+" len="+src.length()+" hitAt="+idx); break; }
                                        }
                                    }catch(Throwable ignore){}
                                }
                                if(cn.equals("com.aegis.sdk.AegisNative")&&m.getName().equals("initializeEngine")){
                                    for(int j=0;j<a.length;j++){ if(a[j] instanceof String) a[j]=sanitizeUserAgent((String)a[j]); }
                                    if(a.length>2 && a[2] instanceof String) a[2]=sanitizeInitParam2((String)a[2]);
                                    XposedBridge.log(TAG+" JNI-SANITIZED AegisNative.initializeEngine UA+MAC");
                                }
                                StringBuilder sb=new StringBuilder();
                                for(int i=0;i<a.length;i++){
                                    Object v=a[i];
                                    if(v instanceof String){String x=(String)v;if(x.length()>4000)x=x.substring(0,4000)+"...";sb.append("[").append(i).append("]Str=").append(x).append(" ");}
                                    else sb.append("[").append(i).append("]").append(v==null?"null":v.getClass().getSimpleName()).append(" ");
                                }
                                XposedBridge.log(TAG+" JNI-CALL "+cn+"."+m.getName()+"("+sb+")");
                            }
                        });
                        XposedBridge.log(TAG+" OK: JNI-hook "+cn+"."+m.getName());
                    }catch(Throwable ignore){}
                }
            }catch(Throwable t){}
        }
    }

    /** initializeEngine param[2] 是 base64(imei\tMAC\tandroidId\tID)，把真实 MAC 换成 profile.macWifi */
    private String sanitizeInitParam2(String s) {
        if(s==null)return s;
        String mac=P.get("macWifi");
        String pImei=P.get("imei"), pAid=P.get("androidId");
        if(mac==null&&pImei==null&&pAid==null)return s;
        try {
            String urlDec=java.net.URLDecoder.decode(s,"UTF-8");
            byte[] raw=android.util.Base64.decode(urlDec,android.util.Base64.DEFAULT);
            String text=new String(raw,"UTF-8");
            String[] parts=text.split("\t",-1);
            if(parts.length>=2 && parts[1].matches("(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}")){
                // [0]=imei [1]=MAC [2]=androidId [3]=other
                if(pImei!=null&&pImei.length()>0)parts[0]=pImei;
                parts[1]=mac;
                if(pAid!=null&&pAid.length()>0&&parts.length>2)parts[2]=pAid;
                StringBuilder sb=new StringBuilder();
                for(int i=0;i<parts.length;i++){ if(i>0)sb.append('\t'); sb.append(parts[i]); }
                String enc=android.util.Base64.encodeToString(sb.toString().getBytes("UTF-8"),android.util.Base64.NO_WRAP);
                return java.net.URLEncoder.encode(enc,"UTF-8");
            }
        }catch(Throwable t){ XposedBridge.log(TAG+" sanitizeInitParam2 skip: "+t.getMessage()); }
        return s;
    }

    /** 把 Aegis initializeEngine 的 UA 里真实机型/BuildID/Android版本替换为 profile 值 */
    private String sanitizeUserAgent(String s) {
        if(s==null)return s;
        String model=identityOr("model","").replaceAll("[\\r\\n]+","");
        String buildId=identityOr("buildId","").replaceAll("[\\r\\n]+","");
        String release=identityOr("release","12").replaceAll("[\\r\\n]+","");
        if(model.isEmpty()||buildId.isEmpty()||!s.contains("Build/"))return s;
        try {
            // 现代 WebView/Chrome UA 可能没有 "U; "，也可能以 "; wv)" 结尾或是 "Android 10; K" 简化串。
            java.util.regex.Pattern p=java.util.regex.Pattern.compile("\\(Linux;(?: U;)? Android [^;()]+; [^;()]+(?: Build/[^;()]+)?(?:; wv)?\\)");
            java.util.regex.Matcher m=p.matcher(s);
            StringBuffer sb=new StringBuffer();
            while(m.find()){
                boolean wv=m.group().contains("; wv");
                String repl="(Linux; U; Android "+release+"; "+model+" Build/"+buildId+(wv?"; wv":"")+")";
                m.appendReplacement(sb,java.util.regex.Matcher.quoteReplacement(repl));
            }
            m.appendTail(sb);
            s=sb.toString();
        }catch(Throwable ignore){}
        return s;
    }

    /** adextjson 的 android_id = base64("null\t00:MAC\tandroidId\tdeviceId")，native 直读真实值，需用 profile 重建 */
    private String replaceAdextAndroidId(String s) {
        if (s == null) return s;
        String mac = P.get("macWifi");
        String aid = P.get("androidId");
        String did = P.get("deviceId");
        if (mac == null || aid == null || did == null) return s;
        try {
            String macFmt = mac.toLowerCase();
            String raw = "null\t" + macFmt + "\t" + aid + "\t" + did;
            String b64 = android.util.Base64.encodeToString(raw.getBytes("UTF-8"), android.util.Base64.NO_WRAP);
            String enc = b64.replace("=", "%3D");
            String key = "%22android_id%22%3A%22";
            XposedBridge.log(TAG + " ADEXT keyIdx=" + s.indexOf(key) + " enc=" + enc.substring(0, Math.min(40, enc.length())));
            int i = 0;
            while ((i = s.indexOf(key, i)) >= 0) {
                int st = i + key.length();
                int en = st;
                while (en < s.length() && s.charAt(en) != '%' && s.charAt(en) != '"' && s.charAt(en) != '&') en++;
                if (en > st) { s = s.substring(0, st) + enc + s.substring(en); i = st + enc.length(); }
                else i = st;
            }
            // also fix embedded UA model: Android%2014%3B%20V2311A%20Build%2FXXX
            String pm = P.get("model"), pr = P.get("release"), pb = P.get("buildId");
            if (pm != null && pr != null && pb != null) {
                // adextjson UA is JSON-escaped (\/) and URL-encoded (%20/%3B/%2F), and may appear
                // in 2 layers. Replace the OS/model/build token in every form present.
                s = s.replaceAll("Android%20[0-9.]+%3B%20[A-Za-z0-9_-]+%20Build%5C\\%2F[A-Za-z0-9_.]+",
                    "Android%20" + pr + "%3B%20" + pm + "%20Build%5C\\%2F" + pb);
                s = s.replaceAll("Android [0-9.]+; [A-Za-z0-9_-]+ Build\\/[A-Za-z0-9_.]+",
                    "Android " + pr + "; " + pm + " Build\\/" + pb);
            }
        } catch (Throwable ignore) {}
        return s;
    }

    private String sanitize(String s) {
        if(s==null)return s;
        // 防止参数值中包含换行符导致 HTTP 头部非法（IllegalArgumentException）
        s = s.replaceAll("[\\r\\n]+", "");
        String[] keys={"oaid","imei","androidId","deviceid","imsi","phoneNumber","brand","model",
            "operator","carrier","serial","baseband","cpuType","cpuModel","QCOMVersion","wifiMac","macAddress",
            "cpuAbi","cpuAbiList","abi","abiList","primaryCpuAbi"};
        for(String k:keys){String v=P.get(alias(k));if(v!=null){v=v.replaceAll("[\\r\\n]+","");s=replaceQuery(s,k,v);}}
        String[] js={"oaid","imei","androidId","deviceId","deviceid","imsi","simSerial","iccid","phoneNumber",
            "macWifi","macBt","serial","model","brand","device","product","board","hardware","cpuType","cpuModel",
            "QCOMVersion","bootloader","fingerprint","buildId","baseband","release","sdkInt",
            "operator","operatorName","countryIso","language","timezone","terminal","carrier","phoneModel","phoneBrand",
            "cpuAbi","cpuAbiList","abi","abiList","primaryCpuAbi","cpu_abi"};
        for(String k:js){String v=P.get(alias(k));if(v!=null)s=replaceJson(s,k,v);}
        // adextjson uses android_id (snake_case) with base64(real MAC+androidId+deviceId);
        // rebuild it from profile so native-read real identity cannot leak through ad requests.
        s=replaceAdextAndroidId(s);
        if(P.get("screenWidth")!=null)s=replaceNum(s,"%22width%22%3A",P.get("screenWidth"));
        if(P.get("screenHeight")!=null)s=replaceNum(s,"%22height%22%3A",P.get("screenHeight"));
        if(P.get("displayDensity")!=null)s=replaceNum(s,"%22density%22%3A",P.get("displayDensity"));
        s=replaceCpuPropertiesArray(s,P.get("cpuModel"));
        String rom=P.get("romName"), ma=P.get("romManufacturer");
        if(rom!=null&&ma!=null){
            // 通用替换 rom={"name":"X","ma":"Y"} 中的 X/Y（实测 SDK 上报 Other/空，
            // 老逻辑只替换 SamSung/samsung，导致 ROM 泄漏真实值）
            try {
                java.util.regex.Pattern rp=java.util.regex.Pattern.compile("%22name%22%3A%22[^%22]*%22%2C%22ma%22%3A%22[^%22]*%22");
                java.util.regex.Matcher rm=rp.matcher(s);
                if(rm.find()){
                    String repl="%22name%22%3A%22"+rom+"%22%2C%22ma%22%3A%22"+ma+"%22";
                    s=s.substring(0,rm.start())+repl+s.substring(rm.end());
                }
            }catch(Throwable ignore){
                s=s.replace("%22name%22%3A%22SamSung%22%2C%22ma%22%3A%22samsung%22","%22name%22%3A%22"+rom+"%22%2C%22ma%22%3A%22"+ma+"%22");
            }
        }
        return s;
    }

    private String alias(String k){
        if(k.equals("QCOMVersion")||k.equals("android_cpuProperties")||k.equals("cpuModel"))return "cpuModel";
        if(k.equals("cpuAbi")||k.equals("abi")||k.equals("primaryCpuAbi")||k.equals("cpu_abi"))return "cpuAbi";
        if(k.equals("cpuAbiList")||k.equals("abiList"))return "cpuAbiList";
        if(k.equals("wifiMac")||k.equals("macAddress"))return "macWifi";
        if(k.equals("carrier"))return "operatorName";
        if(k.equals("phoneModel")||k.equals("terminal"))return "model";
        if(k.equals("phoneBrand"))return "brand";
        if(k.equals("deviceid"))return "deviceId";
        return k;
    }

    private String replaceQuery(String s,String k,String v){
        String pre=k+"="; int i=0;
        while((i=s.indexOf(pre,i))>=0){
            int st=i+pre.length(),en=st;
            while(en<s.length()){char c=s.charAt(en);if(c=='&'||c=='"'||c==' '||c=='}')break;en++;}
            s=s.substring(0,st)+v+s.substring(en);i=st+v.length();
        }
        return s;
    }

    private String replaceJson(String s,String k,String v){
        String pre="%22"+k+"%22%3A%22"; int i=0;
        while((i=s.indexOf(pre,i))>=0){
            int st=i+pre.length(),en=s.indexOf("%22",st);if(en<0)break;
            s=s.substring(0,st)+v+s.substring(en);i=st+v.length();
        }
        return s;
    }

    private String replaceNum(String s,String pre,String v){
        int i=0;
        while((i=s.indexOf(pre,i))>=0){
            int st=i+pre.length(),en=st;
            while(en<s.length()&&Character.isDigit(s.charAt(en)))en++;
            if(en>st){s=s.substring(0,st)+v+s.substring(en);i=st+v.length();}else i=st;
        }
        return s;
    }

    private String replaceArrayFirst(String s,String k,String v){
        if(v==null)return s;
        try {
            // 格式1（原有成功格式，保留）：URL编码且元素带转义引号 %5B%5C%22...%5C%22%5D%22
            {
                String pre="%22"+k+"%22%3A%22%5B%5C%22";
                String end="%5C%22%5D%22";
                int i=0;
                while((i=s.indexOf(pre,i))>=0){
                    int st=i+pre.length();
                    int en=s.indexOf(end,st);
                    if(en<0) break;
                    s=s.substring(0,st)+v+end+s.substring(en+end.length());
                    i=st+v.length();
                }
            }
            // 格式2：JSON 数组字面量（含带前导空格的值），含 key 引号被转义的形态
            //   "android_cpuProperties":["sun","OPPO","sm8750"," Kirin9020"]
            //   \"android_cpuProperties\":[\\\"...\\\"]
            {
                java.util.regex.Pattern p=java.util.regex.Pattern.compile(
                    "\\\\?\"" + java.util.regex.Pattern.quote(k) + "\\\\?\"\\s*:\\s*\\[[^\\]]*\\]");
                java.util.regex.Matcher m=p.matcher(s);
                StringBuffer sb=new StringBuffer();
                String repl="\""+k+"\":[\""+v+"\"]";
                while(m.find()) m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(repl));
                m.appendTail(sb);
                s=sb.toString();
            }
            // 格式3：URL编码 ruleJson %22k%22%3A%5B%22...%22%5D（元素%22包围、无反斜杠转义）
            //   前导 %22 可选，覆盖 "android_cpuProperties%22%3A%5B...%5D" 嵌套编码形态
            {
                java.util.regex.Pattern p=java.util.regex.Pattern.compile(
                    "(?:%22)?" + java.util.regex.Pattern.quote(k) + "%22%3A%5B%22.*?%22%5D");
                java.util.regex.Matcher m=p.matcher(s);
                StringBuffer sb=new StringBuffer();
                String repl="%22"+k+"%22%3A%5B%22"+v+"%22%5D";
                while(m.find()) m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(repl));
                m.appendTail(sb);
                s=sb.toString();
            }
        } catch(Throwable ignore){}
        return s;
    }

    /** 精确处理 android_cpuProperties 的 4 种编码形态，整段替换为单一 profile cpuModel；不跨字段，顺序 B→A→D→C。 */
    private String replaceCpuPropertiesArray(String s, String v) {
        if (s == null || v == null) return s;
        // B: URL编码 + 转义引号（现有成功格式） %22key%22%3A%22%5B%5C%22...%5C%22%5D%22
        {
            String pre = "%22android_cpuProperties%22%3A%22%5B%5C%22";
            String end = "%5C%22%5D%22";
            int i = 0;
            while ((i = s.indexOf(pre, i)) >= 0) {
                int st2 = i + pre.length();
                int en = s.indexOf(end, st2);
                if (en < 0) break;
                s = s.substring(0, st2) + v + s.substring(en);  // end 由 substring(en) 保留
                i = st2 + v.length();
            }
        }
        // A(ruleJson P0): URL编码无转义 %22key%22%3A%5B...%5D（%5B 不重复）
        {
            String pre = "%22android_cpuProperties%22%3A%5B";
            String end = "%5D";
            int i = 0;
            while ((i = s.indexOf(pre, i)) >= 0) {
                int st2 = i + pre.length();
                int en = s.indexOf(end, st2);
                if (en < 0) break;
                s = s.substring(0, st2) + "%22" + v + "%22" + s.substring(en);  // 保留 %5D
                i = st2 + v.length() + 4;
            }
        }
        // D: 字符串化 "android_cpuProperties":"[\"...\"]"
        {
            String pre = "\"android_cpuProperties\":\"[\\\"";
            String end = "\\\"]\"";
            int i = 0;
            while ((i = s.indexOf(pre, i)) >= 0) {
                int st2 = i + pre.length();
                int en = s.indexOf(end, st2);
                if (en < 0) break;
                s = s.substring(0, st2) + v + s.substring(en);
                i = st2 + v.length();
            }
        }
        // C: 原生 JSON 数组 "android_cpuProperties":[...]
        {
            String pre = "\"android_cpuProperties\":[";
            String end = "]";
            int i = 0;
            while ((i = s.indexOf(pre, i)) >= 0) {
                int st2 = i + pre.length();
                int en = s.indexOf(end, st2);
                if (en < 0) break;
                s = s.substring(0, st2) + "\"" + v + "\"" + s.substring(en);  // 保留 ]
                i = st2 + v.length() + 2;
            }
        }
        return s;
    }

    private int parseIntSafe(String v,int def){try{return Integer.parseInt(v);}catch(Throwable t){return def;}}

    /** 反模拟器识别开关：disabled标记不存在=开启(默认)，存在=关闭 */
    private boolean isAntiEmuEnabled() {
        return !new File(ANTI_EMU_DISABLED_FLAG).exists();
    }
    private static final String NON_PHONE_CHARACTERISTICS = "tablet";
    private boolean isPhoneIdentitySpoofEnabled() { return isAntiEmuEnabled(); }
    private String characteristicsValue() { return isPhoneIdentitySpoofEnabled() ? "phone" : NON_PHONE_CHARACTERISTICS; }

    private void hookEmulatorCheck(ClassLoader cl){
        try{
            Class<?> c=cl.loadClass("com.netease.lava.nertc.base.device.EmulatorCheckUtil");
            XposedHelpers.findAndHookMethod(c,"checkIsRunningInEmulator",android.content.Context.class,
                new XC_MethodHook(){@Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(false);}});
            XposedHelpers.findAndHookMethod(c,"checkSysProperty",
                new XC_MethodHook(){@Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(false);}});
            XposedHelpers.findAndHookMethod(c,"hasLightSensor",android.content.Context.class,
                new XC_MethodHook(){@Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(true);}});
            XposedBridge.log(TAG+" OK: EmulatorCheckUtil hooks");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: EmulatorCheckUtil - "+t.getMessage());}
    }

    /** 额外模拟器检测：WebRtcAudioUtils / Sentry DeviceInfo / lava base emulator helpers */
    private void hookExtraEmulatorChecks(ClassLoader cl){
        try {
            XposedHelpers.findAndHookMethod("com.netease.lava.webrtc.voiceengine.WebRtcAudioUtils", cl,
                "runningOnEmulator", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(false); }
                });
            XposedBridge.log(TAG+" OK: WebRtcAudioUtils.runningOnEmulator -> false");
        } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: WebRtcAudioUtils.runningOnEmulator - "+t.getMessage()); }

        try {
            XposedHelpers.findAndHookMethod("com.netease.epay.lib.sentry.IDeviceInfoPopulate$AndroidDevicePopulate", cl,
                "isEmulator", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult("false"); }
                });
            XposedBridge.log(TAG+" OK: IDeviceInfoPopulate.isEmulator -> false");
        } catch(Throwable t){ XposedBridge.log(TAG+" SKIP: IDeviceInfoPopulate.isEmulator - "+t.getMessage()); }

        String[] clazzNames = {
            "com.netease.lava.base.emulator.EmulatorProperty",
            "com.netease.lava.base.emulator.ShellAdbUtils"
        };
        String[] methodNames = {"isEmulator","isRunningOnStockEmulator","isRunningOnGenymotion","runningOnEmulator","getSystemProperty"};
        for(String cn: clazzNames){
            try{
                final Class<?> cls=cl.loadClass(cn);
                for(final String mn: methodNames){
                    java.lang.reflect.Method[] ms=cls.getDeclaredMethods();
                    for(java.lang.reflect.Method m:ms){
                        if(!m.getName().equals(mn)) continue;
                        try{
                            XposedBridge.hookMethod(m,new XC_MethodHook(){
                                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                                    Object r=p.getResult();
                                    if(r instanceof Boolean) p.setResult(false);
                                    else if(r instanceof String){
                                        String v=(String)r;
                                        if(v.toLowerCase().contains("qemu")||v.toLowerCase().contains("goldfish")||v.toLowerCase().contains("genymotion")) p.setResult("0");
                                    }
                                }
                            });
                            XposedBridge.log(TAG+" OK: extra emulator hook "+cn+"."+mn);
                        }catch(Throwable ignore){}
                    }
                }
            }catch(Throwable ignore){}
        }

        // Android 系统层其它常见模拟器属性
        try{
            XposedHelpers.findAndHookMethod("android.os.SystemProperties",cl,"get",String.class,String.class,
                new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        String k=(String)p.args[0];
                        if(k==null)return;
                        if(k.startsWith("ro.kernel.qemu")||k.equals("ro.boot.qemu")) p.setResult("0");
                        else if(k.equals("ro.build.characteristics")) p.setResult(characteristicsValue());
                        else if(k.equals("ro.board.platform")) p.setResult(P.get("cpuModel"));
                        else if(k.equals("ro.product.cpu.abi")) p.setResult("arm64-v8a");
                        else if(k.equals("ro.product.cpu.abilist")) p.setResult("arm64-v8a,armeabi-v7a,armeabi");
                        else if(k.equals("ro.product.name")) p.setResult(P.get("device"));
                        else if(k.equals("ro.product.marketname")) p.setResult(P.get("marketname"));
                        else if(k.equals("ro.product.manufacturer")) p.setResult(P.get("brand"));
                    }
                });
            XposedBridge.log(TAG+" OK: SystemProperties.get(key,default) emulator props");
        }catch(Throwable t){ XposedBridge.log(TAG+" SKIP: SystemProperties.get(key,default) - "+t.getMessage()); }
    }

    /** 一键登录取号（URS OnePass SDK）：模拟器无运营商网关，改为返回 profile.phoneNumber */
    private void hookOnePass(ClassLoader cl) {
        String phoneTmp = P.get("phoneNumber");
        if (phoneTmp == null) phoneTmp = "13800138000";
        final String phone = phoneTmp;

        // 1) hook OnePassLoginTicket 的具体实现类（接口/抽象类不能直接 hook）
        // DEX 证据：La/a/a/b/h/c/a;.getMobile()L (acc 0x1 public)
        String[] mobileImpls = {
            "a.a.a.b.h.c.a",
            "com.netease.loginapi.expose.OnePassLoginTicket",
            "com.netease.urs.model.URSPhoneAccount"
        };
        for(String mi : mobileImpls) {
            try {
                Class<?> c = cl.loadClass(mi);
                XposedBridge.hookAllMethods(c, "getMobile", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(phone); }
                });
                XposedBridge.log(TAG + " OK: getMobile impl " + mi);
            } catch(Throwable ignore) {}
        }

        // 2) tryGetPhoneNumber / getOnePassLoginTicket：调用原方法后，把结果对象里的 mobile/ticket 字段改掉
        String[] classes = {
            "com.netease.urs.android.sfl.OnePassSdkImpl",
            "com.netease.urs.android.sfl.UninitializedOnePassSdk"
        };
        for(String cnTmp : classes) {
            final String cn = cnTmp;
            try {
                Class<?> c = cl.loadClass(cn);
                XposedBridge.hookAllMethods(c, "tryGetPhoneNumber", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        patchOnePassResult(p.getResult(), phone);
                    }
                });
                XposedBridge.hookAllMethods(c, "getOnePassLoginTicket", new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        patchOnePassResult(p.getResult(), phone);
                    }
                });
                XposedBridge.log(TAG + " OK: OnePass hooks " + cn);
            } catch(Throwable t) { XposedBridge.log(TAG + " SKIP: OnePass " + cn + " - " + t.getMessage()); }
        }

        // 3) URSPhoneNumber / onSuccess 回调对象字段
        try {
            Class<?> c = cl.loadClass("com.netease.urs.android.sfl.URSPhoneNumber");
            XposedBridge.hookAllMethods(c, "isValid", new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable { p.setResult(true); }
            });
            XposedBridge.log(TAG + " OK: URSPhoneNumber.isValid -> true");
        } catch(Throwable ignore) {}
    }

    private void patchOnePassResult(Object result, String phone) {
        if(result == null) return;
        try {
            java.lang.reflect.Field[] fs = result.getClass().getDeclaredFields();
            for(java.lang.reflect.Field f : fs) {
                String n = f.getName().toLowerCase();
                if((n.contains("mobile") || n.contains("phone")) && f.getType() == String.class) {
                    f.setAccessible(true);
                    String v = (String) f.get(result);
                    if(v == null || v.isEmpty()) f.set(result, phone);
                }
            }
        } catch(Throwable ignore) {}
    }

    /**
     * 让 MobSec / 性能 SDK 的 Java 层设备采集返回 profile 值。
     * 这些 getter 是 Native token 生成的输入源之一。
     */
    private void hookMobsecDeviceSources(ClassLoader cl) {
        // 1) 性能 SDK DeviceInfo：CPU / 存储
        try {
            Class<?> c = cl.loadClass("com.netease.mam.agent.performance.common.DeviceInfo");
            hookReturn(c, "getCpuModelName", P.get("cpuModel"));
            // getMaxCpuFreq/getMinCpuFreq/getNumCores/getTotalInnerStorage/getAvailableInnerStorage
            // 已移入 enable_mid_presentation_spoof flag 控制的 hookMidPresentation：profile 优先/缺值透传，默认关闭零风险。
            XposedBridge.log(TAG + " OK: MobSec DeviceInfo getters hooked");
        } catch(Throwable t) { XposedBridge.log(TAG + " SKIP: MobSec DeviceInfo - " + t.getMessage()); }

        // 2) CpuCollector
        try {
            Class<?> c = cl.loadClass("com.netease.mam.agent.performance.common.CpuCollector");
            hookReturn(c, "provideCpuInfo", P.get("cpuModel"));
            XposedBridge.log(TAG + " OK: CpuCollector.provideCpuInfo hooked");
        } catch(Throwable t) { XposedBridge.log(TAG + " SKIP: CpuCollector - " + t.getMessage()); }

        // 3) WatchMan.getDeviceId：返回 profile.deviceId
        try {
            Class<?> c = cl.loadClass("com.netease.mobsec.WatchMan");
            XposedBridge.hookAllMethods(c, "getDeviceId", new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object r = p.getResult();
                    if (r == null || String.valueOf(r).isEmpty()) p.setResult(P.get("deviceId"));
                }
            });
            XposedBridge.log(TAG + " OK: WatchMan.getDeviceId hooked");
        } catch(Throwable t) { XposedBridge.log(TAG + " SKIP: WatchMan - " + t.getMessage()); }

        // 4) NEDeviceID.getWifi：返回 profile 的 wifi 信息（若返回 Map/Bundle 则只尝试字符串字段）
        try {
            Class<?> c = cl.loadClass("com.netease.is.deviceid.NEDeviceID");
            XposedBridge.hookAllMethods(c, "getWifi", new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    Object r = p.getResult();
                    if (r == null) return;
                    java.lang.reflect.Field[] fs = r.getClass().getDeclaredFields();
                    for (java.lang.reflect.Field f : fs) {
                        try {
                            String n = f.getName().toLowerCase();
                            if (f.getType() == String.class && (n.contains("mac") || n.contains("bssid") || n.contains("ssid"))) {
                                f.setAccessible(true);
                                if (n.contains("bssid")) f.set(r, P.get("macWifi"));
                                else if (n.contains("mac")) f.set(r, P.get("macWifi"));
                                else f.set(r, "<unknown ssid>");
                            }
                        } catch(Throwable ignore) {}
                    }
                }
            });
            XposedBridge.log(TAG + " OK: NEDeviceID.getWifi hooked");
        } catch(Throwable t) { XposedBridge.log(TAG + " SKIP: NEDeviceID - " + t.getMessage()); }
    }

    private void hookReturn(Class<?> c, String method, Object value) {
        try {
            XposedBridge.hookAllMethods(c, method, new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(value);
                }
            });
        } catch(Throwable ignore) {}
    }

    private void hookRuntime(ClassLoader cl){
        safeHookHook("java.lang.Runtime","exec",cl,new XC_MethodHook(){
            @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                if(p.args[0] instanceof String){String c=(String)p.args[0];if(c.contains("su")||c.contains("magisk"))p.setResult(null);}
            }
        },String.class);
    }

    // =====================================================================================
    // 指纹覆盖扩展（2026-12-27）：所有派生值只由推送 profile 决定，不改变用户/应用身份。
    // =====================================================================================
    private String identityOr(String k,String def){
        String v=P.get(k);
        if(v!=null&&!v.isEmpty()&&!"null".equals(v))return v;
        if("marketname".equals(k)){
            v=P.get("model"); if(v!=null&&!v.isEmpty())return v;
        }
        if("bootloader".equals(k))return "unknown";
        return def;
    }

    private long parseLongSafe(String v,long def){try{return Long.parseLong(v);}catch(Throwable t){return def;}}

    private String[] abiArray(String list){
        if(list==null||list.trim().isEmpty())return new String[]{"arm64-v8a"};
        String[] raw=list.split(",");
        java.util.ArrayList<String> out=new java.util.ArrayList<>();
        for(String s:raw){s=s.trim();if(!s.isEmpty())out.add(s);}
        return out.toArray(new String[0]);
    }

    private String buildUserValue(){return identityOr("buildUser","android-build");}
    private String buildHostValue(){return identityOr("buildHost","android-build");}

    private String securityPatchValue(){
        String v=identityOr("securityPatch",""); if(!v.isEmpty())return v;
        String rel=identityOr("release","");
        if(rel.startsWith("16"))return "2026-09-01";
        if(rel.startsWith("15"))return "2025-09-01";
        if(rel.startsWith("14"))return "2024-09-01";
        if(rel.startsWith("13"))return "2023-09-01";
        if(rel.startsWith("12"))return "2022-09-01";
        return "2025-09-01";
    }

    private String firstApiLevelValue(){
        String v=identityOr("firstApiLevel",""); if(!v.isEmpty())return v;
        String sdk=identityOr("sdkInt",""); if(!sdk.isEmpty())return sdk;
        return "35";
    }

    private String sdkIntValue(){return identityOr("sdkInt","34");}

    private String socModelValue(){
        String v=identityOr("socModel",""); if(!v.isEmpty())return v;
        String bb=identityOr("baseband",""); if(!bb.isEmpty())return bb;
        String cm=identityOr("cpuModel",""); return cm.toUpperCase(java.util.Locale.ROOT);
    }

    private String socManufacturerValue(){
        String v=identityOr("socManufacturer",""); if(!v.isEmpty())return v;
        String ct=identityOr("cpuType","").toLowerCase(java.util.Locale.ROOT);
        String brand=identityOr("brand","").toLowerCase(java.util.Locale.ROOT);
        if(ct.contains("mtk")||ct.contains("mediatek"))return "MediaTek";
        if(ct.contains("kirin")||ct.contains("hisilicon")||brand.contains("huawei")||brand.contains("honor"))return "HiSilicon";
        if(ct.contains("tensor")||brand.contains("google"))return "Google";
        if(ct.contains("exynos"))return "Samsung";
        if(ct.contains("qcom")||ct.contains("snapdragon"))return "Qualcomm";
        return "Qualcomm";
    }

    private String cpuModelKey(){return identityOr("cpuModel","").toLowerCase(java.util.Locale.ROOT);}

    private String cpuCoresValue(){
        String v=identityOr("cpuCores",""); if(!v.isEmpty())return v;
        return "8";
    }

    private String cpuMaxFreqValue(){
        String v=identityOr("cpuMaxFreq",""); if(!v.isEmpty())return v;
        String c=cpuModelKey();
        if(c.equals("sm8850")||c.equals("sm8750")||c.equals("sm8735")||c.equals("mt9500"))return "4320000000";
        if(c.equals("sm8650"))return "4200000000";
        if(c.equals("mt6989"))return "3700000000";
        if(c.equals("tensor_g4"))return "3100000000";
        if(c.equals("kirin9020"))return "3200000000";
        if(c.equals("kirin9010"))return "2300000000";
        if(c.startsWith("kirin9000"))return "2480000000";
        return "3200000000";
    }

    private String cpuMinFreqValue(){return identityOr("cpuMinFreq","300000000");}

    private String totalStorageValue(){
        String v=identityOr("totalStorage",""); if(!v.isEmpty())return v;
        return "274877906944"; // 256 GiB
    }

    private String availableStorageValue(){
        String v=identityOr("availableStorage",""); if(!v.isEmpty())return v;
        long total=parseLongSafe(totalStorageValue(),274877906944L);
        return String.valueOf(total*70L/100L);
    }

    private String totalRamValue(){
        String v=identityOr("totalRam",""); if(!v.isEmpty())return v;
        return "12884901888"; // 12 GiB
    }

    private String availableRamValue(){
        String v=identityOr("availableRam",""); if(!v.isEmpty())return v;
        long total=parseLongSafe(totalRamValue(),12884901888L);
        return String.valueOf(total*58L/100L);
    }

    private String gpuRendererValue(){
        String v=identityOr("gpuRenderer",""); if(!v.isEmpty())return v;
        String c=cpuModelKey();
        if(c.equals("sm8750"))return "Adreno (TM) 830";
        if(c.equals("sm8850"))return "Adreno (TM) 840";
        if(c.equals("sm8735"))return "Adreno (TM) 825";
        if(c.equals("sm8650"))return "Adreno (TM) 750";
        if(c.equals("tensor_g4"))return "Mali-G715-Immortalis MC11";
        if(c.equals("mt6989")||c.equals("mt9500"))return "Mali-G925-Immortalis MC12";
        if(c.equals("kirin9020"))return "Maleoon 920";
        if(c.equals("kirin9010")||c.startsWith("kirin9000"))return "Maleoon 910";
        return "Adreno (TM) 830";
    }

    private String gpuVendorValue(){
        String v=identityOr("gpuVendor",""); if(!v.isEmpty())return v;
        String r=gpuRendererValue();
        if(r.startsWith("Mali"))return "ARM";
        if(r.startsWith("Maleoon"))return "HiSilicon";
        return "Qualcomm";
    }

    private String gpuVersionValue(){
        String v=identityOr("gpuVersion",""); if(!v.isEmpty())return v;
        if("ARM".equals(gpuVendorValue()))return "OpenGL ES 3.2 v1.r44p1-01eac0.2c5f7d8a";
        if("HiSilicon".equals(gpuVendorValue()))return "OpenGL ES 3.2";
        return "OpenGL ES 3.2 V@0676.42 (GIT@I9ccef3a2d7)";
    }

    private String profileJavaArch(){
        String abi=identityOr("cpuAbi","arm64-v8a");
        if(abi.startsWith("arm64")||abi.startsWith("aarch64"))return "aarch64";
        if(abi.startsWith("armeabi"))return "armv7l";
        return abi;
    }

    /** 单点真相：所有 SystemProperties Java 读取都从这里按 profile 返回。返回 null 表示不改写。 */
    private String systemPropertyValue(String k){
        if(k==null||k.isEmpty())return null;
        String brand=identityOr("brand",""),model=identityOr("model",""),device=identityOr("device","");
        String product=identityOr("product",device),board=identityOr("board",""),hardware=identityOr("hardware","");
        String buildId=identityOr("buildId",""),incremental=identityOr("incremental",""),release=identityOr("release","");
        String fingerprint=identityOr("fingerprint",""),cpuModel=identityOr("cpuModel",""),cpuAbi=identityOr("cpuAbi","arm64-v8a");
        String cpuList=identityOr("cpuAbiList",cpuAbi+",armeabi-v7a,armeabi");
        String soc=socModelValue();

        if(k.equals("ro.debuggable"))return "0";
        if(k.equals("ro.secure")||k.equals("ro.adb.secure"))return "1";
        if(k.equals("ro.build.type")||k.endsWith(".build.type"))return "user";
        if(k.equals("ro.build.tags")||k.endsWith(".build.tags"))return "release-keys";
        if(k.equals("service.adb.root"))return "0";
        if(k.equals("ro.build.characteristics"))return characteristicsValue();
        if(k.equals("ro.boot.qemu")||k.equals("ro.kernel.qemu")||k.startsWith("ro.kernel.qemu"))return "0";
        if(k.startsWith("ro.boot.qemu.")||k.startsWith("qemu.")||k.startsWith("ro.kernel.qemu."))return "";
        if(k.equals("ro.build.fingerprint")||k.endsWith(".build.fingerprint"))return fingerprint;
        if(k.equals("ro.build.id")||k.equals("ro.build.display.id")||k.endsWith(".build.id"))return buildId;
        if(k.equals("ro.build.version.incremental")||k.endsWith(".build.version.incremental"))return incremental;
        if(k.equals("ro.build.version.release")||k.equals("ro.build.version.release_or_codename")||k.equals("ro.build.version.release_or_preview_display")||k.endsWith(".build.version.release")||k.endsWith(".build.version.release_or_codename"))return release;
        if(k.equals("ro.build.version.codename")||k.equals("ro.build.version.preview_sdk_fingerprint"))return "REL";
        if(k.equals("ro.build.version.security_patch"))return securityPatchValue();
        if(k.equals("ro.build.version.preview_sdk")||k.equals("ro.build.version.preview_sdk_int"))return "0";
        if(k.equals("ro.build.version.base_os"))return "";
        if(k.equals("ro.build.user"))return buildUserValue();
        if(k.equals("ro.build.host"))return buildHostValue();
        if(k.equals("ro.build.product"))return product;
        if(k.equals("ro.build.flavor"))return product+"-user";
        if(k.equals("ro.build.description"))return product+"-user "+release+" "+buildId+" "+incremental+" release-keys";
        if(k.equals("ro.product.first_api_level")||k.equals("ro.board.first_api_level")||k.equals("ro.vendor.api_level")||k.equals("ro.product.vendor.api_level"))return firstApiLevelValue();
        if(k.equals("ro.soc.model"))return soc;
        if(k.equals("ro.soc.manufacturer"))return socManufacturerValue();
        if(k.equals("ro.serialno")||k.equals("ro.boot.serialno"))return identityOr("serial","");
        if(k.equals("ro.boot.bootloader"))return identityOr("bootloader","unknown");
        if(k.equals("gsm.version.baseband")||k.equals("ro.boot.baseband")||k.equals("ro.baseband"))return identityOr("baseband","");
        if(k.equals("ro.hardware")||k.equals("ro.boot.hardware"))return hardware;
        if(k.equals("ro.hardware.egl")||k.equals("ro.hardware.vulkan")){
            String gpu=gpuRendererValue();
            return gpu.startsWith("Mali")?"mali":(gpu.startsWith("Maleoon")?"maleoon":"adreno");
        }
        if(k.equals("ro.board.platform")||k.equals("ro.product.board")||k.equals("ro.boot.platform_name"))return board;
        if(k.equals("ro.product.model")||k.endsWith(".product.model"))return model;
        if(k.equals("ro.product.marketname"))return identityOr("marketname",model);
        if(k.equals("ro.product.brand")||k.equals("ro.product.vendor.brand")||k.endsWith(".product.brand"))return brand;
        if(k.equals("ro.product.manufacturer")||k.endsWith(".product.manufacturer")||k.equals("ro.product.vendor.manufacturer"))return brand;
        if(k.equals("ro.product.device")||k.endsWith(".product.device"))return device;
        if(k.equals("ro.product.name")||k.endsWith(".product.name"))return product;
        if(k.equals("ro.product.board"))return board;
        if(k.equals("ro.product.hardware"))return hardware;
        if(k.equals("ro.product.locale"))return identityOr("language","zh-CN");
        if(k.equals("ro.product.locale.language")){
            String l=identityOr("language","zh-CN");int i=l.indexOf('-');return i>0?l.substring(0,i):l;
        }
        if(k.equals("ro.product.locale.region")){
            String l=identityOr("language","zh-CN");int i=l.indexOf('-');return i>0?l.substring(i+1):"CN";
        }
        if(k.equals("ro.product.cpu.abi")||k.equals("ro.product.cpu.abi64"))return cpuAbi;
        if(k.endsWith("product.cpu.abi")||k.endsWith("product.cpu.abi64"))return cpuAbi;
        if(k.equals("ro.product.cpu.abilist")||k.endsWith("product.cpu.abilist"))return cpuList;
        if(k.equals("ro.product.cpu.abilist64")||k.endsWith("product.cpu.abilist64"))return "arm64-v8a";
        if(k.equals("ro.product.cpu.abilist32")||k.endsWith("product.cpu.abilist32"))return "armeabi-v7a,armeabi";
        if(k.equals("ro.dalvik.vm.native.bridge")||k.equals("ro.enable.native.bridge.exec"))return "";
        if(k.equals("ro.product.cpu.abilist32")||k.equals("ro.odm.product.cpu.abilist32")||k.equals("ro.vendor.product.cpu.abilist32"))return "armeabi-v7a,armeabi";
        return null;
    }

    /** Android 10+ 的 TelephonyManager 多卡重载（slotIndex=0）。 */
    private void hookTelephonySlot(Class<?> tm,final String method,final String value){
        if(value==null)return;
        try{
            XposedHelpers.findAndHookMethod(tm,method,int.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        if(p.args==null||p.args.length<1||!(p.args[0] instanceof Integer))return;
                        if(((Integer)p.args[0]).intValue()!=0)return;
                        Class<?> rt=((java.lang.reflect.Method)p.method).getReturnType();
                        if(rt==int.class||rt==Integer.class)p.setResult(Integer.parseInt(value));
                        else if(rt==long.class||rt==Long.class)p.setResult(Long.parseLong(value));
                        else if(rt==boolean.class||rt==Boolean.class)p.setResult(Boolean.parseBoolean(value));
                        else p.setResult(value);
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: TelephonyManager."+method+"(int slot)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: TelephonyManager."+method+"(int slot)");}
    }

    private void hookStaticReturn(Class<?> c,String m,Object v){
        try{
            XposedBridge.hookAllMethods(c,m,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(v);}
            });
            XposedBridge.log(TAG+" OK: "+c.getSimpleName()+"."+m);
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: "+c.getSimpleName()+"."+m);}
    }

    /** 蜂窝小区：旧实现恒返回空列表/null，与“有 SIM 的真机”矛盾，反而构成模拟器特征。 */
    private void hookTelephonyCells(final ClassLoader cl){
        try{
            XposedHelpers.findAndHookMethod(TelephonyManager.class,"getAllCellInfo",new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        Object info=buildSpoofCellInfo(cl);
                        if(info!=null)p.setResult(java.util.Collections.singletonList(info));
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: TelephonyManager.getAllCellInfo(profile cell)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: TelephonyManager.getAllCellInfo - "+t.getMessage());}
        try{
            XposedHelpers.findAndHookMethod(TelephonyManager.class,"getCellLocation",new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        Class<?> gcl=XposedHelpers.findClass("android.telephony.gsm.GsmCellLocation",cl);
                        Object loc=XposedHelpers.newInstance(gcl);
                        int lac=parseIntSafe(P.get("cellLac"),1000),cid=parseIntSafe(P.get("cellCid"),10000);
                        try{XposedHelpers.callMethod(loc,"setLacAndCid",lac,cid);}catch(Throwable ignore){
                            safeSetField(loc,"mLac",lac);safeSetField(loc,"mCid",cid);
                        }
                        p.setResult(loc);
                    }catch(Throwable ignore){p.setResult(null);}
                }
            });
            XposedBridge.log(TAG+" OK: TelephonyManager.getCellLocation(profile cell)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: TelephonyManager.getCellLocation - "+t.getMessage());}
    }

    private Object buildSpoofCellInfo(ClassLoader cl){
        try{
            int mcc=parseIntSafe(P.get("cellMcc"),460),mnc=parseIntSafe(P.get("cellMnc"),0);
            int lac=parseIntSafe(P.get("cellLac"),1000),cid=parseIntSafe(P.get("cellCid"),10000),pci=parseIntSafe(P.get("cellPci"),168);
            Class<?> ciCls=XposedHelpers.findClass("android.telephony.CellInfoLte",cl);
            Object info=XposedHelpers.newInstance(ciCls);
            Class<?> idCls=XposedHelpers.findClass("android.telephony.CellIdentityLte",cl);
            Object id=null;
            try{id=XposedHelpers.newInstance(idCls,mcc,mnc,cid,pci,lac);}catch(Throwable ignore){}
            if(id==null){try{id=XposedHelpers.newInstance(idCls);}catch(Throwable ignore){}}
            if(id==null)return null;
            safeSetField(id,"mMcc",mcc);safeSetField(id,"mMnc",mnc);safeSetField(id,"mCi",cid);safeSetField(id,"mPci",pci);safeSetField(id,"mTac",lac);
            safeSetField(id,"mMccStr",String.valueOf(mcc));safeSetField(id,"mMncStr",String.valueOf(mnc));
            safeSetField(info,"mCellIdentityLte",id);
            try{XposedHelpers.setBooleanField(info,"mRegistered",true);}catch(Throwable ignore){}
            try{XposedHelpers.setLongField(info,"mTimeStamp",android.os.SystemClock.elapsedRealtimeNanos());}catch(Throwable ignore){}
            try{
                Class<?> ssCls=XposedHelpers.findClass("android.telephony.CellSignalStrengthLte",cl);
                Object ss=XposedHelpers.newInstance(ssCls);
                safeSetField(ss,"mRsrp",-86);safeSetField(ss,"mRsrq",-9);safeSetField(ss,"mRssnr",18);safeSetField(ss,"mRssi",-57);safeSetField(ss,"mTimingAdvance",0);safeSetField(ss,"mLevel",4);
                safeSetField(info,"mCellSignalStrengthLte",ss);
            }catch(Throwable ignore){}
            return info;
        }catch(Throwable t){
            XposedBridge.log(TAG+" SKIP: buildSpoofCellInfo - "+t.getMessage());
            return null;
        }
    }

    /** Java 运行时/CPU/内存/存储侧指纹：旧实现完全未覆盖 os.arch、SUPPORTED_ABIS、内存与磁盘。 */
    private void hookJavaRuntimeFingerprint(final ClassLoader cl){
        try{
            XposedHelpers.findAndHookMethod(java.lang.System.class,"getProperty",String.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        String k=(String)p.args[0];if(k==null)return;
                        if(k.equals("os.arch"))p.setResult(profileJavaArch());
                        else if(k.equals("os.name"))p.setResult("Linux");
                        else if(k.equals("sun.arch.data.model")||k.equals("sun.cpu.data.model"))p.setResult("64");
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: java.lang.System.getProperty(os.arch/os.name)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: System.getProperty - "+t.getMessage());}
        try{
            XposedHelpers.findAndHookMethod(java.lang.Runtime.class,"availableProcessors",new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{p.setResult(parseIntSafe(cpuCoresValue(),8));}catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: Runtime.availableProcessors");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: Runtime.availableProcessors - "+t.getMessage());}
        try{
            Class<?> osCls=XposedHelpers.findClass("android.system.Os",cl);
            final int scOnln=android.system.OsConstants._SC_NPROCESSORS_ONLN;
            final int scConf=android.system.OsConstants._SC_NPROCESSORS_CONF;
            XposedBridge.hookAllMethods(osCls,"sysconf",new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        if(p.args==null||p.args.length<1||!(p.args[0] instanceof Number))return;
                        long name=((Number)p.args[0]).longValue();
                        if(name==scOnln||name==scConf)p.setResult((long)parseIntSafe(cpuCoresValue(),8));
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: Os.sysconf(cpu count)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: Os.sysconf - "+t.getMessage());}
    }

    private void hookMemoryFingerprint(final ClassLoader cl){
        try{
            final long total=parseLongSafe(totalRamValue(),12884901888L);
            final long avail=parseLongSafe(availableRamValue(),total*58L/100L);
            XposedHelpers.findAndHookMethod(android.app.ActivityManager.class,"getMemoryInfo",android.app.ActivityManager.MemoryInfo.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        Object r=p.args[0];
                        if(r instanceof android.app.ActivityManager.MemoryInfo){
                            android.app.ActivityManager.MemoryInfo mi=(android.app.ActivityManager.MemoryInfo)r;
                            mi.totalMem=total;mi.availMem=avail;mi.threshold=total/20L;mi.lowMemory=false;
                        }
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: ActivityManager.getMemoryInfo(profile RAM)");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: ActivityManager.getMemoryInfo - "+t.getMessage());}
        try{
            final long total=parseLongSafe(totalStorageValue(),274877906944L);
            final long avail=parseLongSafe(availableStorageValue(),total*70L/100L);
            for(final String mn:new String[]{"getTotalBytes","getAvailableBytes","getFreeBytes"}){
                try{
                    XposedHelpers.findAndHookMethod(android.os.StatFs.class,mn,new XC_MethodHook(){
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            try{p.setResult(mn.equals("getTotalBytes")?total:avail);}catch(Throwable ignore){}
                        }
                    });
                    XposedBridge.log(TAG+" OK: StatFs."+mn);
                }catch(Throwable ignore){}
            }
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: StatFs - "+t.getMessage());}
    }

    private void hookGraphicsFingerprint(final ClassLoader cl){
        final String vendor=gpuVendorValue(),renderer=gpuRendererValue(),version=gpuVersionValue();
        try{
            Class<?> gles=XposedHelpers.findClass("android.opengl.GLES20",cl);
            XposedHelpers.findAndHookMethod(gles,"glGetString",int.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        int name=(Integer)p.args[0];
                        if(name==0x1F00)p.setResult(vendor);
                        else if(name==0x1F01)p.setResult(renderer);
                        else if(name==0x1F02)p.setResult(version);
                        else if(name==0x8B8C)p.setResult("OpenGL ES GLSL ES 3.20");
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: GLES20.glGetString GPU=profile");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: GLES20.glGetString - "+t.getMessage());}
    }

    private XC_MethodHook webSettingsUaHook(){
        return new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                try{
                    Object r=p.getResult();
                    if(r instanceof String){
                        String clean=sanitizeUserAgent((String)r);
                        if(clean!=null)p.setResult(clean);
                    }
                }catch(Throwable ignore){}
            }
        };
    }

    /**
     * 关闭「屏蔽本地模拟器识别」时的平板 UI 判定：
     * 网易云 l1.c()=isPad 除了看 ro.build.characteristics，还会用 Build.BRAND/MODEL 去命中服务端
     * androidPad#notPadConfig 手机黑名单。推送的机型是真实手机(如 Xiaomi 24129PN74G)时会被打回手机。
     * 这里只接管本地 UI 分类返回值，不改 Build.* / profile，因此上报的设备指纹仍是推送数据。
     */
    private void hookUiTabletClassification(final ClassLoader cl){
        String className="com.netease.cloudmusic.utils.l1";
        try{
            Class<?> c=XposedHelpers.findClass(className,cl);
            XposedHelpers.findAndHookMethod(c,"c",new XC_MethodHook(){
                @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    if(!isAntiEmuEnabled())p.setResult(Boolean.TRUE);
                }
            });
            XposedBridge.log(TAG+" OK: UI_TABLET l1.c() isPad override when antiEmu OFF");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: UI_TABLET l1.c - "+t.getMessage());}
        try{
            Class<?> c=XposedHelpers.findClass("com.netease.cloudmusic.utils.t4",cl);
            XposedHelpers.findAndHookMethod(c,"c",new XC_MethodHook(){
                @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    if(!isAntiEmuEnabled())p.setResult(Boolean.TRUE);
                }
            });
            XposedBridge.log(TAG+" OK: UI_TABLET t4.c() characteristics-tablet override when antiEmu OFF");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: UI_TABLET t4.c - "+t.getMessage());}
    }

    /** 反模拟器开启时的附加环境伪装：USB 调试/开发者选项开关是常见本地模拟器特征。 */
    private void hookAntiDetectionExtras(final ClassLoader cl){
        String[][] targets={{"android.provider.Settings$Global","getInt"},{"android.provider.Settings$Secure","getInt"}};
        for(final String[] tg:targets){
            try{
                Class<?> c=XposedHelpers.findClass(tg[0],cl);
                XposedHelpers.findAndHookMethod(c,tg[1],android.content.ContentResolver.class,String.class,int.class,new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try{
                            String k=(String)p.args[1];
                            if("adb_enabled".equals(k)||"development_settings_enabled".equals(k))p.setResult(0);
                        }catch(Throwable ignore){}
                    }
                });
                XposedBridge.log(TAG+" OK: ANTI_SETTINGS "+tg[0]+"."+tg[1]);
            }catch(Throwable t){XposedBridge.log(TAG+" SKIP: ANTI_SETTINGS "+tg[0]+"."+tg[1]);}
        }
        for(final String cn:new String[]{"android.provider.Settings$Global","android.provider.Settings$Secure"}){
            try{
                Class<?> c=XposedHelpers.findClass(cn,cl);
                XposedHelpers.findAndHookMethod(c,"getString",android.content.ContentResolver.class,String.class,new XC_MethodHook(){
                    @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                        try{
                            String k=(String)p.args[1];
                            if("adb_enabled".equals(k)||"development_settings_enabled".equals(k))p.setResult("0");
                        }catch(Throwable ignore){}
                    }
                });
                XposedBridge.log(TAG+" OK: ANTI_SETTINGS "+cn+".getString");
            }catch(Throwable ignore){}
        }
        // NetworkInterface 列表剔除 dummy0/sit0/eth0（LDPlayer 暴露的虚拟网卡名），并按接口返回合理 MAC。
        try{
            XposedHelpers.findAndHookMethod(java.net.NetworkInterface.class,"getNetworkInterfaces",new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        Object r=p.getResult();if(!(r instanceof java.util.Enumeration))return;
                        java.util.Enumeration<?> en=(java.util.Enumeration<?>)r;
                        java.util.ArrayList<java.net.NetworkInterface> keep=new java.util.ArrayList<>();
                        while(en.hasMoreElements()){
                            Object o=en.nextElement();
                            if(o instanceof java.net.NetworkInterface){
                                String n=((java.net.NetworkInterface)o).getName();
                                if("dummy0".equals(n)||"sit0".equals(n)||"eth0".equals(n)||"radio0".equals(n))continue;
                                keep.add((java.net.NetworkInterface)o);
                            }
                        }
                        p.setResult(java.util.Collections.enumeration(keep));
                    }catch(Throwable ignore){}
                }
            });
            XposedHelpers.findAndHookMethod(java.net.NetworkInterface.class,"getByName",String.class,new XC_MethodHook(){
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    try{
                        String n=(String)p.args[0];
                        if("dummy0".equals(n)||"sit0".equals(n)||"eth0".equals(n)||"radio0".equals(n))p.setResult(null);
                    }catch(Throwable ignore){}
                }
            });
            XposedBridge.log(TAG+" OK: ANTI_NETWORK interface list sanitized");
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: ANTI_NETWORK - "+t.getMessage());}
    }

    private void safeHook(Class<?> c,String m,Object v){
        try{XposedHelpers.findAndHookMethod(c,m,new XC_MethodHook(){
            @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {p.setResult(v);}});
            XposedBridge.log(TAG+" OK: "+c.getSimpleName()+"."+m);
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: "+c.getSimpleName()+"."+m);}
    }
    private void safeHook(Class<?> c,String m,XC_MethodHook cb){
        try{XposedHelpers.findAndHookMethod(c,m,cb);XposedBridge.log(TAG+" OK: "+c.getSimpleName()+"."+m);}
        catch(Throwable t){XposedBridge.log(TAG+" SKIP: "+c.getSimpleName()+"."+m);}
    }
    private void safeHookHook(String c,String m,ClassLoader cl,XC_MethodHook cb,Class<?>... types){
        try{
            Class<?> cls=cl!=null?cl.loadClass(c):Class.forName(c);
            Object[] a=new Object[types.length+1];
            System.arraycopy(types,0,a,0,types.length);a[types.length]=cb;
            XposedHelpers.findAndHookMethod(cls,m,a);
            XposedBridge.log(TAG+" OK: "+c+"."+m);
        }catch(Throwable t){XposedBridge.log(TAG+" SKIP: "+c+"."+m);}
    }
    private void safeSetStatic(Class<?> c,String f,Object v){
        try{XposedHelpers.setStaticObjectField(c,f,v);XposedBridge.log(TAG+" OK field: "+c.getSimpleName()+"."+f);}
        catch(Throwable t){XposedBridge.log(TAG+" SKIP field: "+f);}
    }
}
