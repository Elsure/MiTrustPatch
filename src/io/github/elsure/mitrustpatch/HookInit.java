package io.github.elsure.mitrustpatch;

import android.app.AlertDialog;
import android.app.Dialog;
import android.util.Log;
import android.view.Window;
import android.view.WindowManager;

import org.json.JSONObject;

import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookInit implements IXposedHookLoadPackage {

    private static final String TAG = "MiTrustPatch";
    private static final String TARGET_PKG = "com.xiaomi.trustservice";
    private static final int SECURITY_LEVEL_GREEN = 4;
    private static final int EVENT_GET_REMOTE_STATUS = 16;
    private static final int TYPE_APPLICATION_OVERLAY = 2038; // 0x7f6

    static void log(String msg) {
        try {
            XposedBridge.log(TAG + ": " + msg);
        } catch (Throwable ignored) {}
        try {
            Log.i(TAG, msg);
        } catch (Throwable ignored) {}
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TARGET_PKG.equals(lpparam.packageName)) {
            return;
        }

        log("Successfully injected into " + lpparam.packageName + " (process: " + lpparam.processName + ")");

        ClassLoader cl = lpparam.classLoader;
        boolean hooked = false;

        // 1. Universal DEX-based discovery: find (*, String, boolean) -> int referencing "unlock_l1" & "unlock_l2"
        String apkPath = (lpparam.appInfo != null) ? lpparam.appInfo.sourceDir : null;
        if (apkPath != null) {
            long startMs = System.currentTimeMillis();
            List<DexFinder.MethodTarget> targets = DexFinder.findEvaluatorMethods(apkPath);
            Set<String> hookedKeys = new HashSet<>();
            for (DexFinder.MethodTarget target : targets) {
                String key = target.className + "#" + target.methodName;
                if (!hookedKeys.add(key)) {
                    continue;
                }
                try {
                    Class<?> cls = XposedHelpers.findClassIfExists(target.className, cl);
                    if (cls != null && hookEvaluatorClass(cls, target.methodName)) {
                        log("Dynamically hooked evaluator via DEX scan: " + key + " (" + (System.currentTimeMillis() - startMs) + "ms)");
                        hooked = true;
                    }
                } catch (Throwable t) {
                    log("Error hooking DEX target " + key + ": " + t);
                }
            }
        }

        // 2. Fallback to known / common obfuscated names if DEX scan found nothing
        if (!hooked) {
            log("DEX scan found no targets, falling back to candidate class probing...");
            String[] candidateClasses = new String[] { "Y0.h", "R0.h", "Z0.h", "S0.h", "X0.h" };
            for (String clsName : candidateClasses) {
                Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
                if (cls != null && hookEvaluatorClass(cls, null)) {
                    log("Hooked status evaluator in candidate class: " + clsName);
                    hooked = true;
                }
            }
            if (!hooked) {
                for (char c1 = 'A'; c1 <= 'Z'; c1++) {
                    String clsName = c1 + "0.h";
                    Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
                    if (cls != null && hookEvaluatorClass(cls, null)) {
                        log("Discovered status evaluator in fallback class: " + clsName);
                        hooked = true;
                        break;
                    }
                }
            }
        }

        if (!hooked) {
            log("WARNING: Could not locate status evaluator in " + TARGET_PKG);
        }

        // 3. Universal overlay AlertDialog guard (version-agnostic, no obfuscated class names)
        try {
            XposedHelpers.findAndHookMethod(Dialog.class, "show", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (!(param.thisObject instanceof AlertDialog)) {
                        return;
                    }
                    Dialog dialog = (Dialog) param.thisObject;
                    Window window = dialog.getWindow();
                    if (window != null) {
                        WindowManager.LayoutParams attrs = window.getAttributes();
                        if (attrs != null && attrs.type == TYPE_APPLICATION_OVERLAY) {
                            log("Blocked system overlay AlertDialog.show() (" + dialog.getClass().getName() + ")");
                            param.setResult(null);
                        }
                    }
                }
            });
            log("Installed universal overlay AlertDialog guard");
        } catch (Throwable t) {
            log("Failed to install Dialog.show guard: " + t);
        }
    }

    private static boolean hookEvaluatorClass(Class<?> cls, String targetMethodName) {
        boolean any = false;
        Class<?> jsonWrapperType = null;

        for (final Method m : cls.getDeclaredMethods()) {
            if (targetMethodName != null && !targetMethodName.equals(m.getName())) {
                continue;
            }
            Class<?>[] params = m.getParameterTypes();
            if (params.length == 3 &&
                params[1] == String.class &&
                (params[2] == boolean.class || params[2] == Boolean.class) &&
                m.getReturnType() == int.class) {

                jsonWrapperType = params[0];
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        Object resObj = param.getResult();
                        int res = (resObj instanceof Integer) ? (Integer) resObj : -1;
                        Object deviceId = param.args[1];
                        Object isRemote = param.args[2];
                        log("Evaluator " + cls.getName() + "." + m.getName() + " returned: " + res
                            + " (id=" + deviceId + ", isRemote=" + isRemote + ")");

                        if (res != SECURITY_LEVEL_GREEN) {
                            log("Overriding risk code " + res + " -> " + SECURITY_LEVEL_GREEN + " for device " + deviceId);
                            param.setResult(SECURITY_LEVEL_GREEN);
                        }
                    }
                });
                any = true;
            }
        }

        if (any && jsonWrapperType != null) {
            hookRemoteStatusQuerySilencer(cls, jsonWrapperType);
        }

        return any;
    }

    /**
     * Suppresses replies to peer GET_REMOTE_STATUS (event_name == 16) queries so unpatched
     * peer devices time out gracefully to code 4 (GREEN) instead of receiving raw mismatch proof.
     */
    private static void hookRemoteStatusQuerySilencer(final Class<?> cls, final Class<?> jsonWrapperType) {
        for (final Method m : cls.getDeclaredMethods()) {
            if (m.getReturnType() != void.class) {
                continue;
            }
            Class<?>[] params = m.getParameterTypes();
            if (params.length != 3) {
                continue;
            }
            int jsonArgIdx = -1;
            boolean hasStringArg = false;
            for (int i = 0; i < params.length; i++) {
                if (params[i] == jsonWrapperType) {
                    jsonArgIdx = i;
                } else if (params[i] == String.class) {
                    hasStringArg = true;
                }
            }
            if (jsonArgIdx < 0 || !hasStringArg) {
                continue;
            }

            final int targetArgIndex = jsonArgIdx;
            XposedBridge.hookMethod(m, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    Object jsonArg = param.args[targetArgIndex];
                    if (jsonArg == null) {
                        return;
                    }
                    try {
                        JSONObject obj = new JSONObject(jsonArg.toString());
                        if (obj.optInt("event_name", -1) == EVENT_GET_REMOTE_STATUS) {
                            log("Silenced GET_REMOTE_STATUS (event_name=16) in " + cls.getName() + "." + m.getName());
                            param.setResult(null);
                        }
                    } catch (Throwable ignored) {}
                }
            });
            log("Hooked remote status event handler: " + cls.getName() + "." + m.getName() + " (jsonArg=" + targetArgIndex + ")");
        }
    }
}
