# MiTrustPatch

一个轻量、零权限、不依赖固定混淆类名的 LSPosed 模块，用于修复小米 HyperOS 设备在解锁 Bootloader / Root 后，使用**小米妙享桌面**与**跨端解锁**时被 `MiTrustService`（`com.xiaomi.trustservice`）判定为“系统被篡改”并弹窗阻断的问题。

## 核心特性

- **通用版本适配**：内置纯 Java DEX 字节码扫描器（[DexFinder.java](src/io/github/elsure/mitrustpatch/DexFinder.java)），在注入时自动通过方法签名与 `"unlock_l1"` / `"unlock_l2"` 字符串常量定位风险评估方法，无需为不同 HyperOS 版本硬编码 R8 混淆类名，也不依赖任何 Native `.so` 库。
- **保留跨端解锁能力**：与“直接冻结 `MiTrustService`”不同，本模块保持信任服务存活并直接将其评估等级覆写为 `SECURITY_LEVEL_GREEN (4)`，因此**妙享桌面**与**跨端解锁**均可正常工作。
- **通用弹窗兜底拦截**：Hook `android.app.Dialog.show()`，拦截 `com.xiaomi.trustservice` 弹出的 `TYPE_APPLICATION_OVERLAY (2038)` 警告弹窗。
- **零权限、极简体积**：不申请任何 Android 运行时或普通权限，编译后 APK 体积仅约 10 KB。

## 工作原理

1. 小米互联时，设备两端通过 `MiTrustService` 与底层 HAL `vendor.xiaomi.hardware.mrm.IMrm` 交互并校验环境完整性（如 `unlock_l1`、`unlock_l2`、`root_l1`、`selinux_l1`）。
2. 当硬件状态不一致（例如 `unlock_l1="locked"` 与 `unlock_l2="unlocked"`）或检测到 `unlocked + root + Permissive` 时，风险评估方法会返回风险码 `1`，触发“系统被篡改”弹窗并阻断互联/跨端解锁。
3. 本模块注入 `com.xiaomi.trustservice` 后：
   - 动态定位方法签名 `(*, String, boolean) -> int` 且引用 `"unlock_l1"` 与 `"unlock_l2"` 的风险评估方法，将非 `4` 的返回值统一覆写为 `4`（`SECURITY_LEVEL_GREEN`）；
   - 拦截对端发来的 `GET_REMOTE_STATUS`（`event_name == 16`）状态查询请求，避免向未打 Patch 的正常对端回传原始异常证明（对端 5 秒超时后按 `4` 绿灯放行，兼顾单端与双端场景）；
   - 兜底拦截 `com.xiaomi.trustservice` 发起的悬浮警告 `AlertDialog`。

## 使用方法

1. 安装 `MiTrustPatch.apk`（无需任何权限）。
2. 打开 **LSPosed** -> **模块** -> 启用 **MiTrustPatch**。
3. 在模块作用域中点击右上角菜单开启 **“显示系统应用”**，勾选 **`com.xiaomi.trustservice`**。
4. 确保 `com.xiaomi.trustservice` **未被** Root 隐藏工具（如 Magisk 排除列表 / DenyList、Shamiko、KernelSU/APatch 默认卸载策略）跳过注入。
5. **重启设备**。

> **单端/双端说明**：v2.1 已拦截对端 `GET_REMOTE_STATUS`（`event_name == 16`）查询，即使只有手机 Root、对端平板为正常未 Root 环境，也可单端生效；若双端均已 Root，建议双端同时启用以获得零等待的即时绿灯体验。

## 日志验证

在 LSPosed 日志中搜索 `MiTrustPatch`，正常生效时应看到类似输出：

```text
MiTrustPatch: Successfully injected into com.xiaomi.trustservice (process: com.xiaomi.trustservice)
MiTrustPatch: Dynamically hooked evaluator via DEX scan: R0.h#c (99ms)
MiTrustPatch: Installed universal overlay AlertDialog guard
```

## 从源码编译

需要 JDK 11+、Android SDK（`build-tools` 与 `android-35`）以及 `XposedBridgeAPI-82.jar`：

```powershell
.\build.ps1 `
  -AndroidSdk "D:\Develop\Android_SDK" `
  -XposedApiJar "path\to\XposedBridgeAPI-82.jar"
```

## License

[MIT](LICENSE)
