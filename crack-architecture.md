## macOS 破解三大方法总览

定位到验证函数后，有三种实施破解的方法，按持久性和侵入性递增：

| 方法 | 原理 | 持久性 | 侵入性 | 适用场景 |
|------|------|--------|--------|----------|
| **运行时注入 (Frida/LLDB)** | 不改磁盘文件，在进程运行时注入脚本或调试器修改内存 | 临时（关闭即失效） | 零（不修改任何文件） | 逆向分析、定位验证逻辑、恶意样本研究 |
| **动态库注入 (insert_dylib)** | 给二进制加 `LC_LOAD_DYLIB` 依赖自定义 dylib，在 dylib 中 hook/覆写目标函数 | 永久 | 中（修改 Load Commands + 重签名） | **推荐的破解方式**：改动小、逻辑集中在 dylib、易维护 |
| **二进制直接修改** | 在 IDA/Hopper 中直接改指令（NOP、翻转跳转、强制返回值），或程序化操作 Mach-O 写入自定义字节 | 永久 | 高（直接改原二进制代码段） | 简单的单点 patch（如翻转一个 jz→jnz） |

### 方法选择决策

```
验证逻辑是单个条件跳转？
  → 二进制直接修改（一个 NOP 或翻转跳转就够）

验证逻辑分散在多个函数？
  → 动态库注入（一个 dylib 统一 hook 多个函数，不用到处改指令）

只是分析/还不确定验证逻辑？
  → 运行时注入（Frida trace / LLDB 断点，快速验证假设）

需要 hook ObjC 方法 / 拦截网络 / 替换公钥？
  → 动态库注入（ObjC swizzling / NSURLProtocol / fishhook 等技术都需要代码载体）
```

### 三种方法的典型工作流

**1. 运行时注入（分析阶段）**
```bash
# Frida: 快速验证 hook 效果
frida-trace -m "-[*License* *]" -n "AppName"
# 确认 isLicensed 返回 YES 能激活后，再编写持久化方案

# LLDB: 断点分析参数和返回值
lldb -p $(pgrep AppName)
b -[LicenseManager isLicensed]
# 执行到断点后 register write x0 1 测试效果
```

**2. 动态库注入（推荐的持久化方式）**
```
编写 hook.m → 编译 dylib → insert_dylib 注入 → 重签名 → 完成
优势：原二进制逻辑改动极小（只加了一条 Load Command），
     所有破解逻辑集中在 dylib 中，便于更新和维护
```

**3. 二进制直接修改（简单场景）**
```
IDA/Hopper 中定位指令 → patch_asm 或手动改字节 → 导出/替换二进制 → 重签名
适用：验证逻辑极简（单个 if 判断），一两条指令就能搞定
工具：IDA patch_asm、Hopper "Modify → Assemble Instruction"、hex editor
```

## 完整破解架构模板（一键脚本）

对于需要多组件配合的复杂破解（如 license hook + helper patch + keygen），应封装为一键脚本。

### 架构选择

**1. DYLD_INSERT + 原始签名保持（推荐）**
```
App.app 完全不动（保留原始 Apple 签名）
├── Hook dylib: DYLD_INSERT_LIBRARIES 注入
├── Helper: 仅补丁 /Library/PrivilegedHelperTools/ 中的系统副本
├── LaunchDaemon: 手动创建 plist 指向补丁后的 helper
└── Keygen: Python 脚本生成 license
```
优势：App 保留所有 entitlements，System Extension / Enhanced Mode 可正常安装。

**2. insert_dylib 静态注入（需关闭 SIP）**
```
App.app 被修改（需重签名，需关闭 SIP）
├── Hook dylib: 放在 Contents/MacOS/ 旁边（@executable_path/hook.dylib）
├── 主二进制: 被 insert_dylib 修改 LC_LOAD_WEAK_DYLIB
├── 重签名: 逐组件 ad-hoc 签名（先 dylib → 再主二进制 with entitlements）
└── 优势: 可从 Dock/Launchpad 正常启动，无需脚本
```
劣势：需要关闭 SIP；ad-hoc 签名在 CSM 开启时可能被 SIGKILL。
注意：**不要用 `--deep` 签名**，会覆盖子组件 entitlements；不要把 dylib 放 Frameworks/ 会影响 sealed resources。

### 一键脚本结构模板

```bash
#!/bin/bash
set -e
# 1. 检查 SIP
# 2. 关闭目标 App
# 3. 验证原版 App 签名（TeamIdentifier 校验）
# 4. 编译 hook dylib（clang -arch arm64 -arch x86_64 -dynamiclib）
# 5. 补丁 Helper（复制到 /Library/PrivilegedHelperTools/ → patch → 重签）
# 6. 安装 LaunchDaemon（创建 plist → launchctl load）
# 7. 首次启动获取 Device ID
# 8. 生成 License（keygen.py）
# 9. 创建日常启动脚本
# 10. 启动 App
```

### 常见陷阱清单

| 陷阱 | 现象 | 解决 |
|------|------|------|
| 修改 App 主二进制后未关 SIP | SIGKILL (Code Signature Invalid) | 关闭 SIP，或改用 DYLD_INSERT_LIBRARIES |
| 修改 Info.plist | "invalid Info.plist" + entitlements 丢失 | 不动 Info.plist，手动创建 LaunchDaemon |
| `--deep` 签名 | Extension 权限丢失，功能失效 | **禁止使用 --deep**，逐组件签名并保留各自 entitlements |
| dylib 放在 Frameworks/ | sealed resources 校验失败 | dylib 放 Contents/MacOS/，用 @executable_path/hook.dylib |
| Helper 签名串未完整替换 | Helper 拒绝连接 | 用 `grep -a -b -o` 找所有签名字符串偏移 |
| Universal Binary 只 patch 一个 slice | 另一架构 crash | 两个 slice 都要 patch，签名用 `--all-architectures` |
| 编译 dylib 缺少 arm64e | `fat file, but missing compatible architecture` | 必须加 `-arch arm64e` 编译 |
| keygen 加密参数错误 | "License information is incorrect" | 仔细匹配 IV、key 的来源（如 SHA256 前16/后16字节） |
| DYLD hook 影响子进程 | Dashboard/Helper crash | constructor 中检查进程名，非目标进程跳过 |
| interpose exit/_exit 全局拦截 | App 无法正常退出 (Cmd+Q 无效) | 不要 interpose exit，改用 hook longLongForKey 控制授权状态 |
| hook terminate: 无差别拦截 | 同上，用户无法关闭 App | 仅在需要时拦截特定退出路径，不要拦截 NSApplication terminate: |

---

## System Extension / Network Extension 破解 (增强模式)

某些 macOS 应用（如 Surge、Little Snitch、Proxyman）依赖 System Extension (SEXT) 中的 Network Extension (NE) 实现高级网络功能。NE 以独立进程运行，有独立签名验证和 license 检查，`DYLD_INSERT_LIBRARIES` 对其无效（系统级 daemon），需要专门的破解策略。

### 核心架构理解

```
App 主进程
  ↕ XPC / App Group 共享数据
NE 进程 (com.xxx.ne)
  → 独立二进制，运行在 /Library/SystemExtensions/<UUID>/
  → 由 nesessionmanager 管理生命周期
  → 有独立的 license 验证逻辑
  → 验证失败时调用 setTunnelNetworkSettings:nil 自行拆除隧道
```

**关键系统组件：**
| 组件 | 路径/位置 | 作用 |
|------|-----------|------|
| `sysextd` | 系统 daemon | 管理 System Extension 安装/卸载，验证 `db.plist` |
| `nesessionmanager` | 系统 daemon | 管理 NE 会话，执行代码签名验证（`DesignatedRequirement`） |
| `db.plist` | `/Library/SystemExtensions/db.plist` | SEXT 数据库，记录已安装扩展的 cdhash、teamID、状态 |
| NE 配置 plist | `/Library/Preferences/com.apple.networkextension.plist` | NE 配置文件，含 `DesignatedRequirement`（NSKeyedArchiver 格式） |
| App Group 容器 | `~/Library/Group Containers/<TeamID>.group.<BundleID>/` | App 与 NE 共享 license 数据的通道 |

### NE 破解完整策略

**DYLD_INSERT_LIBRARIES 对 NE 无效** — NE 由 `launchd` 以系统级 daemon 启动，`launchctl setenv` 只影响用户域。必须使用 `insert_dylib` 静态注入。

#### Step 1: 编译 Hook Dylib（注入到 NE 进程）

Hook dylib 需要覆盖多层验证：

```objc
// 1. 替换公钥 — Hook NSData init 方法拦截 PEM 公钥加载
//    匹配特征: length == <原始key长度> && 以 "-----BEGIN PUBLIC KEY-----" 开头
//    替换为自己生成的公钥

// 2. 内存 patch _NSAAuthorityPublicKey 等返回公钥的函数
//    通过 _dyld_image_count() / _dyld_get_image_name() 定位 NE image
//    用 vm_protect + 直接写 ARM64 指令的方式 patch 函数入口
//    注意: 使用 vm_protect() 而非 mach_vm_protect()，后者对 NE 进程可能不可用
//    注意: patch 后必须调用 sys_icache_invalidate() 刷新指令缓存

// 3. patch Security 框架函数 — SecKeyVerifySignature / SecTrustEvaluateWithError
//    通过 dlopen + dlsym 获取函数地址，直接覆写入口指令
//    SecKeyVerifySignature: MOV W0, #1; RET
//    SecTrustEvaluateWithError: CBZ X1, +12; STR XZR, [X1]; MOV W0, #1; RET
//    （SecTrustEvaluateWithError 的第二个参数是 CFErrorRef*，需要清零）

// 4. 拦截 setTunnelNetworkSettings:nil — 防止 NE 自行拆除隧道
//    NE 内部 license 验证失败时会调用 setTunnelNetworkSettings:nil
//    Hook NEPacketTunnelProvider 的 setTunnelNetworkSettings:completionHandler:
//    当 settings == nil 时直接返回（调用 completion(nil)），不传递给原始实现
//    这是最关键的一步 — 即使前面所有验证绕过都不完美，只要拦截了 nil 调用，隧道就不会断
```

**vm_protect 内存 patch 的 ARM64 指令生成模板：**
```c
// 将任意 64 位值加载到 X0 并返回（替换函数入口）
uint64_t retval = (uint64_t)(void*)target_object;
uint32_t *code = (uint32_t*)func_addr;
code[0] = 0xD2800000 | ((retval & 0xFFFF) << 5);           // MOVZ X0, #imm16
code[1] = 0xF2A00000 | (((retval >> 16) & 0xFFFF) << 5);   // MOVK X0, #imm16, LSL #16
code[2] = 0xF2C00000 | (((retval >> 32) & 0xFFFF) << 5);   // MOVK X0, #imm16, LSL #32
code[3] = 0xF2E00000 | (((retval >> 48) & 0xFFFF) << 5);   // MOVK X0, #imm16, LSL #48
code[4] = 0xD65F03C0;                                       // RET
sys_icache_invalidate(func_addr, 20);
```

#### Step 2: 注入 Dylib 到 NE 二进制

```bash
# 1. 从 App bundle 恢复原版 NE 二进制（保持干净基础）
NE_SRC="$APP/Contents/Library/SystemExtensions/com.xxx.ne.systemextension"
NE_INSTALLED="/Library/SystemExtensions/<UUID>/com.xxx.ne.systemextension"
cp -f "$NE_SRC/Contents/MacOS/com.xxx.ne" "$NE_INSTALLED/Contents/MacOS/com.xxx.ne"

# 2. 将 hook dylib 放入 NE 的 Frameworks 目录
mkdir -p "$NE_INSTALLED/Contents/Frameworks"
cp -f NEKeyPatch.dylib "$NE_INSTALLED/Contents/Frameworks/"

# 3. 用 insert_dylib 注入 LC_LOAD_WEAK_DYLIB
#    --weak: 使用 LC_LOAD_WEAK_DYLIB 而非 LC_LOAD_DYLIB，dylib 缺失不会 crash
#    --no-strip-codesig: 保留原始签名信息（后续会重签）
#    @rpath: NE 的 rpath 通常包含 Contents/Frameworks
insert_dylib --inplace --weak --all-yes --no-strip-codesig \
    "@rpath/NEKeyPatch.dylib" "$NE_INSTALLED/Contents/MacOS/com.xxx.ne"

# 4. 带 entitlements 重签名（必须保留原始 entitlements！）
#    签名顺序: dylib → 二进制 → bundle
codesign -f -s - --entitlements ne_entitlements.plist "$NE_INSTALLED/Contents/Frameworks/NEKeyPatch.dylib"
codesign -f -s - --entitlements ne_entitlements.plist --all-architectures "$NE_INSTALLED/Contents/MacOS/com.xxx.ne"
codesign -f -s - --entitlements ne_entitlements.plist "$NE_INSTALLED"
```

**NE Entitlements 必须包含的关键项：**
- `com.apple.application-identifier` — 格式: `<TeamID>.<BundleID>`
- `com.apple.developer.networking.networkextension` — 值: `packet-tunnel-provider-systemextension`
- `com.apple.developer.team-identifier` — 原始 TeamID
- `com.apple.security.application-groups` — App Group 标识

提取方法: `codesign -d --entitlements :- /path/to/original/ne/binary > ne_entitlements.plist`

#### Step 3: 更新 db.plist 中的 cdhash

重签名后 cdhash 变化，必须更新 `/Library/SystemExtensions/db.plist`，否则 `sysextd` 拒绝加载。

```bash
DB="/Library/SystemExtensions/db.plist"
ARM64_CDHASH=$(codesign -dvvv --arch arm64 "$NE_BIN" 2>&1 | grep "^CDHash=" | cut -d= -f2)

# 替换 stagedCdhashes（假设 NE 是 extensions 数组中的第一个）
/usr/libexec/PlistBuddy -c "Delete :extensions:0:stagedCdhashes" "$DB" 2>/dev/null
/usr/libexec/PlistBuddy -c "Add :extensions:0:stagedCdhashes dict" "$DB"
/usr/libexec/PlistBuddy -c "Add :extensions:0:stagedCdhashes:$ARM64_CDHASH dict" "$DB"
/usr/libexec/PlistBuddy -c "Add :extensions:0:stagedCdhashes:$ARM64_CDHASH:cpusubtype integer 0" "$DB"
/usr/libexec/PlistBuddy -c "Add :extensions:0:stagedCdhashes:$ARM64_CDHASH:cputype integer 16777228" "$DB"
```

#### Step 4: 修改 nesessionmanager 的 DesignatedRequirement

`nesessionmanager` 对 NE 二进制执行独立的代码签名验证，检查 `/Library/Preferences/com.apple.networkextension.plist` 中的 `DesignatedRequirement`。原始值通常包含完整的证书链验证（`anchor apple generic and identifier ... and certificate leaf[subject.OU] = ...`），ad-hoc 签名无法通过。

```python
# 修改 DesignatedRequirement — 注意该 plist 是 NSKeyedArchiver 格式
import plistlib
path = "/Library/Preferences/com.apple.networkextension.plist"
with open(path, "rb") as f:
    plist = plistlib.load(f)
objects = plist["$objects"]
for i, obj in enumerate(objects):
    if isinstance(obj, str) and "anchor apple generic" in obj and "com.xxx.ne" in obj:
        objects[i] = 'identifier "com.xxx.ne"'  # 只检查 identifier，不验证签名链
with open(path, "wb") as f:
    plistlib.dump(plist, f, fmt=plistlib.FMT_BINARY)  # 必须用 FMT_BINARY！
```

**关键注意事项：**
- `com.apple.networkextension.plist` 使用 **NSKeyedArchiver 序列化**，不是普通 plist
- `$objects` 数组中的字符串可以直接替换，但**绝对不能改变数组长度或调整索引**，否则所有 UID 引用断裂
- **必须用 `plistlib.FMT_BINARY`** 写回，否则 `nesessionmanager` 无法读取
- 如果 plist 被损坏（`ExpatError: no element found` 或 `Failed to load configuration`），直接删除该文件，然后在 App UI 中重新启用 NE，系统会自动重建

#### Step 5: 建立 App Group 共享容器

NE 进程通过 App Group 容器读取 license 数据。App Group 路径: `~/Library/Group Containers/<TeamID>.group.<BundleID>/`

```bash
GROUP_DIR="$HOME/Library/Group Containers/YCKFLA6N72.group.com.nssurge.surge-mac"
mkdir -p "$GROUP_DIR/Library/Preferences"

# License 数据通过 xattr 共享（某些 app 用 xattr 而非文件）
xattr -w com.xxx.nsa.3 "$LICENSE_JSON" "$GROUP_DIR"
xattr -w com.xxx.nsa.3 "$LICENSE_JSON" "$HOME/Library/Application Support/com.xxx"
```

#### Step 6: 重启相关服务

```bash
killall -9 cfprefsd sysextd nesessionmanager 2>/dev/null || true
sleep 1
# cfprefsd: 刷新 plist 缓存（修改了 networkextension.plist 后必须重启）
# sysextd: 重新加载 db.plist
# nesessionmanager: 重新读取 DesignatedRequirement，启动 NE 进程
```

### NE 破解陷阱清单

| 陷阱 | 现象 | 原因与解决 |
|------|------|------------|
| `DYLD_INSERT_LIBRARIES` 对 NE 无效 | Hook dylib NOT loaded | NE 是系统级 daemon，`launchctl setenv` 只影响用户域。用 `insert_dylib` 静态注入 |
| `mach_vm_protect` 在 NE 中失败 | `vm_protect failed: 2` | 使用 `vm_protect()` 替代 `mach_vm_protect()`。加入 `#include <libkern/OSCacheControl.h>` |
| NE 启动后立即退出 (exit code 78) | `EX_CONFIG` / `clear configuration` | `nesessionmanager` 签名验证失败。修改 `DesignatedRequirement` |
| NE 启动后几秒退出 | `OS_REASON_JETSAM` 或 `clear configuration` | NE 内部 license 验证失败后调用 `setTunnelNetworkSettings:nil`。Hook 该方法拦截 nil 调用 |
| 修改 networkextension.plist 后配置加载失败 | `Failed to load configuration with ID xxx` | NSKeyedArchiver 索引被破坏。删除 plist，在 App UI 重新启用 NE |
| `plistlib.dump` 写入后 plist 损坏 | `ExpatError: no element found` | 忘记指定 `fmt=plistlib.FMT_BINARY`，写出了 XML 格式 |
| `plistlib` 报 `unsupported type: UID` | Python 低版本不支持 | 确保 Python 3.8+，使用 `plistlib.FMT_BINARY` |
| db.plist cdhash 不匹配 | `extensionNotFound` (error 4) | 重签名后未更新 db.plist 中的 stagedCdhashes |
| NE 找不到 license 数据 | 功能启用但行为异常 | App Group 容器未创建，或 xattr/文件未写入。确保 `~/Library/Group Containers/<TeamID>.group.*` 存在且包含 license |
| 多次重装后 db.plist 有冲突条目 | SEXT 安装失败 | 清理 db.plist 中的重复/空条目，删除 `/Library/SystemExtensions/` 下的空 UUID 目录 |
| UI 关闭再开启增强模式后失败 | `Signature check failed: 代码未能满足指定的代码要求` | App 每次 save NE 配置都会重写 plist，恢复原始严格 DesignatedRequirement。**不要用轮询 daemon**，在 App 主进程的 hook dylib 中 hook `NETunnelProviderManager saveToPreferencesWithCompletionHandler:`，在 completion 回调中自动重新 patch requirement |
| activate.sh patch 后 NE 不生效 | 旧 NE 进程仍在运行 | patch 了磁盘上的二进制但内存中还是老的。脚本中必须 `kill -9` 旧 NE 进程 + `killall nesessionmanager` 强制重启 |

### NE 破解调试技巧

```bash
# 实时监控 NE 相关日志
log stream --predicate 'subsystem == "com.apple.networkextension" OR process == "nesessionmanager" OR process == "sysextd"' --level debug

# 检查 NE 进程状态
launchctl print system/com.apple.networkextension.ne.<UUID>

# 查看已安装的 System Extensions
systemextensionsctl list

# 查看 NE 进程是否加载了 hook dylib
otool -L /Library/SystemExtensions/<UUID>/com.xxx.ne.systemextension/Contents/MacOS/com.xxx.ne

# 检查 nesessionmanager 的签名验证结果
log show --last 5m --predicate 'process == "nesessionmanager"' | grep -i "signature\|requirement\|check"
```
