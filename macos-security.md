## macOS 安全机制与应对

### SIP (System Integrity Protection)
- 保护 /System, /usr (除 /usr/local), /bin, /sbin 和系统进程
- 用户态 app 不受影响, 可正常分析和 patch
- 如需调试系统进程: `csrutil disable`（需进入 Recovery Mode）

### 代码签名与 Gatekeeper
- Patch 后 **必须** 重签名, 否则 macOS 拒绝运行
- ad-hoc 签名: `codesign -s - -f --deep App.app`
- 移除隔离: `xattr -cr App.app`
- 检查签名: `codesign -d -vv App.app`

### CSM (Code Signing Monitor) — macOS 13+ 关键机制
- macOS 13+ 引入，持续监控进程代码页的签名状态
- **ad-hoc 签名的二进制在 CSM 启用时可能被 SIGKILL** (`EXC_CRASH`, `SIGKILL (Code Signature Invalid)`, `Taskgated Invalid Signature`)
- CSM 检查 crash log 标志：`"codeSigningMonitor": 1`
- **关键规则**：
  - 原始 Apple 签名的二进制 + `DYLD_INSERT_LIBRARIES`（SIP 关闭时）→ **可行**，CSM 不阻止
  - `insert_dylib` 修改二进制 + ad-hoc 重签 → **CSM 可能 SIGKILL**
  - 修改 `Info.plist` → **破坏 bundle sealed resources**，必须重签整个 app
- **推荐策略**：优先使用 `DYLD_INSERT_LIBRARIES`，保持原始二进制签名不变

### Hardened Runtime
- 阻止 `DYLD_INSERT_LIBRARIES` 注入
- 阻止调试器附加 (除非有 `get-task-allow` entitlement)
- 应对: 移除签名后重签名 (丢失 hardened runtime), 或用 insert_dylib 静态注入
- **SIP 关闭时**，DYLD_INSERT_LIBRARIES 可绕过 Hardened Runtime 限制，无需重签

### Library Validation
- App 拒绝加载非自身签名的 dylib
- 需要 `com.apple.security.cs.disable-library-validation` entitlement, 或移除签名重签

### Entitlements 保留（重签名时）
- **`--deep` 标志会覆盖子组件的 entitlements**，导致关键权限丢失
- 正确签名顺序：内层组件（Frameworks、Helper）→ 主二进制（带 `--entitlements`）→ App bundle
- 提取原始 entitlements：`codesign -d --entitlements :- App.app/Contents/MacOS/Binary > ent.plist`
- 签名时保留：`codesign -f -s - --entitlements ent.plist App.app/Contents/MacOS/Binary`
- 关键 entitlements 示例：
  - `com.apple.developer.system-extension.install` — 系统扩展安装（增强模式）
  - `com.apple.developer.networking.networkextension` — 网络扩展
  - `com.apple.developer.networking.vmnet` — 虚拟网络

### Privileged Helper (SMJobBless) 补丁
很多 macOS 应用使用 Privileged Helper 执行需要 root 权限的操作（如设置系统代理、安装系统扩展）。Helper 有独立的签名验证机制。

**Helper 签名验证架构**：
- Helper 二进制内嵌 plist 包含 `SMAuthorizedClients`（指定哪些 app 可以控制它）
- App 的 `Info.plist` 包含 `SMPrivilegedExecutables`（指定信任的 helper）
- 两者都包含 Apple 证书链验证字符串如 `anchor apple generic and identifier "xxx" and certificate ...`

**Helper 授权检查函数特征**：
```
SecStaticCodeCreateWithPath → SecRequirementCreateWithString → SecStaticCodeCheckValidity
多次调用结果累加，最终 cbz/je 判断是否全部通过
```

**补丁策略**：
1. **补丁授权检查函数**：函数入口改为 `return 0`
   - x86_64: `31 c0 c3 90` (xor eax,eax; ret; nop)
   - arm64: `00 00 80 52 c0 03 5f d6` (mov w0,#0; ret)
2. **补丁嵌入式签名字符串**：将完整证书要求缩短为 `identifier "xxx"`，剩余空间填充 `\x09`
3. **修改 App Info.plist 的 `SMPrivilegedExecutables`**：匹配简化后的 helper 签名
4. **重要**：只补丁 `/Library/PrivilegedHelperTools/` 中的 helper 副本，不动 App 内原件

**完整 Helper 补丁流程**：
```bash
# 1. 找 helper 二进制
HELPER="/Applications/App.app/Contents/Library/LaunchServices/com.xxx.helper"

# 2. 复制到系统目录
sudo cp "$HELPER" /Library/PrivilegedHelperTools/com.xxx.helper

# 3. 补丁系统副本（用 dd + xxd 写入字节）
echo "00 00 80 52 c0 03 5f d6" | xxd -r -p > /tmp/patch.bin
sudo dd if=/tmp/patch.bin of=/Library/PrivilegedHelperTools/com.xxx.helper bs=1 seek=$OFFSET conv=notrunc

# 4. 补丁嵌入式 plist 签名字符串（grep -a -b -o 找偏移）
# 5. 重签 helper
sudo codesign -f -s - --all-architectures /Library/PrivilegedHelperTools/com.xxx.helper

# 6. 创建/加载 LaunchDaemon plist
sudo launchctl load -w /Library/LaunchDaemons/com.xxx.helper.plist
```

