## 二进制 Patch

### 使用 IDA Pro MCP 直接 Patch

**汇编 Patch:** `patch_asm(items)` — 修改指令，支持批量：
```
patch_asm([{"addr": "0xADDR", "asm": "mov eax, 1; ret"}])
```

**字节 Patch:** `patch(patches)` — 直接写原始字节：
```
patch([{"addr": "0xADDR", "bytes": "90 90 90 90 90"}])
```

**整数写入:** `put_int(items)` — 按类型写入整数值（支持 i8/u16le/u32be/u64 等）

### 常用 Patch 手法

**1. NOP 掉指令 (跳过执行)**

| 架构 | NOP 指令 | 字节 |
|------|----------|------|
| x86_64 | `nop` | `90` (单字节), 可重复填充 |
| arm64 | `nop` | `1F 20 03 D5` (4字节) |

```
用途: 跳过检查调用, 如 call check_license → 全部 NOP
IDA MCP: patch_asm([{"addr": "0xADDR", "asm": "nop;nop;nop;nop;nop"}])
```

**2. 修改条件跳转 (翻转逻辑)**

| 原指令 | 修改为 | 效果 |
|--------|--------|------|
| x86 `jz` (74) | `jnz` (75) | 零→非零 |
| x86 `jnz` (75) | `jz` (74) | 非零→零 |
| x86 `jz` (74) | `jmp` (EB) | 无条件跳转 |
| x86 `jz near` (0F 84) | `jmp near` (E9, 需调整) | 近跳转无条件化 |
| arm64 `cbz` | `cbnz` | 零→非零 |
| arm64 `b.eq` | `b.ne` | 等于→不等于 |
| arm64 `tbz` | `tbnz` | 位测试翻转 |
| arm64 `b.xx` | `b` (无条件) | 强制跳转 |

```
典型场景: if (isLicensed) { ... } else { showAlert(); }
找到条件跳转指令, 翻转条件或改为无条件跳转
IDA MCP: patch_asm([{"addr": "0xADDR", "asm": "jmp 0xTARGET"}])
```

**3. 强制函数返回值**

```
x86_64 - 函数开头直接返回 1 (true):
  mov eax, 1; ret
  → patch_asm([{"addr": "0xFUNC", "asm": "mov eax, 1;ret"}])

arm64 - 函数开头直接返回 1:
  mov w0, #1; ret
  → patch_asm([{"addr": "0xFUNC", "asm": "mov w0, #1;ret"}])

x86_64 - 返回 0 (false):
  xor eax, eax; ret

arm64 - 返回 0:
  mov w0, #0; ret
```

**4. 替换调用目标**

```
x86_64: 修改 call 的相对偏移, 指向自定义函数或已知返回 true 的函数
arm64: 修改 bl 指令的偏移
```

### Patch 后重签名 (在终端执行)

```bash
# 1. 移除原签名
codesign --remove-signature /path/to/App.app/Contents/MacOS/binary

# 2. ad-hoc 重签名
codesign -s - -f --deep /path/to/App.app

# 3. 移除隔离属性 (如果从网上下载)
xattr -cr /path/to/App.app
```

**重要签名注意事项（从实战中总结）：**
- **不要轻易修改 App 主二进制**！修改后需重签，但 ad-hoc 签名在 CSM 下可能被 SIGKILL
- **不要修改 Info.plist**！会导致 bundle sealed resources 校验失败 (`invalid Info.plist (plist or signature have been modified)`)
- **--deep 会覆盖子组件 entitlements**，导致 System Extension 等功能失效
- **最佳实践**：
  - App 主二进制和 bundle 保持原始签名不动
  - 只补丁需要修改的组件（如 PrivilegedHelper），并仅签名该组件
  - 使用 `DYLD_INSERT_LIBRARIES` 进行运行时 hook，无需修改任何文件
  - 签名 Universal Binary 时加 `--all-architectures` 确保所有 slice 被签

### 读取原始字节用于对比

优先级顺序：
1. `get_global_value(queries)` — 按地址或名称读全局变量值（自动检测）
2. `get_int(queries)` — 按类型读整数值（支持 i8/u16le/u32be/u64 等）
3. `get_string(addrs)` — 读取字符串
4. `get_bytes(regions)` — 读取任意长度原始字节

`int_convert(inputs)` — 数值格式转换（十进制/十六进制/二进制/ASCII/字节序）。**永远不要自己做进制转换，用这个工具。**

记录 patch 前后的字节变化，方便生成 patch 脚本或还原。

### 程序化二进制 Patch（独立 Python 脚本，非 IDA）

当需要生成可复用的一键 patch 脚本时，用 Python 直接操作 Mach-O 文件：

**Mach-O VA → 文件偏移转换：**
```python
import struct
data = bytearray(open(path, 'rb').read())
text_vmaddr = 0x100000000
magic = struct.unpack('<I', data[0:4])[0]
if magic == 0xFEEDFACF:  # Mach-O 64-bit
    ncmds = struct.unpack('<I', data[16:20])[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack('<II', data[off:off+8])
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off+8:off+24].split(b'\x00')[0].decode()
            if segname == '__TEXT':
                text_vmaddr = struct.unpack('<Q', data[off+24:off+32])[0]
                break
        off += cmdsize
file_offset = va - text_vmaddr
```

**两种 Patch 定位策略：**

| 策略 | 原理 | 优势 | 劣势 |
|------|------|------|------|
| **特征码搜索** | `data.find(signature_bytes)` | 跨版本兼容（只要 prologue 不变） | 可能多处匹配需去重 |
| **VA 定位** | `va - text_vmaddr` | 精确到指令 | 版本更新后地址变化 |

**推荐**：两种结合使用。特征码匹配用于通用 patch（如 VIP 验证），VA 定位用于版本特定的 patch（如定时器回调）。

**带特征码验证的 Patch 模板：**
```python
def apply_patch(data, offset, verify_sig, patch_bytes, desc):
    cur = data[offset:offset+len(verify_sig)]
    if cur == verify_sig:
        data[offset:offset+len(patch_bytes)] = patch_bytes
        print(f'  [+] {desc} @ 0x{offset:x}')
        return True
    elif data[offset:offset+len(patch_bytes)] == patch_bytes:
        print(f'  [=] {desc}: already patched')
        return True
    else:
        print(f'  [-] {desc}: verify failed at 0x{offset:x}')
        print(f'      expected: {verify_sig.hex()}')
        print(f'      got:      {cur.hex()}')
        return False
```

**ARM64 常用 Patch 字节：**
```python
import struct
def ret0():  return struct.pack('<II', 0x52800000, 0xD65F03C0)  # MOV W0, #0; RET
def ret1():  return struct.pack('<II', 0x52800020, 0xD65F03C0)  # MOV W0, #1; RET
def retN(n): return struct.pack('<II', 0xD2800000|((n&0xFFFF)<<5), 0xD65F03C0)  # MOV W0, #N; RET
def ret_passthrough(): return struct.pack('<II', 0xD65F03C0, 0xD503201F)  # RET; NOP
```

**多二进制 App Patch 顺序（重要）：**
1. 主程序二进制 (Player)
2. 内部 dylib（先签名）
3. 子应用二进制 (Emulator，签名时会包含已签的 dylib)

### macOS Crash Report (.ips) 解析

macOS crash report 是**两段 JSON**拼接（非单一 JSON），直接 `json.loads` 整个文件会报 `Extra data`。

```python
import json
content = open(ips_path).read()
lines = content.strip().split('\n')
header = json.loads(lines[0])        # 第一行: header JSON
body = json.loads('\n'.join(lines[1:]))  # 其余行: body JSON

# 关键字段
crash_thread = body.get('faultingThread', 0)
threads = body.get('threads', [])
images = body.get('usedImages', [])
exception = body.get('exception', {})
signal_name = exception.get('signal')     # SIGILL, SIGSEGV, SIGKILL
fault_addr = exception.get('subtype', '') # 如 "KERN_INVALID_ADDRESS at 0x0000000000000120"
```

**崩溃分类速查：**
| 信号 | faulting address | 含义 |
|------|-----------------|------|
| SIGILL | N/A | `__break(1)` 反篡改惩罚 |
| SIGSEGV | 小值 (如 0x120) | NULL 指针 + 结构体偏移 |
| SIGSEGV | 大值 (如 0x18bxxxx) | Use-After-Free (objc_release) |
| SIGKILL | N/A | CSM 签名验证失败 / Jetsam |

**批量分析最近崩溃：**
```bash
find ~/Library/Logs/DiagnosticReports -name "TargetApp*.ips" -newer /tmp/launch_marker | sort -t/ -k7
```

### 网络屏蔽（阻止在线验证）

```bash
HOSTS=("license.example.com" "api.example.com")
for h in "${HOSTS[@]}"; do
    grep -q "$h" /etc/hosts 2>/dev/null || echo "127.0.0.1 $h" >> /etc/hosts
done
dscacheutil -flushcache 2>/dev/null
killall -HUP mDNSResponder 2>/dev/null || true
```

恢复：
```bash
for h in "${HOSTS[@]}"; do
    sed -i '' "/$h/d" /etc/hosts 2>/dev/null
done
dscacheutil -flushcache && killall -HUP mDNSResponder
```

### Patch 后清理系统缓存

```bash
killall trustd 2>/dev/null || true      # 信任评估守护进程，清除签名缓存
killall syspolicyd 2>/dev/null || true   # 系统策略守护进程，清除 Gatekeeper 缓存
xattr -cr /path/to/App.app              # 移除隔离属性
```

### Patch 后稳定性验证

patch 后必须监控运行稳定性，特别是有定时器反篡改的 app：

```bash
# 启动 app 并记录时间
open /Applications/Target.app
LAUNCH_TIME=$(date +%s)
touch /tmp/launch_marker  # 用于后续筛选新 crash report

# 循环监控进程存活
while true; do
    ELAPSED=$(( $(date +%s) - LAUNCH_TIME ))
    if ! pgrep -x "TargetApp" > /dev/null; then
        echo "进程已退出 (${ELAPSED}s)"
        # 检查新 crash report
        find ~/Library/Logs/DiagnosticReports -name "TargetApp*.ips" -newer /tmp/launch_marker
        break
    fi
    echo "运行中... ${ELAPSED}s"
    sleep 30
done
```

**验证标准**：运行时间须超过 **最长定时器周期 × 2**（如定时器 300s → 至少跑 10 分钟无崩溃）。

