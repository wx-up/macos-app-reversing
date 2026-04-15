## VM 内部 ELF Patch 与多层跨边界验证

适用于 macOS 宿主应用内嵌 QEMU/KVM 虚拟机、VM 内部有独立验证进程（如 nemuinit）的场景。

---

### 多层跨边界验证架构

某些 macOS 应用（如 Android 模拟器）的授权验证跨越三层边界：

```
L1: macOS 宿主进程 (Mach-O, Rust/Swift/ObjC)
    │ HTTP 请求服务器获取 token，传递给 VM 进程
    ↓
L2: VM 控制进程 (Mach-O, Swift/ObjC)
    │ HMAC 验证 token，周期性 VIP 检查
    │ virtio / Binder 通信
    ↓
L3: VM 内验证程序 (ARM64 Linux ELF, Rust/C++)
    │ 接收 auth 状态，定时器轮询
    └─ 失败 → 触发 kill 路径（kernel panic / 进程冻结 / poweroff）
```

**关键认知**：三层各有独立验证逻辑，必须分别处理。仅 patch 宿主 Mach-O 不够，VM 内部程序会在验证失败后主动破坏运行环境。

---

### ARM64 Linux ELF — VA 到文件偏移转换

VM 内程序是 ELF，不是 Mach-O。VA → 文件偏移的转换方式不同：

```python
import struct

def parse_elf_text_offset(data):
    """解析 ELF .text 段的 vaddr 和文件偏移"""
    # ELF64 header: e_phoff @ 0x20, e_phnum @ 0x38
    e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
    e_phnum = struct.unpack_from('<H', data, 0x38)[0]
    ph_size = 56  # sizeof(Elf64_Phdr)

    text_vaddr = text_offset = None
    for i in range(e_phnum):
        off = e_phoff + i * ph_size
        p_type, p_flags = struct.unpack_from('<II', data, off)
        p_offset = struct.unpack_from('<Q', data, off + 8)[0]
        p_vaddr  = struct.unpack_from('<Q', data, off + 16)[0]
        p_filesz = struct.unpack_from('<Q', data, off + 32)[0]
        if p_type == 1 and (p_flags & 4):  # PT_LOAD + PF_R (可执行段)
            if text_vaddr is None or p_vaddr < text_vaddr:
                text_vaddr = p_vaddr
                text_offset = p_offset
    return text_vaddr, text_offset

def va_to_file(va, text_vaddr, text_offset):
    """VA → 文件偏移（ELF .text 段）"""
    return text_offset + (va - text_vaddr)

# 用法
data = bytearray(open('nemuinit', 'rb').read())
text_vaddr, text_offset = parse_elf_text_offset(data)

target_va = 0x1C4998  # 目标函数 VA
file_off = va_to_file(target_va, text_vaddr, text_offset)
```

**与 Mach-O 的区别**：
- Mach-O: `va - text_vmaddr`（通常 `__TEXT` base = `0x100000000`）
- ELF: `text_offset + (va - text_vaddr)`（需要从 Program Header 解析）

---

### ARM64 ELF Patch 常用指令字节

```python
import struct

# ELF 中的 ARM64（小端），与 Mach-O 相同
RET        = struct.pack('<I', 0xD65F03C0)
NOP        = struct.pack('<I', 0xD503201F)
MOV_W0_0   = struct.pack('<I', 0x52800000)  # MOV W0, #0
MOV_W0_1   = struct.pack('<I', 0x52800020)  # MOV W0, #1
RET0       = MOV_W0_0 + RET                 # 8 字节
RET1       = MOV_W0_1 + RET                 # 8 字节

def patch_at(data, file_off, patch_bytes, verify_sig=None):
    if verify_sig and data[file_off:file_off+len(verify_sig)] != verify_sig:
        if data[file_off:file_off+len(patch_bytes)] == patch_bytes:
            print(f'  [=] 0x{file_off:x}: already patched')
            return True
        print(f'  [-] 0x{file_off:x}: signature mismatch')
        return False
    data[file_off:file_off+len(patch_bytes)] = patch_bytes
    print(f'  [+] 0x{file_off:x}: patched')
    return True
```

---

### qcow2 VM 镜像 Patch 工作流

nemuinit 等 VM 内程序存储在 qcow2 格式的磁盘镜像中，需要先挂载才能修改：

```bash
# 1. 找到目标 qcow2 文件（通常在 VM 数据目录）
find ~/Library -name "*.qcow2" 2>/dev/null

# 2. 转换为 raw（nbdkit 或 qemu-nbd）
qemu-nbd --connect=/dev/nbd0 vm.qcow2
mount /dev/nbd0p1 /mnt/vm

# 3. 提取目标 ELF
cp /mnt/vm/sbin/nemuinit ./nemuinit

# 4. patch（Python 脚本直接修改文件字节）
python3 patch_nemuinit_v3.py nemuinit

# 5. 放回
cp ./nemuinit /mnt/vm/sbin/nemuinit
umount /mnt/vm
qemu-nbd --disconnect /dev/nbd0
```

macOS 上通常用 `qemu-img` + 临时 raw 转换：
```bash
qemu-img convert -f qcow2 -O raw vm.qcow2 vm.raw
# 修改 vm.raw 中的 nemuinit（需先定位文件在 raw 中的偏移，或挂载 ext4）
qemu-img convert -f raw -O qcow2 vm.raw vm_patched.qcow2
```

---

### IOKit UUID 伪造 — 设备指纹欺骗

**原理**：服务器以 `IOPlatformUUID` 识别设备，决定试用状态。Hook IOKit 函数拦截 UUID 读取，返回伪造值 → 服务器认为新设备 → 颁发合法 token → 无需 patch 任何验证二进制。

```objc
// DYLD_INTERPOSE 机制（放入 __DATA,__interpose section）
#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void* replacement; const void* replacee; } \
    _interpose_##_replacee __attribute__ ((section ("__DATA,__interpose"))) = \
        { (const void*)_replacement, (const void*)_replacee };

static CFTypeRef fake_IORegistryEntryCreateCFProperty(
    io_registry_entry_t entry, CFStringRef key,
    CFAllocatorRef allocator, IOOptionBits options)
{
    CFTypeRef result = IORegistryEntryCreateCFProperty(entry, key, allocator, options);
    if (key && (CFStringCompare(key, CFSTR("IOPlatformUUID"), 0) == kCFCompareEqualTo ||
                CFStringCompare(key, CFSTR("IOPlatformSerialNumber"), 0) == kCFCompareEqualTo)) {
        return loadOrCreateFakeUUID();  // 读取 ~/.mumu_fake_uuid，不存在则生成新 UUID
    }
    return result;
}
DYLD_INTERPOSE(fake_IORegistryEntryCreateCFProperty, IORegistryEntryCreateCFProperty);
```

**UUID 持久化**（7 天内保持同一 UUID，到期后删除文件重置）：
```objc
static NSString* loadOrCreateFakeUUID() {
    NSString *path = [@"~/.mumu_fake_uuid" stringByExpandingTildeInPath];
    NSString *uuid = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!uuid) {
        uuid = [[NSUUID UUID] UUIDString];
        [uuid writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    return uuid;
}
```

**注入方式（需 SIP 关闭）**：
```bash
DYLD_INSERT_LIBRARIES=/path/to/hook.dylib open -a "TargetApp"
```

**Wrapper 持久化**（替换原始二进制为 shell wrapper，自动设置环境变量）：
```bash
# 备份原始二进制
mv "$APP/Contents/MacOS/AppName" "$APP/Contents/MacOS/AppName_orig"

# 创建 wrapper（AppName 内容为 shell 脚本）
cat > "$APP/Contents/MacOS/AppName" << 'EOF'
#!/bin/bash
export DYLD_INSERT_LIBRARIES="/path/to/hook.dylib"
exec "$(dirname "$0")/AppName_orig" "$@"
EOF
chmod +x "$APP/Contents/MacOS/AppName"
```

---

### VM 内防篡改机制识别

VM 内程序（ELF）常见的反篡改杀死路径，需全部 patch：

| 机制 | 识别特征 | Patch 方法 |
|------|----------|------------|
| `__break(1)` / `BRK #1` | 函数内有 `0x20003e20` 字节（ARM64 BRK #1） | NOP 整个函数（RET0） |
| `/proc/sysrq-trigger` 写 'c' | 字符串 `"/proc/sysrq-trigger"` + `write()` | 破坏字符串（改 1 字节）或 RET0 函数 |
| `kill(pid, SIGSTOP)` | `opendir("/proc")` + `kill(pid, 19)` 遍历进程 | RET0 该函数 |
| Auth Gate → poweroff | `dlopen` license .so + Binder 调用 poweroff | RET0 Auth Gate 函数 |
| 失败计数溢出 | `dword_XXX > 100` → 写 kill 信号属性 | RET1 主验证函数 |

**调度器模式（以 switch 分发）**：
```
定时器注册函数 → 启动 Looper 线程 + 多个定时器
  case 0: 主验证（HTTP 请求）  →  失败 → 计数器增
  case 1: 随机延迟后调度 case 2/3/6  ←  分发致命路径
  case 2: SIGILL
  case 6: sysrq-trigger crash
  case 7: 进程冻结
  case 9: Auth Gate → poweroff
  case A: 轻量验证
```

最小 patch 集（5 个函数）：
1. 主验证函数 → `MOV W0, #1; RET`（永远通过）
2. 轻量验证函数 → `MOV W0, #1; RET`
3. Auth Gate → `MOV W0, #0; RET`（直接返回，跳过 dlopen）
4. 惩罚执行函数 → `RET`（不执行任何惩罚）
5. 进程冻结函数 → `RET`（不执行 SIGSTOP 扫描）
