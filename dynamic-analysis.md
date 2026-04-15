## 动态分析工具配合

### sample（运行时调用栈采样）

对运行中的进程按固定间隔采样调用栈，生成函数执行频率的层级树。**最适合回答"程序现在在干什么"。**

```bash
# 按进程名采样 10 秒（默认 1ms 间隔）
sample MuMuPlayer 10 -file /tmp/sample.txt

# 按 PID 采样，指定采样间隔（微秒）
sample 12345 10 -e -file /tmp/sample.txt

# 采样后立即查看最热的调用路径
cat /tmp/sample.txt
```

**输出解读：**
```
Call graph:
    2648 Thread_15758041   DispatchQueue_1: com.apple.main-thread
      2648 start  (in MuMuPlayer) + 520  [0x1000041a8]
        2640 NSApplicationMain  (in AppKit)
          1893 -[NSApplication run]  (in AppKit)
            + 523 sub_10071C510  (in MuMuPlayer)   ← 定时器回调在执行！
```
- 数字 = 采样命中次数，越大表示该函数执行时间越长
- 缩进 = 调用层级
- `[0x地址]` = 函数虚拟地址，可直接在 IDA 中定位

**逆向分析用途：**
- 定位反篡改定时器：采样时如果看到未知的 `sub_XXX` 函数高频出现，很可能是周期性检查
- 确认 patch 效果：patch 后重新 sample，目标函数不应再出现
- 发现隐藏的后台线程：某些反篡改在独立线程运行，sample 会显示所有线程的调用栈
- 分析 UI 卡顿原因：主线程长时间卡在某函数 → 可能是 event swallower 或 codesign 校验阻塞

### spindump（挂起/卡死诊断）

对进程做更深度的采样，专门用于诊断挂起（hang）和高 CPU 占用。输出包含线程状态、锁等待关系、优先级反转等信息。

```bash
# 采样指定 PID，持续 5 秒
spindump 12345 5 -file /tmp/spindump.txt

# 采样所有进程（需 root）
sudo spindump -reveal -noProcessingWhileSampling -file /tmp/full_spindump.txt

# 只采样指定进程名
spindump -proc MuMuPlayer 5 -file /tmp/spindump.txt
```

**输出比 sample 多的信息：**
```
Thread 0x1a2b3c   1000 samples (1-1000)   priority 47 (base 47)
  1000 start + 520 (MuMuPlayer + 0x41a8) [0x1000041a8]
    1000 main + 12 ...
      *800 __psynch_mutexwait + 8 (libsystem_kernel.dylib)  ← 在等锁！
      200 sub_10071CE3C + 456 (MuMuPlayer)                    ← 反篡改回调
```
- `*数字` = 线程被阻塞（等锁/等 I/O）的采样数
- 能看出线程间的死锁和优先级反转
- `Heavy` 格式显示最耗时的调用路径摘要

**与 sample 的区别：**

| | sample | spindump |
|---|---|---|
| 目的 | 通用调用栈剖析 | 专注诊断挂起/高 CPU |
| 线程状态 | 只有调用栈 | 调用栈 + 阻塞原因 + 锁等待 |
| 输出大小 | 较小 | 较大（含二进制 image 列表等） |
| 推荐场景 | "程序在干什么" | "程序为什么卡住了" |
| 配合反篡改分析 | 找定时器回调 | 找 event swallower / mutex 死锁 |

**实战流程：先 sample 快速定位 → 发现挂起再用 spindump 深入分析。**

### LLDB 常用命令

```bash
# 附加到运行进程
lldb -p $(pgrep AppName)

# 启动并在 main 断点
lldb /path/to/binary
b main
run

# ObjC 方法断点
b -[LicenseManager checkLicense]
b +[KeyValidator validateSerial:]

# 条件断点
br s -n ptrace -c '(int)$arg1 == 31'

# 打印 ObjC 对象
po $arg1
po [$arg3 description]

# 修改寄存器 (绕过检查)
register write rax 1    # x86_64 返回值改 1
register write x0 1     # arm64 返回值改 1

# 修改内存
memory write 0xADDR 0x90 0x90 0x90  # x86 NOP
memory read --size 1 --count 16 0xADDR  # 读16字节
```

### Frida 常用模式

```bash
# 安装
pip install frida-tools

# hook ObjC 方法
frida -n "AppName" -e '
ObjC.classes.LicenseManager["- isLicensed"].implementation = function() {
    return ptr(1);  // 返回 YES
}
'

# 方法追踪
frida-trace -m "-[*License* *]" -n "AppName"
frida-trace -m "-[NS* URL*]" -n "AppName"

# hook C 函数
frida -n "AppName" -e '
Interceptor.attach(Module.findExportByName(null, "ptrace"), {
    onEnter(args) {
        if (args[0].toInt32() === 31) {
            args[0] = ptr(0);  // PT_DENY_ATTACH → 0
        }
    }
});
'

# 监控 Keychain 操作
frida-trace -i "SecItem*" -n "AppName"
```

### class-dump (提取 ObjC 头文件)

```bash
class-dump /path/to/App.app/Contents/MacOS/binary > headers.h
# 快速了解所有类和方法签名, 比在 IDA 中逐个查看效率更高
```

