---
name: macos-app-reversing
description: Reverse engineer macOS applications using IDA Pro MCP or IDA-NO-MCP offline export. Use when analyzing Mach-O binaries, reversing macOS apps, cracking license validation, writing keygens, binary patching, dylib injection, hooking, or when the user mentions reverse engineering, disassembly, decompilation of macOS/iOS targets.
---

# macOS App Reverse Engineering

通过 IDA Pro 对 macOS 应用进行逆向分析的系统化工作流程。支持两种模式：MCP 实时交互 和 NO-MCP 离线导出。涵盖静态分析、动态调试、二进制 patch、注册机编写、dylib 注入等完整逆向技术栈。

---

## 两种 IDA 分析模式

### 模式选择

| | IDA MCP (实时) | IDA-NO-MCP (离线) |
|---|---|---|
| 原理 | MCP server 连接 IDA，按需调用 | 一键导出所有数据为文本文件 |
| 要求 | IDA 持续运行 + MCP 连接 | 只需在 IDA 中运行一次导出 |
| 交互 | 可按需反编译、patch、重命名 | 只读分析，不能修改 |
| 适合 | 精准分析、patch、交互式操作 | 全局概览、大规模搜索、AI 批量分析 |
| 推荐流程 | 先 NO-MCP 导出做全局分析 → 再 MCP 做精准操作 |

### IDA-NO-MCP 离线导出模式

**安装：** 将 `INP.py` 复制到 IDA plugins 目录（`~/.idapro/plugins/` 或 IDA 安装目录的 `plugins/`）

**使用：** IDA 中按 `Ctrl-Shift-E` 或 `Edit → Plugins → Export for AI`

**导出目录结构（生成在 IDB 同级目录 `export-for-ai/`）：**

```
export-for-ai/
├── decompile/              # 每个函数一个 .c 文件（以地址命名如 100003A20.c）
│   └── *.c                 # 含元数据注释：函数名、地址、callers、callees
├── function_index.txt      # 函数索引 + 完整调用图
├── strings.txt             # 字符串表：address | length | type | content
├── imports.txt             # 导入表：address:function_name
├── exports.txt             # 导出表：address:function_name
├── memory/                 # hexdump（按段分 1MB 块）
│   └── XXXXXXXX--YYYYYYYY.txt
├── decompile_failed.txt    # 反编译失败的函数列表
└── decompile_skipped.txt   # 跳过的函数（库函数等）
```

**在 AI IDE 中使用导出数据：**
- 用 Grep 搜索 `strings.txt` 定位关键字符串
- 用 Grep 搜索 `decompile/` 目录中的伪代码（支持跨函数搜索模式）
- 读取 `function_index.txt` 理解调用关系
- 读取具体 `.c` 文件分析函数逻辑，头部注释含 callers/callees 可追踪调用链
- 也支持批处理模式：`ida -A -S"INP.py /output/path" /path/to/binary`

**通过 MCP 远程触发导出（无需手动操作 IDA）：**
```
# 导出到默认位置（IDB 同级目录）
py_eval("from INP import do_export; do_export(ask_user=False)")

# 导出到指定项目目录（推荐，方便 AI IDE 直接索引）
py_eval("from INP import do_export; do_export('/path/to/project/ida-export', ask_user=False)")
```
导出到项目目录后，AI IDE 可直接 Grep/Read 这些文件，无需跨目录操作。

### IDA MCP 实时模式 (v2.0)

## 前置：启动 Broker 与连接

### 自动启动 Broker

使用 IDA MCP 工具前，必须确保 Broker 进程在运行。Agent 应按以下步骤自动检查并启动：

1. **检查 Broker 是否存活**：用 Shell 执行 `curl -s http://127.0.0.1:13337/instances 2>/dev/null`
   - 返回 JSON → Broker 已运行，跳到步骤 3
   - 连接失败 → 需要启动 Broker
2. **启动 Broker**（后台运行，`block_until_ms: 0`）：
   ```
   /usr/local/opt/python@3.11/bin/python3.11 /ida-pro-mcp/src/ida_pro_mcp/server.py --broker
   ```
   等待 2 秒后再次 curl 确认启动成功。
3. **检查 IDA 实例**：调用 `instance_list` 查看是否有 IDA 已连接
   - 有实例 → 直接开始分析
   - 无实例 → 提示用户在 IDA 中按 `Ctrl+Alt+M`（macOS: `Ctrl+Option+M`）启动 MCP 插件连接 Broker

### 多实例管理

- `instance_list` — 列出所有已连接的 IDA 实例
- `instance_current` — 获取当前活动实例
- `instance_switch(instance_id)` — 切换到指定实例（同时分析多个二进制时使用）
- `instance_info(instance_id)` — 获取指定实例详情

## 目标识别

1. 通过 MCP resource `ida://idb/metadata` 获取二进制信息（架构、基址、大小、哈希）
2. 通过 resource `ida://idb/entrypoints` 获取入口点
3. 通过 resource `ida://idb/segments` 获取内存段布局
4. 根据 module 名判断目标类型（.app, .dylib, .framework, .kext）

## macOS 二进制核心知识

### Mach-O 结构

- 可执行文件使用 Mach-O 格式，非 ELF/PE
- 关键 segment: `__TEXT`（代码）, `__DATA`（数据）, `__LINKEDIT`（链接信息）
- `__TEXT,__objc_methname` 存储 ObjC 方法名
- `__DATA,__objc_classlist` 存储 ObjC 类列表
- `__DATA,__la_symbol_ptr` 延迟绑定符号指针（fishhook 修改这里实现 hook）
- `__DATA,__nl_symbol_ptr` 非延迟绑定符号指针
- Load Commands: `LC_LOAD_DYLIB`（加载动态库）, `LC_CODE_SIGNATURE`（代码签名）, `LC_ENCRYPTION_INFO`（加密信息）

### Objective-C Runtime

- 方法名格式: `-[ClassName methodName:]`（实例）/ `+[ClassName classMethod:]`（类方法）
- `objc_msgSend` 是核心分发函数，所有 ObjC 方法调用都经过它
- IDA 通常能识别 ObjC 方法并以 `-[Class method]` 格式命名
- `sel_registerName` / `objc_getClass` 常用于动态调用

### Swift

- Swift 函数名经过 name mangling，以 `_$s` 开头
- 命令行 `swift demangle` 可还原符号名
- Swift 字符串可能内联在代码中，不在字符串表

### 常见框架与逆向关注点

| 框架 | 逆向关注 |
|------|----------|
| Security | `SecItemCopyMatching`(Keychain读), `CCCrypt`(加密), `SecKeyVerifySignature`(签名验证) |
| AppKit | `NSAlert`(弹窗), `-[NSApplication terminate:]`(退出) |
| Foundation | `NSUserDefaults`(配置存储), `NSURLSession`(网络请求) |
| StoreKit | `SKReceiptRefreshRequest`(收据验证), IAP相关 |
| IOKit | `IOServiceGetMatchingService`(硬件信息, 用于机器码生成) |
| CommonCrypto | `CC_SHA256`, `CC_MD5`, `CCHmac`(哈希/HMAC) |
| SystemConfiguration | 网络状态检测, 可用于联网验证判断 |

---

## Phase 1: 全局概览

1. `imports(offset=0, count=100)` — 判断 app 依赖和大致功能
2. `find_regex` — 关键词正则搜索（大小写不敏感）：
   - 授权相关: `"license|serial|register|activate|trial|expire|valid|invalid"`
   - 网络相关: `"http|api|token|endpoint"`
   - 加密相关: `"encrypt|decrypt|key|hash|sign"`
   - 错误提示: `"error|fail|denied|expired"`
   - 有趣的: `"debug|secret|admin|bypass"`
3. `list_funcs(offset=0, count=100)` — 概览函数，注意 ObjC 方法命名模式
4. `list_globals(offset=0, count=100)` — 全局变量概览，找关键数据
5. resource `ida://types` — 查看所有已定义类型

## Phase 2: 目标函数深入

1. `decompile(addr)` — 伪代码，理解高层逻辑
2. `disasm(addr)` — 汇编 + 栈帧 + 参数，分析底层细节
3. `xrefs_to(addrs)` — 所有交叉引用（代码+数据引用，含 callers 信息）
4. `callees(addrs)` — 向下追踪（它调用了谁）
5. `xrefs_to_field(queries)` — 结构体字段的交叉引用（追踪特定字段的读写位置）
6. `stack_frame(addrs)` — 栈帧变量布局
7. `lookup_funcs(queries)` — 按名称或地址快速定位函数（自动检测输入类型）
8. resource `ida://cursor` — 获取 IDA 中用户当前光标位置/所在函数
9. `basic_blocks(addrs)` — 获取基本块及前驱/后继（分析控制流）
10. `callgraph(roots, max_depth)` — 从指定函数构建调用图（可控深度）

## Phase 3: 标注与重命名

`rename(batch)` — 统一批量重命名，一次调用可同时重命名多种对象：
```
rename({
    "func": {"0xADDR": "new_name"},           # 重命名函数
    "data": {"0xADDR": "new_name"},           # 重命名全局变量
    "local": {"0xFUNC_ADDR": {"old": "new"}}, # 重命名局部变量
    "stack": {"0xFUNC_ADDR": {"old": "new"}}  # 重命名栈变量
})
```

- `set_comments(items)` — 在地址添加注释（支持反汇编和反编译视图）
- `set_type(edits)` — 统一设置类型（函数、全局变量、局部变量、栈变量）
- `infer_types(addrs)` — 利用 Hex-Rays 自动推断类型

## Phase 4: 结构体与类型恢复

- `search_structs(filter)` — 按名称模式搜索结构体
- `read_struct(queries)` — 读取指定地址处的结构体字段值
- `declare_type(decls)` — 声明新 C 类型
- resource `ida://types` — 查看所有 Local Types
- resource `ida://structs` — 查看所有结构体
- resource `ida://struct/{name}` — 查看指定结构体定义和字段
- 栈帧管理:
  - `declare_stack(items)` — 创建栈变量（指定 offset、name、type）
  - `delete_stack(items)` — 删除栈变量

---

## 专题参考（按需加载）

以下专题文档包含详细代码模板和实战细节，需要时 Read 对应文件：

- **注册机编写** — 授权验证定位、5 种验证模式破解策略、keygen 模板 → [keygen.md](keygen.md)
- **二进制 Patch** — IDA patch、常用手法、程序化 Mach-O patch、crash report 解析、网络屏蔽、稳定性验证 → [binary-patch.md](binary-patch.md)
- **Dylib 注入** — DYLD_INSERT/insert_dylib/hijacking/Mach Port、Hook 编写（Swizzling/Dobby/fishhook/NSURLProtocol/NSUserDefaults） → [dylib-injection.md](dylib-injection.md)
- **反调试绕过** — ptrace/sysctl/timing check 等 5 种手段与对策 → [anti-debug.md](anti-debug.md)
- **动态分析工具** — sample/spindump/LLDB/Frida/class-dump 命令速查 → [dynamic-analysis.md](dynamic-analysis.md)
- **macOS 安全机制** — SIP/Gatekeeper/CSM/Hardened Runtime/Entitlements/Helper 补丁 → [macos-security.md](macos-security.md)
- **破解架构与 NE** — 三大方法对比、一键脚本模板、陷阱清单、System Extension/NE 破解完整流程 → [crack-architecture.md](crack-architecture.md)
- **VM 内部 ELF Patch** — 多层跨边界验证架构（宿主→VM进程→VM内ELF）、ARM64 Linux ELF VA转文件偏移、qcow2镜像解包/重打包、nemuinit防篡改杀死路径识别与patch、IOKit UUID伪造获取合法trial token → [vm-elf-patch.md](vm-elf-patch.md)

---

## 完整逆向实战流程模板

### 推荐流程：NO-MCP 全局分析 → MCP 精准操作

```
0. 全局导出 (NO-MCP，可选但推荐)
   IDA 中 Ctrl-Shift-E 导出到 export-for-ai/
   Grep strings.txt 搜索 "license", "serial", "activate", "http" 等关键词
   Grep decompile/ 目录搜索关键函数模式
   读 function_index.txt 理解整体调用结构
   → 快速建立全局认知，确定重点分析方向

1. 信息收集 (MCP)
   resource ida://idb/metadata → 架构, 大小, 哈希
   resource ida://idb/entrypoints → 入口点
   imports → 依赖框架 (判断是否有加密/网络/授权框架)
   find_regex "license|serial|trial|valid|register|activate" → 授权关键词

2. 定位目标 (MCP 或 NO-MCP)
   MCP: 对关键字符串 xrefs_to → 找到引用函数
   NO-MCP: Grep decompile/ 搜索关键字符串，从 .c 文件头部注释读取 callers
   decompile → 分析逻辑
   xrefs_to → 追踪上层调用 (callers)
   重复直到找到验证入口 (通常是返回 BOOL 的函数)

3. 理解算法 (MCP)
   反编译验证函数和所有子函数
   识别: 输入是什么? 变换逻辑? 比较方式? 成功/失败分支?
   set_comments 标注关键地址
   rename 批量重命名便于理解

4. 选择破解策略
   简单验证 → 直接 patch 跳转或返回值
   算法验证 → 编写注册机 (用 Python 重现算法)
   签名验证 → patch 验证函数 / 替换公钥 / hook
   在线验证 → hook 网络请求 / 本地代理 / patch 跳过

5. 实施 (MCP)
   patch_asm → IDA 中直接 patch 汇编
   patch → 直接写字节
   或编写 dylib → insert_dylib 注入
   或编写 Frida 脚本 → 运行时 hook

6. 验证与加固
   重签名: codesign -s - -f --deep App.app
   测试 patch 后功能是否正常
   检查是否有多处验证 (有的 app 在多个位置校验)
   检查是否有完整性自检 (checksum 校验自身代码段)
```

### 纯 NO-MCP 工作流（无 MCP 连接时）

```
1. IDA 中 Ctrl-Shift-E 导出
2. 在 AI IDE 中打开 export-for-ai/ 目录
3. Grep strings.txt 找关键字符串 → 获取地址
4. 用地址在 decompile/ 中定位对应 .c 文件（文件名即地址）
5. 读 .c 文件分析伪代码，头部注释的 callers/callees 追踪调用链
6. Grep decompile/ 搜索函数名/变量名/常量，跨函数追踪数据流
7. 读 imports.txt 了解外部依赖
8. 分析完成后，回到 IDA 中手动 patch 或编写 dylib/Frida 脚本
```

---

## arm64 (Apple Silicon) 要点

- 参数: x0-x7, 浮点: d0-d7, 返回值: x0 (w0 为32位)
- ObjC: x0=self, x1=selector, x2+=参数
- `bl` 函数调用, `b` 无条件跳转, `b.eq/b.ne/b.lt/b.gt` 条件跳转
- `cbz/cbnz` 比较并跳转 (零/非零)
- `tbz/tbnz` 测试位并跳转
- `adrp` + `add` / `ldr` 加载远距离地址/数据
- `stp`/`ldp` 成对寄存器操作
- PAC: `pacibsp`/`retab`/`autibsp` 指针认证指令
- arm64 指令固定4字节, NOP = `1F 20 03 D5`

## x86_64 (Intel Mac) 要点

- System V ABI: rdi, rsi, rdx, rcx, r8, r9 传参, rax 返回值
- ObjC: rdi=self, rsi=selector, rdx+=参数
- `call` 函数调用, `jmp` 无条件, `jz/jnz/jl/jg` 条件跳转
- `test eax, eax` + `jz/jnz` 常见返回值检查模式
- `lea` 加载有效地址 (常用于字符串)
- x86 指令变长, NOP = `90`

---

## IDA MCP v2.0 工具参考

所有地址参数使用十六进制字符串格式: `"0x100003A20"`。大部分工具支持批量操作（接受列表或单个值）。

**重要：永远不要自己做进制转换，使用 `int_convert` 工具。**

分页接口 (`list_funcs`, `list_globals`, `imports`, `find_regex`, `find_bytes`, `find`) 使用 cursor-based 分页，返回 `cursor: {next: offset}` 或 `cursor: {done: true}`。默认 limit 1000，最大 10000。

### 完整工具清单

| 类别 | 工具 | 说明 |
|------|------|------|
| **实例** | `instance_list()` | 列出所有已连接 IDA 实例 |
| | `instance_current()` | 获取当前活动实例 |
| | `instance_switch(instance_id)` | 切换目标实例 |
| | `instance_info(instance_id)` | 获取实例详情 |
| **查找** | `lookup_funcs(queries)` | 按名称或地址查函数（自动检测） |
| | `int_convert(inputs)` | 数值格式转换（十进制/hex/bin/ASCII/bytes） |
| **列表** | `list_funcs(queries)` | 列出函数（分页、可过滤） |
| | `list_globals(queries)` | 列出全局变量（分页、可过滤） |
| | `imports(offset, count)` | 列出导入符号 |
| **搜索** | `find_regex(queries)` | 正则搜索字符串（大小写不敏感） |
| | `find_bytes(patterns)` | 搜索字节模式（如 `"48 8B ?? ??"`) |
| | `find(type, targets)` | 高级搜索（立即数、字符串、引用） |
| **分析** | `decompile(addr)` | 反编译函数 |
| | `disasm(addr)` | 反汇编（含参数、栈帧等） |
| | `xrefs_to(addrs)` | 交叉引用（含 callers） |
| | `xrefs_to_field(queries)` | 结构体字段交叉引用 |
| | `callees(addrs)` | 被调用函数列表 |
| | `basic_blocks(addrs)` | 基本块 + 前驱/后继 |
| | `callgraph(roots, max_depth)` | 调用图 |
| | `export_funcs(addrs, format)` | 导出函数数据（json/c_header/prototypes） |
| **标注** | `set_comments(items)` | 添加注释（反汇编+反编译） |
| | `rename(batch)` | 统一重命名（func/data/local/stack） |
| | `set_type(edits)` | 统一设置类型 |
| | `infer_types(addrs)` | 自动推断类型 |
| **类型** | `declare_type(decls)` | 声明 C 类型 |
| | `search_structs(filter)` | 搜索结构体 |
| | `read_struct(queries)` | 读取地址处结构体字段值 |
| **栈帧** | `stack_frame(addrs)` | 查看栈帧变量 |
| | `declare_stack(items)` | 创建栈变量 |
| | `delete_stack(items)` | 删除栈变量 |
| **内存** | `get_global_value(queries)` | 读全局变量值（按名称或地址） |
| | `get_bytes(regions)` | 读原始字节 |
| | `get_int(queries)` | 按类型读整数（i8/u16le/u32be/u64等） |
| | `get_string(addrs)` | 读字符串 |
| **修改** | `patch_asm(items)` | 汇编 patch |
| | `patch(patches)` | 字节 patch |
| | `put_int(items)` | 写整数值 |
| | `define_func(items)` | 定义函数 |
| | `define_code(items)` | 字节转代码 |
| | `undefine(items)` | 取消定义（转回原始字节） |
| **Python** | `py_eval(code)` | 在 IDA 中执行任意 Python 代码 |
| **调试器** | `dbg_start/exit/continue/step_into/step_over/run_to` | 调试控制 |
| | `dbg_bps/add_bp/delete_bp/toggle_bp` | 断点管理 |
| | `dbg_regs/gpregs/regs_named/regs_all` | 寄存器读取 |
| | `dbg_stacktrace` | 调用栈 |
| | `dbg_read/write` | 调试器内存读写 |

### MCP Resources

| URI | 说明 |
|-----|------|
| `ida://idb/metadata` | 二进制信息（架构、基址、哈希） |
| `ida://idb/segments` | 内存段及权限 |
| `ida://idb/entrypoints` | 入口点 |
| `ida://cursor` | IDA 当前光标位置 |
| `ida://selection` | IDA 当前选区 |
| `ida://types` | 所有 Local Types |
| `ida://structs` | 所有结构体 |
| `ida://struct/{name}` | 指定结构体定义 |
| `ida://import/{name}` | 按名称查导入 |
| `ida://export/{name}` | 按名称查导出 |
| `ida://xrefs/from/{addr}` | 从地址出发的交叉引用 |
