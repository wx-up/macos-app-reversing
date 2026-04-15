## 反调试绕过

### 常见反调试手段与对策

**1. ptrace PT_DENY_ATTACH (最常见)**
```
检测特征: 调用 ptrace(31, 0, 0, 0) 或直接 syscall 0x200001A
IDA 定位: find_regex 搜索 "ptrace", 或在 imports 中找 _ptrace
绕过:
  - patch: 把 ptrace 调用 NOP 掉
  - patch: 修改传参, 把 request 参数从 31 改为 0
  - LLDB: br s -n ptrace → register write rdi 0 → continue
  - dylib: hook ptrace, 当 request==31 时直接返回 0
```

**2. sysctl P_TRACED 检测**
```
检测特征: sysctl() 查询进程 kinfo_proc, 检查 p_flag & P_TRACED(0x800)
IDA 定位: imports 中找 _sysctl, 反编译查看 kp_proc.p_flag 检查
绕过:
  - patch: NOP 掉 sysctl 调用或翻转检查条件
  - LLDB: 在 sysctl 返回后修改 p_flag: p/x *((int*)($rdi+32)) ^= 0x800
  - dylib: hook sysctl, 清除返回结构体中的 P_TRACED 标志
```

**3. task_get_exception_ports 检测**
```
检测特征: 检查异常端口是否被调试器占用
绕过: hook task_get_exception_ports 返回空端口
```

**4. isatty / getppid 检测**
```
检测特征: 检查 stdin 是否连接终端, 或父进程是否为调试器
绕过: hook 对应函数返回期望值
```

**5. 时间检测 (timing check)**
```
检测特征: 在关键代码前后调用 mach_absolute_time() 或 gettimeofday(), 如果时间差过大则判定被调试
绕过: hook 时间函数返回固定递增值
```

