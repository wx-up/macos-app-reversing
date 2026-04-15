## Dylib 注入

### 编译 Dylib

macOS 上编译 dylib **必须用 `-dynamiclib`**，不能用 `-shared`（那是 Linux 的）:

```bash
# ObjC dylib (Universal Binary)
clang -arch arm64 -arch x86_64 -dynamiclib -o hook.dylib hook.m -framework Foundation -framework objc

# C dylib
clang -arch arm64 -arch x86_64 -dynamiclib -o hook.dylib hook.c
```

### 方法1: DYLD_INSERT_LIBRARIES (运行时注入，推荐)

```bash
DYLD_INSERT_LIBRARIES=/path/to/hook.dylib /path/to/App.app/Contents/MacOS/AppBinary
```

**这是推荐的注入方式**，因为不修改原始二进制，保持原始 Apple 签名完整，CSM 不会阻止。

**dyld 会拒绝注入的条件（满足任一即阻止）：**
- Hardened Runtime 已启用且**没有** `com.apple.security.cs.allow-dyld-environment-variables` entitlement
  - **SIP 关闭时此限制无效**，可直接注入 Hardened Runtime 应用
- 二进制含 `__RESTRICT,__restrict` segment/section（dyld 直接忽略所有 DYLD_* 环境变量）
- SIP 保护的系统进程
- Library Validation 启用且 dylib 签名不匹配

**一键启动脚本模板**：
```bash
#!/bin/bash
pkill -x "AppName" 2>/dev/null; sleep 1
DYLD_INSERT_LIBRARIES=/path/to/hook.dylib /Applications/App.app/Contents/MacOS/AppBinary &
disown
```
注意：通过 DYLD 注入时不能从 Launchpad/Dock 启动，必须用脚本。

**判断目标是否可注入：**
```bash
# 检查是否有 hardened runtime
codesign -d -vv /path/to/App.app 2>&1 | grep -i "runtime"
# 输出含 "flags=0x10000(runtime)" 表示启用了 hardened runtime

# 检查 entitlements
codesign -d --entitlements - /path/to/App.app

# 检查 __RESTRICT section
otool -l /path/to/binary | grep -A2 __RESTRICT

# 检查依赖的 dylib
otool -L /path/to/binary
```

**绕过 Hardened Runtime 阻止 DYLD 注入：**
```bash
# 方案1: 移除签名后 ad-hoc 重签（丢失 hardened runtime）
codesign --remove-signature /path/to/App.app/Contents/MacOS/binary
codesign -s - -f --deep /path/to/App.app

# 方案2: 重签时注入允许 DYLD 的 entitlement
cat > /tmp/ent.plist << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.allow-dyld-environment-variables</key>
    <true/>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
</dict>
</plist>
EOF
codesign -s - -f --options runtime --entitlements /tmp/ent.plist --deep /path/to/App.app
```

### 方法2: 静态注入 LC_LOAD_DYLIB (修改 Mach-O，推荐)

使用 dylib 注入到 App 二进制的方式，劫持内存实施运行时代码注入，达到修改目标函数的目的。dylib 的 `__attribute__((constructor))` 在 App `main()` 之前执行，通过 `vm_protect` + `memcpy` 直接覆写目标函数的机器码（如返回 true / 最大值），实现运行时 patch。

**其缺点是必须关闭 SIP，否则无法通过 App 文件的完整性检查。** 修改 Mach-O Load Commands 后必须 ad-hoc 重签名，而 ad-hoc 签名在 SIP 开启时会被 CSM (Code Signing Monitor) 拒绝执行（SIGKILL）。

**核心原理**：向 Mach-O 的 Load Commands 添加 `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB`，app 启动时 dyld 自动加载指定 dylib。**绕过 DYLD_INSERT_LIBRARIES 的所有限制**，因为 dylib 成为 app 的正式依赖。

**工具选择（均需从源码编译，无 brew 直装）：**

| 工具 | 仓库 | 说明 |
|------|------|------|
| insert_dylib | github.com/tyilo/insert_dylib (原版) / github.com/aik002/insert_dylib (M1兼容) | 经典工具，M1 用 aik002 fork |
| optool | github.com/alexzielenski/optool | 功能更全：插入/移除 load command、去签名、去 ASLR |
| inject-o | github.com/swiftbin/inject-o | Swift 实现，语法最简洁 |

**dylib 放置位置与路径选择：**

| 放置位置 | 引用路径 | 优劣 |
|----------|----------|------|
| `Contents/MacOS/` (二进制旁边) | `@executable_path/hook.dylib` | **推荐**，路径最简洁，dylib 与 App 一体 |
| `Contents/Frameworks/` | `@executable_path/../Frameworks/hook.dylib` | 传统做法，但修改 Frameworks 目录会影响 sealed resources |

```bash
# === insert_dylib ===
# 编译安装 (M1 兼容版)
git clone https://github.com/aik002/insert_dylib && cd insert_dylib
xcodebuild -project insert_dylib.xcodeproj -configuration Release
cp build/Release/insert_dylib /usr/local/bin/

# 推荐：dylib 放在二进制旁边（Contents/MacOS/），路径简洁
cp hook.dylib /path/to/App.app/Contents/MacOS/
insert_dylib --inplace --all-yes --weak \
    @executable_path/hook.dylib /path/to/App.app/Contents/MacOS/binary

# === optool ===
git clone https://github.com/alexzielenski/optool && cd optool
git submodule update --init --recursive
xcodebuild
cp build/Release/optool /usr/local/bin/
optool install -c load -p @executable_path/hook.dylib -t /path/to/binary

# === inject-o ===
inject-o /path/to/binary --dylib @executable_path/hook.dylib

# 注入后重签名（不要用 --deep，逐组件签名）
codesign -fs - /path/to/App.app/Contents/MacOS/hook.dylib
codesign -fs - --entitlements /tmp/original_ent.plist /path/to/App.app/Contents/MacOS/binary
xattr -cr /path/to/App.app
```

**完整实战流程（以 insert_dylib 为例）：**
```bash
# 1. 备份原始 App（重要！）
cp -a /Applications/Target.app ~/Desktop/Target_backup.app

# 2. 编译 hook dylib（包含 arm64e 以兼容 Apple Silicon）
clang -arch arm64e -arch arm64 -arch x86_64 -dynamiclib -o hook.dylib hook.m -framework Foundation

# 3. 放置 dylib 到二进制旁边
sudo cp hook.dylib /Applications/Target.app/Contents/MacOS/

# 4. 注入 LC_LOAD_WEAK_DYLIB（--weak 防止 dylib 缺失时 crash）
sudo insert_dylib --inplace --all-yes --weak \
    @executable_path/hook.dylib \
    /Applications/Target.app/Contents/MacOS/TargetBinary

# 5. 提取原始 entitlements
codesign -d --entitlements - --xml ~/Desktop/Target_backup.app/Contents/MacOS/TargetBinary \
    > /tmp/ent.plist 2>/dev/null

# 6. 逐组件签名（先 dylib 后主二进制）
sudo codesign -fs - /Applications/Target.app/Contents/MacOS/hook.dylib
sudo codesign -fs - --entitlements /tmp/ent.plist \
    /Applications/Target.app/Contents/MacOS/TargetBinary

# 7. 移除隔离属性
xattr -cr /Applications/Target.app

# 8. 启动（SIP 必须关闭）
open /Applications/Target.app
```

### 方法3: Dylib Hijacking (劫持已有加载路径)

```bash
# 查看 app 依赖的 dylib 路径
otool -L /path/to/binary

# 如果某个 dylib 路径不存在或可控（如 @rpath 搜索路径中有可写目录），
# 将恶意 dylib 放到该路径即可被自动加载

# 也可用 install_name_tool 修改已有依赖路径指向自己的 dylib
install_name_tool -change /old/path/lib.dylib @executable_path/../Frameworks/hook.dylib /path/to/binary
```

### 方法4: Mach Port 注入 (进程已运行时)

针对已运行进程，通过 Mach API 注入，不依赖 DYLD 环境变量：
1. 通过 processor_set 枚举获取目标 task port（绕过 `task_for_pid` 的 SIP 限制）
2. `mach_vm_allocate` 在目标进程分配内存
3. `mach_vm_write` 写入 shellcode（调用 `dlopen` 加载 dylib）
4. `thread_create_running` 创建线程执行 shellcode

仅对非 Hardened Runtime 进程有效。需要 root 权限。

### 编写 Hook Dylib

**ObjC Method Swizzling:**
```objc
// hook.m - 编译: clang -dynamiclib -o hook.dylib hook.m -framework Foundation
#import <objc/runtime.h>
#import <Foundation/Foundation.h>

__attribute__((constructor))
static void hook_init() {
    Class cls = objc_getClass("LicenseManager");
    SEL orig = sel_registerName("isLicensed");
    Method m = class_getInstanceMethod(cls, orig);

    IMP newImp = imp_implementationWithBlock(^BOOL(id self) {
        return YES;
    });
    method_setImplementation(m, newImp);
}
```

**公钥替换 Hook（RSA 签名验证破解核心技术）：**
```objc
// 拦截 NSData 创建，替换嵌入的公钥为自己生成的公钥
static IMP orig_initWithBytesNoCopy = NULL;

static id hooked_initWithBytesNoCopy(id self, SEL _cmd, void *bytes, NSUInteger length, BOOL freeWhenDone) {
    // 匹配原始公钥特征（如前几个字节 或 长度）
    if (length == ORIGINAL_KEY_LENGTH && memcmp(bytes, ORIGINAL_KEY_PREFIX, PREFIX_LEN) == 0) {
        // 替换为自己的公钥
        return ((id(*)(id,SEL,void*,NSUInteger,BOOL))orig_initWithBytesNoCopy)(
            self, _cmd, (void*)MY_PUBLIC_KEY, MY_KEY_LENGTH, NO);
    }
    return ((id(*)(id,SEL,void*,NSUInteger,BOOL))orig_initWithBytesNoCopy)(
        self, _cmd, bytes, length, freeWhenDone);
}

__attribute__((constructor)) static void init() {
    Method m = class_getInstanceMethod([NSData class],
        @selector(initWithBytesNoCopy:length:freeWhenDone:));
    orig_initWithBytesNoCopy = method_getImplementation(m);
    method_setImplementation(m, (IMP)hooked_initWithBytesNoCopy);
}
```

**NSURLProtocol 网络拦截（比 hook dataTask 更全面）：**

NSURLProtocol 拦截所有通过 NSURLSession/NSURLConnection 发出的请求，包括 app 内部 framework 发的。比 hook 单个 `dataTaskWithRequest:completionHandler:` 覆盖面更广。

适用场景：
- 拦截激活/license 验证请求，返回本地伪造响应
- 阻止遥测/分析上报（返回空响应即可）
- 替代 mitmproxy/Charles 实现进程内 MitM

注意：NSURLSession 使用自定义 `URLSessionConfiguration` 时需额外处理 `protocolClasses`。

```objc
@interface FakeURLProtocol : NSURLProtocol
@end
@implementation FakeURLProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    return [request.URL.host containsString:@"license-server.com"];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}
- (void)startLoading {
    NSDictionary *fakeResponse = @{@"status": @"active", @"license": @"valid"};
    NSData *data = [NSJSONSerialization dataWithJSONObject:fakeResponse options:0 error:nil];
    NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc]
        initWithURL:self.request.URL statusCode:200
        HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/json"}];
    [self.client URLProtocol:self didReceiveResponse:resp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:data];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

// 注册方式 1: 全局生效（影响 sharedSession 和默认配置）
// [NSURLProtocol registerClass:[FakeURLProtocol class]];

// 注册方式 2: 针对自定义 session（需 hook sessionConfiguration）
// config.protocolClasses = @[[FakeURLProtocol class]];
```

**选择 hook dataTask vs NSURLProtocol：**
| | hook dataTask | NSURLProtocol |
|---|---|---|
| 覆盖范围 | 仅 completionHandler 变体 | 所有 URL loading |
| 实现复杂度 | 低 | 中 |
| 对自定义 session 生效 | 是 | 需额外注入 protocolClasses |
| 推荐场景 | 只需拦截少量特定 URL | 需要全面拦截或模拟服务器 |

**Dobby（跨平台 inline hook 框架，hook C 函数首选）：**

Dobby 通过修改函数入口指令实现 inline hook，可 hook 任意 C/C++/Swift 函数，不限于 ObjC runtime。适合 hook Security.framework、CommonCrypto、系统调用包装等场景。

安装：
```bash
# 方式1: 从源码编译静态库
git clone https://github.com/jmpews/Dobby && cd Dobby
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(sysctl -n hw.ncpu)
# 产物: libdobby.a, 头文件: include/dobby.h

# 方式2: 直接下载预编译 release
# https://github.com/jmpews/Dobby/releases

# 编译 hook dylib 时链接 Dobby:
clang -arch arm64 -arch x86_64 -dynamiclib \
    -o hook.dylib hook.c \
    -I/path/to/dobby/include \
    -L/path/to/dobby/build -ldobby \
    -framework Foundation -framework Security
```

核心 API：
```c
#include <dobby.h>

// hook 导出符号（按名称查找）
DobbyHook(
    DobbySymbolResolver(NULL, "函数名"),  // NULL = 所有模块
    (void *)替换函数,
    (void **)&原始函数指针
);

// hook 任意地址（用于非导出函数、通过 IDA 找到的地址）
DobbyHook(
    (void *)(base_addr + offset),  // 需加 ASLR slide
    (void *)替换函数,
    (void **)&原始函数指针
);

// 销毁 hook
DobbyDestroy((void *)target_addr);
```

实战示例：
```c
// 1. hook Security 框架 — 绕过签名验证
static int (*orig_SecStaticCodeCheckValidity)(void*, int, void*);
static int fake_SecStaticCodeCheckValidity(void *code, int flags, void *requirement) {
    return 0;
}

// 2. hook CCCrypt — 拦截加密操作、提取密钥
static int (*orig_CCCrypt)(int, int, int, const void*, size_t, const void*, const void*, size_t, void*, size_t, size_t*);
static int fake_CCCrypt(int op, int alg, int opts, const void *key, size_t keyLen,
                        const void *iv, const void *dataIn, size_t dataInLen,
                        void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved) {
    NSLog(@"[Dobby] CCCrypt op=%d alg=%d keyLen=%zu", op, alg, keyLen);
    return orig_CCCrypt(op, alg, opts, key, keyLen, iv, dataIn, dataInLen, dataOut, dataOutAvailable, dataOutMoved);
}

__attribute__((constructor)) static void init() {
    DobbyHook(DobbySymbolResolver(NULL, "SecStaticCodeCheckValidity"),
              (void *)fake_SecStaticCodeCheckValidity,
              (void **)&orig_SecStaticCodeCheckValidity);
    DobbyHook(DobbySymbolResolver(NULL, "CCCrypt"),
              (void *)fake_CCCrypt,
              (void **)&orig_CCCrypt);
}
```

**Dobby vs ObjC Swizzling vs DYLD Interpose 对比：**
| | Dobby | ObjC Swizzling | DYLD Interpose |
|---|---|---|---|
| 目标 | 任意函数（C/C++/Swift/ObjC） | 仅 ObjC 方法 | 仅动态链接的 C 函数 |
| 原理 | 修改函数入口指令 | 替换 method IMP | 修改 __DATA,__interpose |
| 非导出函数 | 支持（按地址） | 不支持 | 不支持 |
| arm64e PAC | 支持 | 支持 | 部分受限 |
| 需要额外依赖 | 需要 libdobby | 系统自带 | 系统自带 |
| 推荐场景 | C/Security/Crypto 函数 | ObjC 类方法 | 简单 C 函数替换 |

**Hook NSUserDefaults longLongForKey:（授权状态控制，替代全局变量写入）：**

很多 macOS app 使用自定义 KDUserDefaults（基于 NSUserDefaults 的 NSProxy 子类，通过 forwardInvocation: 将属性访问转发为 objectForKey:/setObject:forKey:）来存储授权状态。Hook `longLongForKey:` 可在数据读取层面控制所有授权查询。

```objc
static IMP g_origLongLongForKey = NULL;
static NSDictionary *g_overrides = nil;

static long long hooked_longLongForKey(id self, SEL _cmd, NSString *key) {
    NSNumber *val = g_overrides[key];
    if (val) return [val longLongValue];
    return ((long long(*)(id,SEL,NSString*))g_origLongLongForKey)(self, _cmd, key);
}

__attribute__((constructor)) static void init() {
    // key 名来自 KDUserDefaults 的属性名 → 首字母大写
    g_overrides = @{
        @"PolicyType"    : @(2),          // 2=Licensed
        @"FeatureFlags"  : @(0x13),       // 全功能
        @"ExpiresOn"     : @(4102444800), // 2100-01-01
        @"LicenseStatus" : @(2),
        @"Revoked"       : @(0),
    };
    Method m = class_getInstanceMethod([NSUserDefaults class], @selector(longLongForKey:));
    g_origLongLongForKey = method_getImplementation(m);
    method_setImplementation(m, (IMP)hooked_longLongForKey);
}
```

**此方法 vs 直接写全局变量的对比：**
| | hook longLongForKey: | 直接写全局变量 |
|---|---|---|
| 需要精确地址 | 不需要 | 需要，且受版本/ASLR影响 |
| 覆盖范围 | 所有 NSUserDefaults 读取 | 仅写入的那几个变量 |
| app 更新兼容性 | 好（key 名不常变） | 差（地址每版都变） |
| 推荐场景 | 通用、长期 | 配合使用，兜底保障 |

最佳实践：**两者配合使用** — longLongForKey hook 覆盖 NSUserDefaults 读取，全局变量定时写入作为兜底。

**DYLD Interpose (C 函数 Hook，最干净):**
```c
// interpose.c - 编译: clang -dynamiclib -o interpose.dylib interpose.c
#include <stdio.h>

typedef struct {
    void *replacement;
    void *original;
} interpose_t;

int my_ptrace(int request, int pid, void *addr, int data) {
    if (request == 31) return 0;
    return 0;
}

__attribute__((used))
static const interpose_t interposers[] __attribute__((section("__DATA,__interpose"))) = {
    { (void *)my_ptrace, (void *)ptrace }
};
```

**fishhook (Facebook, 运行时符号重绑定):**

从 github.com/facebook/fishhook 获取 `fishhook.h` + `fishhook.c`，加入项目一起编译。
原理：修改 `__DATA,__la_symbol_ptr` 和 `__DATA,__nl_symbol_ptr` 中的符号指针。
注意：arm64e 上可能因 PAC 导致 shimmed 方法不被系统库调用。

```c
#include "fishhook.h"

static int (*orig_ptrace)(int, int, void*, int);

int my_ptrace(int request, int pid, void *addr, int data) {
    if (request == 31) return 0;
    return orig_ptrace(request, pid, addr, data);
}

__attribute__((constructor))
void init() {
    rebind_symbols((struct rebinding[1]){
        {"ptrace", my_ptrace, (void *)&orig_ptrace}
    }, 1);
}
```

