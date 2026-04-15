## 注册机编写 (Keygen)

### 定位授权验证的完整流程

```
1. find_regex 搜索 "license|serial|register|valid|trial|expire|activate"
2. xrefs_to 找到字符串被引用的位置
3. decompile 分析引用函数
4. xrefs_to 向上追踪（找 callers），callees 向下追踪
5. 反复 decompile + xrefs_to/callees 建立完整验证调用链
```

### 常见授权验证模式

**模式A: 简单字符串比对**
```
伪代码特征: if (strcmp(input, "hardcoded_key") == 0) → 授权成功
破解: 直接提取硬编码 key, 或 patch 比较跳转
```

**模式B: 算法生成 (自定义哈希/变换)**
```
伪代码特征: hash = custom_transform(username); if (hash == serial) → 成功
破解: 逆向 custom_transform 算法, 编写注册机实现相同算法
注册机思路:
  1. 完整反编译 custom_transform 函数
  2. 识别算法中的常量、查找表、轮次
  3. 用 Python/C 重现算法
  4. 输入用户名 → 输出合法序列号
```

**模式C: RSA/ECDSA 签名验证**
```
伪代码特征: SecKeyVerifySignature(pubkey, data, signature) 或 RSA_verify(...)
特点: 公钥在 app 内, 私钥在服务器, 无法直接编写注册机
破解策略:
  - 方案1: patch 掉验证函数返回值 (改为始终返回 true)
  - 方案2: 替换公钥+注册机 (推荐，最完整的破解方案):
      1. 生成自己的 RSA 密钥对
      2. Hook -[NSData initWithBytesNoCopy:length:freeWhenDone:] 拦截公钥加载，替换为自己的
      3. 用自己的私钥签发完整 license（包含所有必需字段）
      4. 将 license 写入 app 期望的位置（xattr、文件、NSUserDefaults）
  - 方案3: hook SecKeyVerifySignature 使其始终返回 true
```

**模式D: 在线验证 (服务端校验)**
```
特征: NSURLSession 发送请求到 license 服务器
破解策略:
  - 方案1: patch 网络验证函数, 跳过网络请求直接返回成功
  - 方案2: hook NSURLSession dataTask 拦截请求, 构造假响应 (URL 匹配激活服务器域名)
  - 方案3: 注册 NSURLProtocol 子类拦截网络 (比 hook dataTask 更全面)
  - 方案4: 配合 Charles/mitmproxy 分析协议, 本地搭建模拟服务器
  - 方案5: 配合 Surge 等代理工具的 MitM + Script 功能拦截和修改响应
```

**模式E: Mac App Store 收据验证**
```
特征: 引用 Bundle.main.appStoreReceiptURL, exit(173)
破解: patch 收据验证逻辑, 或 hook exit(173) 调用
```

### 注册机代码结构模板 (Python)

```python
#!/usr/bin/env python3
"""Keygen for TargetApp - based on reversed algorithm at sub_XXXX"""

def generate_serial(username: str) -> str:
    # 1. 从 IDA 反编译中提取的算法常量
    TABLE = [...]  # 查找表 (如果有)
    MAGIC = 0x...  # 魔数

    # 2. 重现验证函数的逆运算
    #    (从 decompile_function 输出逐行翻译)
    data = username.encode()
    result = ...

    # 3. 格式化输出 (匹配 app 期望的格式)
    return f"XXXX-XXXX-XXXX-XXXX"

if __name__ == "__main__":
    import sys
    name = sys.argv[1] if len(sys.argv) > 1 else input("Username: ")
    print(f"Serial: {generate_serial(name)}")
```

