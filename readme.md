# Age WebDAV

Acode 插件：用 **age（ML-KEM-768 + X25519 混合，后量子）** 加密当前编辑的 YAML，并通过 **WebDAV** 上传；也可从 WebDAV 打开 `.age` 文件解密后编辑，或直接打开未加密的文本文件。

输出格式与 **mihomo / ClashMetaForAndroid** 的 `age-secret-key` 完全互通。

## 安装

**方式一：远程地址（推荐）**

Acode 侧边栏 **Extensions** → `+` → **Remote**，粘贴：

```
https://cdn.jsdelivr.net/gh/PekingJam/acode-age-webdav@v1.1.1/acode-age-webdav.zip
```

**方式二：本地 zip**

下载本仓库根目录的 `acode-age-webdav.zip`，Extensions → `+` → **Local** 选择安装。

安装后点右侧 **Age** 侧边按钮（或命令面板搜索 `Age`）打开设置。

## 首次配置

设置页顶部的快捷按钮：加密上传 / 仅上传 / 从远程打开 / 解密当前文件。

设置页填写：

- **WebDAV 地址**：例如 `https://dav.example.com/dav`
- **远程目录**：例如 `/mihomo`（不存在会自动创建）
- **认证方式**：Basic（用户名 + 密码，推荐用应用专用密码）/ Bearer 令牌 / 无认证
- **age 公钥**：`age1pq1…`（混合）或 `age1…`（X25519）
- **age 私钥**：`AGE-SECRET-KEY-PQ-1…`，只在解密时需要

点 **「生成混合密钥对」** 可以现场生成；把公钥交给加密方（或在 mihomo 服务端按它加密），私钥自己保存。**私钥和密码存进 Acode 的加密存储**，不会写进普通配置文件。

## 命令

- **Age: 加密当前文件并上传到 WebDAV** — 取编辑器当前内容（含未保存修改），加密成 `.age` 后 PUT 到远程目录。上传前会确认目标 URL。
- **Age: 仅上传当前文件（不加密）** — 明文 YAML 直接上传，不做加密；适合公开配置或服务端自行处理的场景。
- **Age: 从 WebDAV 打开（自动识别加密/明文）** — 列出远程目录；`.age` 密文自动解密，普通文本直接打开编辑。只有密文才需要私钥。
- **Age: 解密当前加密文件** — 当前打开的 `.age` 文件就地解密：能写回同目录就另存为 `.yaml` 并打开，否则开新标签页。不需要 WebDAV 配置。
- **Age WebDAV: 设置** — 服务器、认证、密钥。

## 与 mihomo 配合

服务端只要按你的公钥生成密文（例如 `mihomo age encrypt <public_key> sub.yaml sub.age`），客户端 `proxy-providers` 里填同一把私钥：

```yaml
proxy-providers:
  sub1:
    type: http
    url: "https://example.com/dav/mihomo/sub.age"
    path: ./proxy_providers/sub1.yaml
    interval: 3600
    age-secret-key: AGE-SECRET-KEY-PQ-1...
```

注意 mihomo 需要 **v1.19.27+** 才支持 `proxy-providers` 的 `age-secret-key`；如果要靠全局 `-age-secret-key` / `CLASH_AGE_SECRET_KEY` 回退，需要 **v1.19.34+**（修复了 provider 未单独设置密钥时报 `no identities found` 的问题）。

## 安全说明

- 私钥、密码通过 Acode 的 `ctx` 加密存储（按插件 id 隔离）；公钥、服务器地址存在插件 localStorage。
- 加密只保护文件内容，不隐藏 WebDAV 地址、账号或文件名；请始终使用 HTTPS。
- WebView 会拒绝自签名证书；这类服务器需要换成受信任证书。
- 插件需要访问网络。若 WebDAV 服务器未返回 CORS 头，WebView 可能拦截请求（取决于 Acode 的 WebView 配置）；这种情况下会给出明确报错。

## 仓库

https://github.com/PekingJam/acode-age-webdav

## 开发 / 构建

```bash
npm install
npm test        # 与 Go(metacubex/age) 向量互通测试
npm run build   # 生成 dist/ 与 acode-age-webdav.zip
```

加密核心在 `src/age/`，只依赖 `@noble/post-quantum`、`@noble/curves`、`@noble/hashes`、`@noble/ciphers`。
