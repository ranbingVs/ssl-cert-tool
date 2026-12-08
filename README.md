# SSL 证书工具（Let's Encrypt）

在 Windows 上签发 Let's Encrypt 证书，并导出 IIS 可用的 PFX。提供图形界面与命令行。

## 环境要求

- Python 3.10+
- Windows（导出 PFX 时建议安装 [OpenSSL for Windows](https://slproweb.com/products/Win32OpenSSL.html)）
- 域名已解析到你的服务器，且能从外网访问 HTTP 80 端口（HTTP-01 验证）

## 安装

```bash
pip install -r requirements.txt
```

## 图形界面

```bash
python gui.py
```

步骤：

1. 填写域名与邮箱  
2. **生成验证文件** → 把生成的 `webroot\.well-known` 上传到站点根目录  
3. **检查验证 URL** → 确认外网可访问  
4. **完成签发**（或直接用「一键签发」）  
5. 需要 IIS 时填写 PFX 密码，点击 **生成 PFX**

每个域名的证书写在对应子文件夹：`privkey.pem` / `cert.pem` / `fullchain.pem`。

## IIS 提示

仓库里的 `web.config.acme-snippet.xml` 可帮助 IIS 正确提供 `.well-known/acme-challenge` 静态文件（无扩展名）。

## 注意

- 不要把 `*.pem`、`*.pfx`、`account.key` 提交或发给别人  
- 本仓库只包含工具代码，不含任何已签发证书或私钥  
