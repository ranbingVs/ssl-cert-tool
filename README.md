# SSL 证书工具（Let's Encrypt）

在 Windows 上签发 Let's Encrypt 证书，并导出 IIS 可用的 PFX。提供图形界面与命令行。

## 给朋友用（免安装）

下载最新 Release 里的 `SSL证书工具.exe`，双击即可，无需安装 Python / OpenSSL。

证书会生成在 exe 同目录下的域名文件夹里。

## 开发者运行

```bash
pip install -r requirements.txt
python gui.py
```

步骤：

1. 填写域名与邮箱  
2. **生成验证文件** → 把生成的 `webroot\.well-known` 上传到站点根目录  
3. **检查验证 URL** → 确认外网可访问  
4. **完成签发**（或直接用「一键签发」）  
5. 需要 IIS 时填写 PFX 密码，点击 **生成 PFX**

每个域名的证书写在对应子文件夹：`privkey.pem` / `cert.pem` / `fullchain.pem`。

## 注意

- 域名需已解析到服务器，且外网能访问 HTTP 80（HTTP-01）  
- 不要把 `*.pem`、`*.pfx`、`account.key` 发给别人  
- 本仓库不含任何已签发证书或私钥  
