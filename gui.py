#!/usr/bin/env python3
"""Let's Encrypt 证书签发 — 图形界面。"""

import os
import subprocess
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

import issue_cert as ic

APP_DIR = ic.APP_DIR


class SslGui(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("SSL 证书工具 — Let's Encrypt")
        self.geometry("760x600")
        self.minsize(640, 520)

        self.session: ic.ChallengeSession | None = None
        self._build()
        self._log(f"工具目录: {APP_DIR}（各域名证书在子文件夹内）")

    def _current_work_dir(self) -> Path:
        domains = ic.parse_domains(self.domains_text.get("1.0", tk.END))
        return ic.domain_work_dir(domains)

    def _log_cert_paths(self, work_dir: Path) -> None:
        self._log(f"已写入: {work_dir / 'privkey.pem'}")
        self._log(f"已写入: {work_dir / 'cert.pem'}")
        self._log(f"已写入: {work_dir / 'fullchain.pem'}")
        self._log(f"目录: {work_dir}")

    def _build(self) -> None:
        pad = {"padx": 8, "pady": 4}
        frm = ttk.Frame(self, padding=10)
        frm.pack(fill=tk.BOTH, expand=True)

        row0 = ttk.Frame(frm)
        row0.pack(fill=tk.X, **pad)
        ttk.Label(row0, text="域名:").pack(side=tk.LEFT, anchor=tk.N)
        dom_col = ttk.Frame(row0)
        dom_col.pack(side=tk.LEFT, padx=(6, 16))
        self.domains_text = tk.Text(dom_col, height=2, width=42, wrap=tk.NONE)
        self.domains_text.pack(side=tk.TOP)
        self.domains_text.insert("1.0", "")
        ttk.Label(dom_col, text="多个域名用逗号或换行分隔", foreground="gray").pack(anchor=tk.W)
        ttk.Label(row0, text="邮箱:").pack(side=tk.LEFT)
        self.email_var = tk.StringVar(value="")
        ttk.Entry(row0, textvariable=self.email_var, width=28).pack(side=tk.LEFT, padx=6)

        ttk.Label(frm, text="① 签发证书", font=("", 10, "bold")).pack(anchor=tk.W, **pad)
        row1 = ttk.Frame(frm)
        row1.pack(fill=tk.X, **pad)
        ttk.Button(row1, text="1. 生成验证文件", command=self._on_create).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="2. 检查验证 URL", command=self._on_verify).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="3. 完成签发", command=self._on_complete).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="一键签发", command=self._on_quick_issue).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="打开 webroot", command=self._open_webroot).pack(side=tk.LEFT, padx=12)

        ttk.Label(frm, text="② 导出 IIS 用 PFX", font=("", 10, "bold")).pack(anchor=tk.W, **pad)
        row2 = ttk.Frame(frm)
        row2.pack(fill=tk.X, **pad)
        ttk.Label(row2, text="PFX 密码:").pack(side=tk.LEFT)
        self.pfx_pass_var = tk.StringVar(value="")
        ttk.Entry(row2, textvariable=self.pfx_pass_var, width=14, show="*").pack(side=tk.LEFT, padx=6)
        ttk.Button(row2, text="生成 PFX（IIS 兼容）", command=self._on_pfx).pack(side=tk.LEFT, padx=2)
        ttk.Button(row2, text="打开证书目录", command=self._open_app_dir).pack(side=tk.LEFT, padx=12)

        row3 = ttk.Frame(frm)
        row3.pack(fill=tk.X, **pad)
        ttk.Label(row3, text="OpenSSL:").pack(side=tk.LEFT)
        self.openssl_var = tk.StringVar(value=str(ic.DEFAULT_OPENSSL))
        ttk.Entry(row3, textvariable=self.openssl_var, width=50).pack(side=tk.LEFT, padx=6)
        ttk.Button(row3, text="浏览…", command=self._browse_openssl).pack(side=tk.LEFT)

        ttk.Label(frm, text="日志", font=("", 10, "bold")).pack(anchor=tk.W, **pad)
        self.log_box = scrolledtext.ScrolledText(frm, height=18, state=tk.DISABLED, wrap=tk.WORD)
        self.log_box.pack(fill=tk.BOTH, expand=True, **pad)

    def _log(self, msg: str) -> None:
        def append() -> None:
            self.log_box.configure(state=tk.NORMAL)
            self.log_box.insert(tk.END, msg + "\n")
            self.log_box.see(tk.END)
            self.log_box.configure(state=tk.DISABLED)

        self.after(0, append)

    def _run_async(self, work) -> None:
        def runner() -> None:
            try:
                work()
            except Exception as err:
                msg = str(err)
                self._log(f"错误: {msg}")
                self.after(0, lambda m=msg: messagebox.showerror("错误", m))

        threading.Thread(target=runner, daemon=True).start()

    def _domain_email(self) -> tuple[list[str], str]:
        domains = ic.parse_domains(self.domains_text.get("1.0", tk.END))
        email = self.email_var.get().strip()
        if not email:
            raise ValueError("请填写邮箱")
        return domains, email

    def _on_create(self) -> None:
        def work() -> None:
            domains, email = self._domain_email()
            self._log(f"--- 生成验证文件: {', '.join(domains)} ---")
            self.session = ic.create_challenge_session(domains, email)
            ic.upload_instructions(self.session, self._log)
            self.after(
                0,
                lambda: messagebox.showinfo(
                    "完成",
                    "验证文件已生成。\n请上传到服务器 C:\\inetpub\\wwwroot\\ 后，\n点击「检查验证 URL」。",
                ),
            )

        self._run_async(work)

    def _on_verify(self) -> None:
        if not self.session:
            messagebox.showwarning("提示", "请先点击「生成验证文件」")
            return

        def work() -> None:
            self._log("--- 检查验证 URL ---")
            ok = ic.verify_session(self.session, self._log)
            if ok:
                self.after(0, lambda: messagebox.showinfo("通过", "验证检查通过，可点击「完成签发」。"))
            else:
                self.after(
                    0,
                    lambda: messagebox.showwarning(
                        "未通过",
                        "检查未通过，请确认已上传 web.config 与 .well-known 后再试。",
                    ),
                )

        self._run_async(work)

    def _ask_upload_done(self) -> bool:
        evt = threading.Event()
        ok = [False]

        def ask() -> None:
            ok[0] = messagebox.askokcancel(
                "上传确认",
                "请先把 webroot\\.well-known 上传到服务器。\n\n"
                "上传完成后点「确定」立即检查并签发。\n"
                "点「取消」可稍后再签。",
            )
            evt.set()

        self.after(0, ask)
        evt.wait()
        return ok[0]

    def _on_quick_issue(self) -> None:
        def work() -> None:
            domains, email = self._domain_email()
            self._log(f"--- 一键签发: {', '.join(domains)} ---")
            self.session = ic.create_challenge_session(domains, email)
            ic.upload_instructions(self.session, self._log)
            if not self._ask_upload_done():
                self._log("已取消，验证文件仍保留在 webroot，请上传后点「完成签发」。")
                return
            if not ic.verify_session(self.session, self._log):
                raise RuntimeError("检查未通过，已中止签发")
            self._log("开始签发…")
            ic.complete_session(self.session, self._log)
            wd = self.session.work_dir
            self._log_cert_paths(wd)
            self.session = None
            self.after(
                0,
                lambda d=str(wd): messagebox.showinfo(
                    "成功",
                    f"证书已签发。\n目录: {d}\n可点击「生成 PFX」后在服务器 IIS 导入。",
                ),
            )

        self._run_async(work)

    def _on_complete(self) -> None:
        if not self.session:
            messagebox.showwarning("提示", "请先点击「生成验证文件」")
            return

        def work() -> None:
            age = (datetime.now() - self.session.created_at).total_seconds()
            if age > 600:
                raise RuntimeError(
                    f"验证订单已创建 {int(age // 60)} 分钟，可能已过期。"
                    "请重新「生成验证文件」或点「一键签发」。"
                )
            self._log("--- 检查并签发 ---")
            if not ic.verify_session(self.session, self._log):
                raise RuntimeError("检查未通过，已中止签发")
            self._log("开始签发…")
            ic.complete_session(self.session, self._log)
            wd = self.session.work_dir
            self._log_cert_paths(wd)
            self.session = None
            self.after(
                0,
                lambda d=str(wd): messagebox.showinfo(
                    "成功",
                    f"证书已签发。\n目录: {d}\n可点击「生成 PFX」后在服务器 IIS 导入。",
                ),
            )

        self._run_async(work)

    def _on_pfx(self) -> None:
        def work() -> None:
            domains = ic.parse_domains(self.domains_text.get("1.0", tk.END))
            work_dir = ic.domain_work_dir(domains)
            primary = domains[0]
            pfx_path = work_dir / f"{primary}-iis.pfx"
            password = self.pfx_pass_var.get()
            openssl = Path(self.openssl_var.get().strip())
            self._log("--- 导出 PFX ---")
            ic.export_iis_pfx(work_dir, pfx_path, password, openssl, self._log)
            done_msg = (
                f"已生成:\n{pfx_path}\n\n密码: {password}\n\n"
                "在服务器用 PowerShell 导入:\n"
                f'Import-PfxCertificate -FilePath "{pfx_path}" '
                "-CertStoreLocation Cert:\\LocalMachine\\My"
            )
            self.after(0, lambda m=done_msg: messagebox.showinfo("完成", m))

        self._run_async(work)

    def _open_webroot(self) -> None:
        path = ic.challenge_webroot(self._current_work_dir())
        path.mkdir(parents=True, exist_ok=True)
        os.startfile(path)

    def _open_app_dir(self) -> None:
        path = self._current_work_dir()
        path.mkdir(parents=True, exist_ok=True)
        os.startfile(path)

    def _browse_openssl(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 openssl.exe",
            filetypes=[("openssl", "openssl.exe"), ("所有文件", "*.*")],
        )
        if path:
            self.openssl_var.set(path)


def run_gui() -> None:
    app = SslGui()
    app.mainloop()


if __name__ == "__main__":
    run_gui()
