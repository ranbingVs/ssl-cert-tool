#!/usr/bin/env python3
"""Let's Encrypt 生产环境签发（HTTP-01，本地生成证书后上传到服务器）。"""

from __future__ import annotations

import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

# HTTP-01 常被 301 到 HTTPS；续签时旧证书可能已过期，本地预检不校验证书。
_SSL_NO_VERIFY = ssl._create_unverified_context()

from acme import challenges, client, crypto_util, errors, messages
from acme.client import ClientNetwork
import josepy as jose
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.serialization.pkcs12 import PBES

ACME_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
USER_AGENT = "ssl-issue-cert/1.0"


def _resolve_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


APP_DIR = _resolve_app_dir()
LogFn = Callable[[str], None]


@dataclass
class DomainChallenge:
    domain: str
    http01: messages.ChallengeBody
    challenge_file: Path


@dataclass
class ChallengeSession:
    domains: list[str]
    email: str
    work_dir: Path
    order: messages.OrderResource
    domain_challenges: list[DomainChallenge]
    probe_file: Path
    acme: client.ClientV2
    account_key: jose.JWKRSA
    deadline: datetime
    created_at: datetime


def domain_work_dir(domains: list[str]) -> Path:
    """多域名共用一张证时，以第一个域名为目录名。"""
    return APP_DIR / domains[0]


def challenge_webroot(work_dir: Path) -> Path:
    return work_dir / "webroot"


def site_acme_snippet_path(work_dir: Path) -> Path:
    return work_dir / "web.config.acme-snippet.xml"


def parse_domains(text: str) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for line in text.replace(",", "\n").splitlines():
        name = line.strip().lower()
        if name and name not in seen:
            seen.add(name)
            domains.append(name)
    if not domains:
        raise ValueError("至少填写一个域名")
    return domains


def ask(prompt: str) -> str:
    while True:
        val = input(prompt).strip()
        if val:
            return val
        print("不能为空，请重新输入。")


def load_or_create_account_key(path: Path) -> jose.JWKRSA:
    if path.is_file():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        return jose.JWKRSA(key=key)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return jose.JWKRSA(key=key)


def register_account(acme: client.ClientV2, email: str) -> None:
    reg = messages.NewRegistration.from_data(
        email=email,
        terms_of_service_agreed=True,
    )
    try:
        acme.new_account(reg)
    except errors.ConflictError as err:
        existing = messages.RegistrationResource(body=reg, uri=err.location)
        acme.query_registration(existing)


def place_http01_challenge(webroot: Path, chall: challenges.HTTP01, account_key: jose.JWKRSA) -> Path:
    response = chall.response(account_key)
    validation = response.key_authorization
    token = chall.encode("token")
    challenge_dir = webroot / ".well-known" / "acme-challenge"
    challenge_dir.mkdir(parents=True, exist_ok=True)
    challenge_file = challenge_dir / token
    challenge_file.write_text(validation, encoding="ascii")
    return challenge_file


def write_probe_file(challenge_dir: Path) -> Path:
    probe = challenge_dir / "_ping.txt"
    probe.write_text("ok", encoding="ascii")
    return probe


def write_acme_challenge_web_config(challenge_dir: Path) -> Path:
    path = challenge_dir / "web.config"
    path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <handlers>
      <clear />
      <add name="ACMEStatic" path="*" verb="GET" modules="StaticFileModule" resourceType="File" requireAccess="Read" />
    </handlers>
    <staticContent>
      <remove fileExtension="." />
      <mimeMap fileExtension="." mimeType="text/plain" />
    </staticContent>
  </system.webServer>
</configuration>
""",
        encoding="utf-8",
    )
    return path


def write_site_acme_snippet(work_dir: Path) -> Path:
    path = site_acme_snippet_path(work_dir)
    path.write_text(
        """<!-- 将下面 location 整段复制到服务器 C:\\inetpub\\wwwroot\\web.config 的 <configuration> 内 -->
<location path=".well-known/acme-challenge">
  <system.webServer>
    <handlers>
      <clear />
      <add name="ACMEStatic" path="*" verb="GET" modules="StaticFileModule" resourceType="File" requireAccess="Read" />
    </handlers>
    <staticContent>
      <remove fileExtension="." />
      <mimeMap fileExtension="." mimeType="text/plain" />
    </staticContent>
  </system.webServer>
</location>
""",
        encoding="utf-8",
    )
    return path


def check_http_url(url: str, expected: str, log: LogFn | None = None, local_hint: Path | None = None) -> bool:
    out: LogFn = log or print

    out(f"检查: {url}")
    try:
        with urllib.request.urlopen(url, timeout=15, context=_SSL_NO_VERIFY) as resp:
            status = resp.status
            got = resp.read().decode(errors="replace").strip()
    except urllib.error.HTTPError as err:
        out(f"HTTP {err.code}: {err.reason}")
        if err.code == 502:
            out("502 Bad Gateway：请求被转到 ASP.NET Core 后端但后端未响应。")
            out("  - 检查 IIS 应用程序池是否已启动、dotnet 站点是否在运行")
            if local_hint:
                snippet = local_hint.parent.parent.parent / "web.config.acme-snippet.xml"
                out(f"  - 将 {snippet} 中的 location 合并到站点根 web.config")
            out("  - 子目录 acme-challenge\\web.config 在 inheritInChildApplications=false 时无效")
        elif err.code == 404:
            out("文件未找到：请确认已上传到 IIS 站点物理路径，且文件名完全一致。")
            if ".well-known/acme-challenge/" in url and not url.rstrip("/").endswith("_ping.txt"):
                out("验证 token 无扩展名，常见原因：")
                out("  - 未上传该 token 文件（文件名须完全一致）")
                out("  - 未上传 acme-challenge\\web.config（ASP.NET Core 站点必需）")
                if local_hint:
                    out(f"  - 本地路径: {local_hint.parent}")
        return False
    except urllib.error.URLError as err:
        out(f"无法访问: {err}")
        return False

    out(f"HTTP {status}")
    if got != expected:
        out("返回内容与本地文件不一致。")
        if got.lstrip().lower().startswith("<!doctype") or got.lstrip().lower().startswith("<html"):
            out("当前返回的是 SPA 的 index.html，不是验证文件。")
            out("请在站点根 web.config 的 rewrite 规则最前面加入 LetsEncrypt 规则。")
        else:
            preview = got[:80].replace("\n", " ")
            out(f"实际返回开头: {preview!r}")
        return False
    out("内容与本地一致。")
    return True


def check_challenge_url(domain: str, challenge_file: Path, log: LogFn | None = None) -> bool:
    expected = challenge_file.read_text(encoding="ascii").strip()
    url = f"http://{domain}/.well-known/acme-challenge/{challenge_file.name}"
    return check_http_url(url, expected, log, local_hint=challenge_file)


def leaf_cert_pem(fullchain_pem: str) -> bytes:
    end = "-----END CERTIFICATE-----"
    idx = fullchain_pem.find(end)
    if idx == -1:
        return fullchain_pem.encode()
    return fullchain_pem[: idx + len(end)].encode() + b"\n"


def ensure_domain_key(path: Path) -> None:
    if path.is_file():
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def create_challenge_session(domains: list[str], email: str) -> ChallengeSession:
    work_dir = domain_work_dir(domains)
    work_dir.mkdir(parents=True, exist_ok=True)
    webroot = challenge_webroot(work_dir)

    account_key_path = APP_DIR / "account.key"
    domain_key_path = work_dir / "privkey.pem"
    account_key = load_or_create_account_key(account_key_path)
    ensure_domain_key(domain_key_path)

    net = ClientNetwork(account_key, user_agent=USER_AGENT)
    directory = client.ClientV2.get_directory(ACME_DIRECTORY, net)
    acme = client.ClientV2(directory, net=net)
    register_account(acme, email)

    csr_pem = crypto_util.make_csr(domain_key_path.read_bytes(), domains)
    order = acme.new_order(csr_pem)
    deadline = datetime.now() + timedelta(minutes=5)

    domain_challenges: list[DomainChallenge] = []
    for authzr in order.authorizations:
        http01 = None
        for cb in authzr.body.challenges:
            if isinstance(cb.chall, challenges.HTTP01):
                http01 = cb
                break
        if http01 is None:
            domain = authzr.body.identifier.value
            raise RuntimeError(f"域名 {domain} 未提供 HTTP-01 挑战")
        challenge_file = place_http01_challenge(webroot, http01.chall, account_key)
        domain_challenges.append(
            DomainChallenge(
                domain=authzr.body.identifier.value,
                http01=http01,
                challenge_file=challenge_file,
            )
        )

    challenge_dir = webroot / ".well-known" / "acme-challenge"
    probe_file = write_probe_file(challenge_dir)
    write_acme_challenge_web_config(challenge_dir)
    write_site_acme_snippet(work_dir)

    return ChallengeSession(
        domains=domains,
        email=email,
        work_dir=work_dir,
        order=order,
        domain_challenges=domain_challenges,
        probe_file=probe_file,
        acme=acme,
        account_key=account_key,
        deadline=deadline,
        created_at=datetime.now(),
    )


def verify_session(session: ChallengeSession, log: LogFn) -> bool:
    probe_ok = True
    for domain in session.domains:
        log(f"--- 检查域名: {domain} ---")
        if not check_http_url(
            f"http://{domain}/.well-known/acme-challenge/_ping.txt",
            "ok",
            log,
            local_hint=session.probe_file,
        ):
            probe_ok = False

    challenge_ok = True
    for item in session.domain_challenges:
        if not check_challenge_url(item.domain, item.challenge_file, log):
            challenge_ok = False

    if probe_ok and not challenge_ok:
        log("")
        log("_ping.txt 已通过，但无后缀 token 404：")
        log("  请重新上传整个 .well-known 文件夹（含 acme-challenge\\web.config 和全部 token 文件）。")
        log("  www 与根域名须都能访问对应 token（DNS 均指向本服务器）。")
    return probe_ok and challenge_ok


def complete_session(session: ChallengeSession, log: LogFn) -> None:
    issued = False
    deadline = datetime.now() + timedelta(minutes=5)
    try:
        for item in session.domain_challenges:
            session.acme.answer_challenge(
                item.http01, item.http01.chall.response(session.account_key)
            )
        order = session.acme.poll_and_finalize(session.order, deadline)
        issued = True
    except errors.ValidationError as err:
        raise RuntimeError(f"签发失败: {err}") from err
    except messages.Error as err:
        if err.code in ("malformed", "orderNotReady") or "pending" in str(err).lower():
            raise RuntimeError(
                "授权已过期或已失效。请重新点「生成验证文件」，上传新 token 后立刻「完成签发」（勿隔太久）。"
            ) from err
        raise RuntimeError(f"签发失败: {err}") from err
    finally:
        if issued:
            for item in session.domain_challenges:
                item.challenge_file.unlink(missing_ok=True)
            session.probe_file.unlink(missing_ok=True)

    fullchain = order.fullchain_pem
    if not fullchain:
        raise RuntimeError("签发失败：未获得证书链")

    session.work_dir.mkdir(parents=True, exist_ok=True)
    (session.work_dir / "fullchain.pem").write_text(fullchain, encoding="ascii")
    (session.work_dir / "cert.pem").write_bytes(leaf_cert_pem(fullchain))
    (session.work_dir / "domains.txt").write_text("\n".join(session.domains) + "\n", encoding="utf-8")


def export_iis_pfx(
    work_dir: Path,
    pfx_path: Path,
    password: str,
    log: LogFn | None = None,
) -> None:
    """导出 IIS 兼容 PFX（PBE-SHA1-3DES + SHA1 MAC），不依赖系统 OpenSSL。"""
    out: LogFn = log or print
    privkey = work_dir / "privkey.pem"
    fullchain = work_dir / "fullchain.pem"
    if not privkey.is_file() or not fullchain.is_file():
        raise FileNotFoundError(f"请先签发证书（需要 {work_dir} 下的 privkey.pem 和 fullchain.pem）")
    if not password:
        raise ValueError("请填写 PFX 密码")

    key = serialization.load_pem_private_key(privkey.read_bytes(), password=None)
    certs = x509.load_pem_x509_certificates(fullchain.read_bytes())
    if not certs:
        raise RuntimeError("fullchain.pem 中没有证书")

    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode("utf-8"))
    )
    pfx_bytes = pkcs12.serialize_key_and_certificates(
        name=work_dir.name.encode("utf-8"),
        key=key,
        cert=certs[0],
        cas=certs[1:] or None,
        encryption_algorithm=encryption,
    )
    pfx_path.write_bytes(pfx_bytes)
    out(f"已生成: {pfx_path}")


def upload_instructions(session: ChallengeSession, log: LogFn) -> None:
    webroot = challenge_webroot(session.work_dir)
    acme_dir = webroot / ".well-known" / "acme-challenge"
    log(f"本地目录: {session.work_dir}")
    log(f"证书域名: {', '.join(session.domains)}")
    log("请上传到服务器 C:\\inetpub\\wwwroot\\ ：")
    log(f"  整个文件夹: {webroot}\\.well-known\\")
    log("     → C:\\inetpub\\wwwroot\\.well-known\\")
    log("")
    log("必须包含（缺一不可）：")
    log(r"  .well-known\acme-challenge\web.config")
    log(r"  .well-known\acme-challenge\_ping.txt")
    for item in session.domain_challenges:
        log(f"  .well-known\\acme-challenge\\{item.challenge_file.name}  ({item.domain})")
    log("")
    log("ASP.NET Core 站点还须合并站点根 web.config：")
    log(f"  打开 {site_acme_snippet_path(session.work_dir)}")
    log("  将其中的 <location>…</location> 复制到服务器 C:\\inetpub\\wwwroot\\web.config")
    log("")
    for domain in session.domains:
        log(f"测试 _ping: http://{domain}/.well-known/acme-challenge/_ping.txt")
    for item in session.domain_challenges:
        log(
            f"测试 token: http://{item.domain}/.well-known/acme-challenge/{item.challenge_file.name}"
        )
    log(f"验证文件目录: {acme_dir}")
    if len(session.domains) > 1:
        log("多域名：请确认各域名 DNS 均指向本服务器，且 IIS 同一站点可访问。")


def main() -> None:
    domains = parse_domains(ask("域名(多个用逗号或换行分隔): "))
    email = ask("邮箱: ")
    session = create_challenge_session(domains, email)
    upload_instructions(session, print)
    print()
    print("先测路径（应显示 ok，不能是网页）：")
    for domain in domains:
        print(f"  http://{domain}/.well-known/acme-challenge/_ping.txt")
    input("上传并确认 _ping.txt 可访问后，按回车继续检查并签发...")

    print()
    if not verify_session(session, print):
        print()
        print("检查未通过，已中止签发。")
        webroot = challenge_webroot(session.work_dir)
        print(f"验证文件仍保留在: {webroot / '.well-known' / 'acme-challenge'}")
        sys.exit(1)

    complete_session(session, print)
    wd = session.work_dir
    print()
    print(f"已写入: {wd / 'privkey.pem'}")
    print(f"已写入: {wd / 'cert.pem'}")
    print(f"已写入: {wd / 'fullchain.pem'}")
    print("请将上述证书文件复制到服务器，在 IIS 中导入并绑定 HTTPS。")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("--gui", "-g"):
        from gui import run_gui

        run_gui()
    else:
        main()
