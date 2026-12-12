# -*- coding: utf-8 -*-
"""
SSL Certificate Manager Pro
===========================

Windows 桌面工具 · 本地运行 · 无需联网 · 仅依赖 Python 标准库 + Tkinter

核心模块
--------
1. 证书生成 : 自签名 / SAN 多域名 / 泛域名 / 本地 CA 签发
2. 密钥算法 : RSA 2048 / 3072 / 4096 · ECC P-256 / P-384 / P-521
3. 证书格式 : PEM / CRT / KEY / PFX / DER / CSR
4. 证书检测 : 有效期 / 域名匹配 / 指纹 / 密钥匹配 / 链验证
5. 批量管理 : 多域名批量生成 / 独立目录 / 历史记录
6. 宝塔部署 : KEY + PEM + PFX 文件 + 部署说明

设计约束（硬性）
----------------
* 默认参数：RSA 2048 + SHA-256 + 365 天，全部参数可自定义
* 生成后自动校验「证书 <-> 私钥」是否匹配、SAN 是否完整、有效期是否正确
* 私钥内容永不写入日志 / 历史 / 报告；密码只通过环境变量传给 OpenSSL，不出现在命令行
* 绝不覆盖已有证书：输出目录与文件全部采用「独占创建」语义，已存在即中止

兼容性
------
面向 Windows 7 编写，语法兼容 Python 3.6+（推荐 3.8，Win7 上最后一个官方支持版本），
仅使用标准库，可直接用 PyInstaller 打包为单文件 EXE。

命令行
------
    python ssl_cert_manager_pro.py              启动图形界面
    python ssl_cert_manager_pro.py --selftest   无界面全链路自检
    python ssl_cert_manager_pro.py --check      检测 OpenSSL 是否可用（找不到时自动查找）
    python ssl_cert_manager_pro.py --find-openssl  列出本机所有可用的 OpenSSL
"""

import os
import re
import io
import sys
import json
import time
import uuid
import shutil
import socket
import getpass
import ipaddress
import datetime
import threading
import subprocess

try:  # Tkinter 在部分精简版 Python 中缺失，引擎部分仍可独立运行
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from tkinter import scrolledtext
    TK_AVAILABLE = True
except Exception:  # pragma: no cover
    tk = None
    ttk = None
    filedialog = None
    messagebox = None
    scrolledtext = None
    TK_AVAILABLE = False

try:
    import queue as _queue
except ImportError:  # pragma: no cover
    import Queue as _queue


# ============================================================================
# 1. 常量
# ============================================================================

APP_NAME = "SSL Certificate Manager Pro"
APP_VERSION = "1.3.0"
APP_DIR_NAME = "SSLCertManagerPro"

# 首选路径（只是候选之一）：不存在或不可执行时会自动在本机查找，不影响使用
DEFAULT_OPENSSL_PATH = r"F:\OpenSSL Library\openssl-4.1\bin\openssl.exe"

# ---- 默认生成参数（可在界面中修改） ----
DEFAULT_ALGORITHM = "RSA"
DEFAULT_KEY_SIZE = 2048
DEFAULT_CURVE = "P-256"
DEFAULT_DIGEST = "sha256"
DEFAULT_DAYS = 365

RSA_SIZES = (2048, 3072, 4096)
EC_CURVES = ("P-256", "P-384", "P-521")
DIGESTS = ("sha256", "sha384", "sha512")
MAX_DAYS = 36500

# ---- 证书用途 ----
USE_SERVER = "server"
USE_CLIENT = "client"
USE_BOTH = "both"
USE_CODESIGN = "codesign"
USE_CA = "ca"

USAGE_LABELS = [
    ("服务器证书 (serverAuth)", USE_SERVER),
    ("客户端证书 (clientAuth)", USE_CLIENT),
    ("双向认证 (server + client)", USE_BOTH),
    ("代码签名 (codeSigning)", USE_CODESIGN),
    ("CA 根证书 (签发下级证书)", USE_CA),
]

# ---- 签发方式 ----
MODE_SELF = "self"
MODE_CA = "ca"

# ---- 输出格式 ----
FMT_PEM = "pem"
FMT_CRT = "crt"
FMT_KEY = "key"
FMT_PFX = "pfx"
FMT_DER = "der"
FMT_CSR = "csr"

# ---- 覆盖策略（两者都绝不覆盖已有文件） ----
POLICY_REFUSE = "refuse"      # 目标已存在则中止
POLICY_NEWDIR = "newdir"      # 目标已存在则自动换一个带序号的新目录

# ---- 密码环境变量名（值不落命令行） ----
ENV_KEY_PASS = "SSLCMP_KEYPASS"
ENV_PFX_PASS = "SSLCMP_PFXPASS"
ENV_CA_PASS = "SSLCMP_CAPASS"
ENV_TMP_PASS = "SSLCMP_TMPPASS"

GUIDE_FILENAME = "宝塔部署说明.txt"
INFO_FILENAME = "cert-info.json"


# ============================================================================
# 2. 异常
# ============================================================================

class CertManagerError(Exception):
    """业务级错误（可直接展示给用户）"""


class ValidationError(CertManagerError):
    """输入校验失败"""


# ============================================================================
# 3. 通用工具
# ============================================================================

def app_data_dir():
    """应用数据目录：%APPDATA%\\SSLCertManagerPro"""
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, APP_DIR_NAME)
    try:
        if not os.path.isdir(path):
            os.makedirs(path)
        return path
    except Exception:
        fallback = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "." + APP_DIR_NAME)
        if not os.path.isdir(fallback):
            os.makedirs(fallback)
        return fallback


def now_str(fmt="%Y-%m-%d %H:%M:%S"):
    return time.strftime(fmt)


def decode_bytes(data):
    """OpenSSL 输出解码：优先 UTF-8，回退 GBK / latin-1"""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


# ---- 私钥脱敏：任何可能进入日志的文本都要过这一层 ----
_PEM_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S)
_PEM_KEY_OPEN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*", re.S)
_PW_KV = re.compile(r"(?i)\b(pass(?:word|phrase)?|pwd|secret)\b\s*[:=]\s*[^\s,;]+")


def scrub(text):
    """把私钥块与明文密码从文本中抹掉，日志与报告必须经过此函数"""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    text = _PEM_KEY_BLOCK.sub("[私钥内容已脱敏]", text)
    text = _PEM_KEY_OPEN.sub("[私钥内容已脱敏]", text)
    text = _PW_KV.sub(lambda m: "%s:***" % m.group(1), text)
    return text


def safe_file_name(name, fallback="certificate"):
    """把域名等文本转成安全文件名"""
    name = (name or "").strip()
    name = name.replace("*", "wildcard")
    name = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", name)
    name = re.sub(r"\s+", "_", name)
    name = name.strip("._")
    if not name:
        name = fallback
    return name[:80]


def is_ip_address(value):
    value = (value or "").strip()
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def normalize_ip(value):
    """IP 规范化：2001:0db8::1 与 2001:db8::1 视为同一地址"""
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except Exception:
        return (value or "").strip().lower()


def to_ascii_domain(name):
    """中文域名转 punycode；失败则原样返回小写"""
    name = (name or "").strip().rstrip(".")
    if not name:
        return name
    try:
        if all(ord(c) < 128 for c in name):
            return name.lower()
        return name.encode("idna").decode("ascii").lower()
    except Exception:
        return name.lower()


_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$", re.I)


def validate_dns_name(name):
    """校验 DNS 名（含泛域名）。返回 (是否合法, 规范化后的值, 错误信息)"""
    raw = (name or "").strip()
    if not raw:
        return False, "", "空的域名"
    if is_ip_address(raw):
        return True, raw, ""

    wildcard = False
    body = raw
    if raw.startswith("*."):
        wildcard = True
        body = raw[2:]
    elif "*" in raw:
        return False, raw, "通配符只能出现在最左侧且形如 *.example.com"

    ascii_body = to_ascii_domain(body)
    if not ascii_body or len(ascii_body) > 253:
        return False, raw, "域名长度非法"
    labels = ascii_body.split(".")
    if any(not _LABEL_RE.match(lb) for lb in labels):
        return False, raw, "包含非法字符（主机名只允许字母、数字、连字符，不能含下划线）"
    if wildcard and len(labels) < 2:
        return False, raw, "泛域名至少需要两级，如 *.example.com"

    return True, ("*." + ascii_body) if wildcard else ascii_body, ""


def parse_san_text(text):
    """把多行 / 逗号分隔的 SAN 输入解析为 [(类型, 值)]，类型为 DNS / IP"""
    entries = []
    seen = set()
    for token in re.split(r"[\r\n,;，；\s]+", text or ""):
        token = token.strip()
        if not token:
            continue
        if is_ip_address(token):
            value = normalize_ip(token)      # 归一化，2001:0db8::1 与 2001:db8::1 视为同一个
            key = ("IP", value)
            if key not in seen:
                seen.add(key)
                entries.append(("IP", value))
            continue
        ok, value, err = validate_dns_name(token)
        if not ok:
            raise ValidationError("SAN 条目「%s」不合法：%s" % (token, err))
        key = ("DNS", value.lower())
        if key not in seen:
            seen.add(key)
            entries.append(("DNS", value))
    return entries


_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
           "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}


def parse_openssl_date(text):
    """解析 OpenSSL 日期（ISO 8601 或旧式英文格式），返回 naive UTC datetime"""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("空日期")
    if raw.endswith("Z") and len(raw) >= 19 and raw[4] == "-":
        core = raw[:-1].replace("T", " ").strip()
        return datetime.datetime.strptime(core, "%Y-%m-%d %H:%M:%S")
    parts = raw.split()
    if len(parts) >= 4 and parts[0][:3].lower() in _MONTHS:
        month = _MONTHS[parts[0][:3].lower()]
        day = int(parts[1])
        hh, mm, ss = [int(x) for x in parts[2].split(":")]
        year = int(parts[3])
        return datetime.datetime(year, month, day, hh, mm, ss)
    raise ValueError("无法解析日期: %s" % raw)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def random_serial_hex():
    """随机 128 位正整数序列号"""
    value = int(uuid.uuid4().hex, 16) >> 1
    return "0x%032X" % value


def write_text(path, content, encoding="utf-8"):
    with io.open(path, "w", encoding=encoding, newline="\n") as fh:
        fh.write(content)


def read_text(path, encoding="utf-8"):
    with io.open(path, "r", encoding=encoding, errors="replace") as fh:
        return fh.read()


def write_json(path, data):
    """原子写入：先写唯一临时文件并落盘，再用 os.replace 替换，避免中途失败丢数据"""
    tmp = "%s.%s.tmp" % (path, uuid.uuid4().hex[:8])
    try:
        with io.open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, indent=2))
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except Exception:
                pass
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        raise


def read_json(path, default=None):
    try:
        return json.loads(read_text(path))
    except Exception:
        return default


def harden_private_key(path, logger=None):
    """收紧私钥文件权限：仅当前用户可访问。失败不影响证书可用性。"""
    try:
        if os.name == "nt":
            user = _current_windows_user()
            if not user:
                return False
            flags = 0x08000000  # CREATE_NO_WINDOW
            proc = subprocess.Popen(
                ["icacls", path, "/inheritance:r", "/grant:r", "%s:(F)" % user],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags)
            proc.communicate()
            return proc.returncode == 0
        os.chmod(path, 0o600)
        return True
    except Exception as exc:
        if logger:
            logger.warn("收紧私钥权限失败（不影响使用）：%s" % scrub(str(exc)))
        return False


def _current_windows_user():
    try:
        flags = 0x08000000
        proc = subprocess.Popen(["whoami"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, creationflags=flags)
        out, _ = proc.communicate()
        if proc.returncode == 0:
            return decode_bytes(out).strip()
    except Exception:
        pass
    return os.environ.get("USERNAME") or getpass.getuser()


# ============================================================================
# 4. 日志（带私钥脱敏）
# ============================================================================

class SafeLogger(object):
    """写文件 + 推送界面；所有内容先脱敏，绝不记录私钥"""

    LEVELS = ("info", "ok", "warn", "error", "cmd")

    def __init__(self, log_dir=None, ui_queue=None):
        self.ui_queue = ui_queue
        self.log_dir = log_dir or os.path.join(app_data_dir(), "logs")
        self._lock = threading.Lock()
        try:
            if not os.path.isdir(self.log_dir):
                os.makedirs(self.log_dir)
        except Exception:
            self.log_dir = None
        self.log_file = None
        if self.log_dir:
            self.log_file = os.path.join(self.log_dir, "app-%s.log" % time.strftime("%Y%m%d"))

    def _emit(self, level, message):
        message = scrub(message)
        line = "[%s] [%-5s] %s" % (now_str("%H:%M:%S"), level.upper(), message)
        if self.log_file:
            try:
                with self._lock:  # 多个后台任务并发写日志时避免行交错
                    with io.open(self.log_file, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
            except Exception:
                pass
        if self.ui_queue is not None:
            try:
                self.ui_queue.put(("log", level, message))
            except Exception:
                pass

    def info(self, message):
        self._emit("info", message)

    def ok(self, message):
        self._emit("ok", message)

    def warn(self, message):
        self._emit("warn", message)

    def error(self, message):
        self._emit("error", message)

    def cmd(self, message):
        self._emit("cmd", message)


class NullLogger(SafeLogger):
    def __init__(self):
        SafeLogger.__init__(self, log_dir=None, ui_queue=None)
        self.log_file = None
        self.ui_queue = None

    def _emit(self, level, message):
        pass


# ============================================================================
# 5. OpenSSL 自动定位
# ============================================================================
# 目的：不再把 openssl.exe 写死在某个盘符。查找顺序（先到先得，逐个实测 `openssl version`）：
#   手动指定 > 环境变量 > 内置默认路径 > 程序所在目录 > 系统 PATH
#   > 常见安装位置（Program Files / 各盘根目录 / Git / Anaconda / Strawberry / XAMPP …）
#   > 注册表卸载项 > 全盘扫描（仅在需要时启用，带深度与时间上限）

OPENSSL_EXE_NAMES = ("openssl.exe", "openssl") if os.name == "nt" else ("openssl",)

# 全盘扫描时跳过的目录：体积巨大且几乎不可能装 OpenSSL
_SCAN_SKIP_DIRS = frozenset((
    "windows", "$recycle.bin", "system volume information", "node_modules",
    ".git", ".svn", "$windows.~bt", "$windows.~ws", "recovery", "perflogs",
))

_ENV_FILE_KEYS = ("OPENSSL_PATH", "OPENSSL_BIN", "OPENSSL_EXE")
_ENV_DIR_KEYS = ("OPENSSL_HOME", "OPENSSL_ROOT", "OPENSSL_ROOT_DIR", "OPENSSL_DIR")


def _is_openssl_exe(path):
    try:
        return bool(path) and os.path.isfile(path) and \
            os.path.basename(path).lower() in OPENSSL_EXE_NAMES
    except Exception:
        return False


def _iter_drive_roots():
    """所有可用盘符根目录（非 Windows 退化为常见 Unix 目录）"""
    if os.name != "nt":
        for root in ("/", "/usr", "/usr/local", "/opt"):
            if os.path.isdir(root):
                yield root
        return
    import string
    for letter in string.ascii_uppercase:
        root = "%s:\\" % letter
        try:
            if os.path.isdir(root):
                yield root
        except Exception:
            continue


def _paths_under_dir(base):
    """给定一个「可能是安装根目录」的路径，产出其中可能存在的 openssl 可执行文件"""
    if not base:
        return
    try:
        base = os.path.expandvars(os.path.expanduser(str(base).strip().strip('"')))
    except Exception:
        return
    if _is_openssl_exe(base):
        yield base
        return
    if not os.path.isdir(base):
        return
    for name in OPENSSL_EXE_NAMES:
        yield os.path.join(base, name)
        yield os.path.join(base, "bin", name)
        yield os.path.join(base, "Bin", name)
        yield os.path.join(base, "usr", "bin", name)
        yield os.path.join(base, "mingw64", "bin", name)
    # 再往下一层：F:\OpenSSL Library\openssl-4.1\bin\openssl.exe 这类「合集目录 + 版本目录」结构
    children = []
    try:
        with os.scandir(base) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        children.append(entry.path)
                except Exception:
                    continue
    except Exception:
        children = []
    for child in children[:80]:
        for name in OPENSSL_EXE_NAMES:
            yield os.path.join(child, name)
            yield os.path.join(child, "bin", name)


def _env_candidates():
    for key in _ENV_FILE_KEYS + _ENV_DIR_KEYS:
        value = os.environ.get(key)
        if not value:
            continue
        for path in _paths_under_dir(value):
            yield path, "环境变量 %s" % key
    conf = os.environ.get("OPENSSL_CONF")
    if conf:
        try:
            conf_dir = os.path.dirname(os.path.abspath(conf))
        except Exception:
            conf_dir = ""
        for path in _paths_under_dir(conf_dir):
            yield path, "环境变量 OPENSSL_CONF"
        for path in _paths_under_dir(os.path.dirname(conf_dir)):
            yield path, "环境变量 OPENSSL_CONF"


def _program_dir_candidates():
    """程序自己所在目录：绿色版常把 openssl.exe 放在 EXE 旁边或 bin 子目录"""
    dirs = []
    for value in (sys.argv[0], sys.executable):
        try:
            dirs.append(os.path.dirname(os.path.abspath(value)))
        except Exception:
            pass
    meipass = getattr(sys, "_MEIPASS", None)   # PyInstaller 单文件模式的解压目录
    if meipass:
        dirs.append(meipass)
    try:
        dirs.append(os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        pass
    for directory in dirs:
        for path in _paths_under_dir(directory):
            yield path, "程序所在目录"


def _path_env_candidates():
    for entry in (os.environ.get("PATH") or "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry:
            continue
        for name in OPENSSL_EXE_NAMES:
            yield os.path.join(entry, name), "系统 PATH"


def _common_install_candidates():
    """常见安装位置：不动用全盘扫描也能覆盖绝大多数装法"""
    import glob
    bases = []
    for key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
                "LOCALAPPDATA", "APPDATA", "USERPROFILE", "PUBLIC"):
        value = os.environ.get(key)
        if value:
            bases.append(value)
    bases.extend(_iter_drive_roots())

    patterns = (
        "OpenSSL*", "openssl*", "LibreSSL*", "OpenSSL Library", "OpenSSL Library/*",
        "Program Files/OpenSSL*", "Program Files (x86)/OpenSSL*",
        "Program Files/Git", "Program Files (x86)/Git", "Git", "git",
        "Anaconda3/Library", "Miniconda3/Library", "Anaconda/Library",
        "Strawberry", "xampp/apache", "XAMPP/apache",
        "tools/openssl", "tools/OpenSSL", "ssl", "SSL",
    )
    seen = set()
    for base in bases:
        for pattern in patterns:
            try:
                matches = glob.glob(os.path.join(base, pattern))
            except Exception:
                continue
            for item in matches:
                try:
                    key = os.path.normcase(os.path.abspath(item))
                except Exception:
                    key = str(item).lower()
                if key in seen:
                    continue
                seen.add(key)
                for path in _paths_under_dir(item):
                    yield path, "常见安装位置"


def _registry_candidates():
    """从注册表卸载项 / App Paths 里捞 OpenSSL 的安装位置（仅 Windows）"""
    if os.name != "nt":
        return
    try:
        import winreg
    except Exception:
        return

    def _hints_from_value(value):
        text = str(value or "").strip().strip('"')
        if not text:
            return
        # 形如 "C:\Program Files\OpenSSL\uninstall.exe" / "C:\OpenSSL\bin\openssl.exe"
        if _is_openssl_exe(text):
            yield text
            return
        try:
            if os.path.isfile(text):
                text = os.path.dirname(text)
        except Exception:
            pass
        for path in _paths_under_dir(text):
            yield path

    subkeys = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    )
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for sub in subkeys:
            try:
                key = winreg.OpenKey(hive, sub)
            except Exception:
                continue
            try:
                index = 0
                while True:
                    try:
                        name = winreg.EnumKey(key, index)
                    except Exception:
                        break
                    index += 1
                    try:
                        subkey = winreg.OpenKey(key, name)
                    except Exception:
                        continue
                    try:
                        if sub.endswith("App Paths"):
                            if name.lower() not in OPENSSL_EXE_NAMES:
                                continue
                        else:
                            try:
                                display = str(winreg.QueryValueEx(subkey, "DisplayName")[0])
                            except Exception:
                                display = ""
                            if "openssl" not in display.lower():
                                continue
                        for value_name in ("InstallLocation", "UninstallString",
                                           "DisplayIcon", ""):
                            try:
                                value = winreg.QueryValueEx(subkey, value_name)[0]
                            except Exception:
                                continue
                            for path in _hints_from_value(value):
                                yield path, "注册表"
                    finally:
                        try:
                            winreg.CloseKey(subkey)
                        except Exception:
                            pass
            finally:
                try:
                    winreg.CloseKey(key)
                except Exception:
                    pass


def _scan_candidates(max_depth=5, time_budget=25.0):
    """兜底全盘扫描：限深度、限时间，不跟随符号链接"""
    deadline = time.time() + max(float(time_budget), 1.0)
    names = tuple(n.lower() for n in OPENSSL_EXE_NAMES)
    for root in _iter_drive_roots():
        stack = [(root, 0)]
        while stack:
            if time.time() > deadline:
                return
            current, depth = stack.pop()
            try:
                with os.scandir(current) as it:
                    entries = list(it)
            except Exception:
                continue
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if depth + 1 > max_depth:
                            continue
                        if entry.name.lower() in _SCAN_SKIP_DIRS:
                            continue
                        stack.append((entry.path, depth + 1))
                    elif entry.is_file(follow_symlinks=False):
                        if entry.name.lower() in names:
                            yield entry.path
                except Exception:
                    continue


def iter_openssl_candidates(preferred=None, deep=False, time_budget=25.0, max_depth=5):
    """按优先级产出 (路径, 来源说明)。路径未验证是否真的可执行。"""
    seen = set()

    def _emit(pairs):
        for path, source in pairs:
            if not path:
                continue
            try:
                key = os.path.normcase(os.path.abspath(path))
            except Exception:
                key = str(path).lower()
            if key in seen:
                continue
            seen.add(key)
            yield path, source

    groups = []
    if preferred:
        groups.append([(preferred, "手动指定")])
    groups.append([(DEFAULT_OPENSSL_PATH, "内置默认路径")])
    groups.append(_env_candidates())
    groups.append(_program_dir_candidates())
    groups.append(_path_env_candidates())
    groups.append(_common_install_candidates())
    groups.append(_registry_candidates())
    for group in groups:
        for item in _emit(group):
            yield item
    if deep:
        for item in _emit(((p, "全盘扫描") for p in
                           _scan_candidates(max_depth=max_depth, time_budget=time_budget))):
            yield item


def probe_openssl(path, timeout=15):
    """真正执行 `openssl version`，可用则返回版本首行，否则返回 None"""
    if not path or not os.path.isfile(path):
        return None
    kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
              "stdin": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000   # 隐藏控制台窗口
    try:
        proc = subprocess.Popen([path, "version"], **kwargs)
        try:
            out, _err = proc.communicate(timeout=timeout)
        except TypeError:      # 极旧版本 communicate 不支持 timeout
            out, _err = proc.communicate()
        rc = proc.returncode
    except Exception:
        return None
    if rc != 0:
        return None
    text = decode_bytes(out).strip()
    if not text:
        return None
    first = text.splitlines()[0].strip()
    low = first.lower()
    if "openssl" not in low and "libressl" not in low and "boringssl" not in low:
        return None
    return first


def _version_key(version_text):
    """排序键：真 OpenSSL 优先，其次版本号从高到低"""
    text = (version_text or "").lower()
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if match:
        major, minor, patch = (int(match.group(1)), int(match.group(2)),
                               int(match.group(3) or 0))
    else:
        major, minor, patch = 0, 0, 0
    return (1 if "openssl" in text else 0, major, minor, patch)


def find_openssl(preferred=None, deep=False, logger=None, time_budget=25.0,
                 max_probes=80):
    """探测本机所有可用的 OpenSSL。

    返回 [(路径, 版本文本, 来源)]，已按「手动指定优先 → 版本从高到低」排序。
    deep=True 时在常规位置找不到的情况下追加全盘扫描。
    """
    results = []
    probes = 0
    for path, source in iter_openssl_candidates(preferred=preferred, deep=deep,
                                                time_budget=time_budget):
        if probes >= max_probes:
            break
        try:
            if not os.path.isfile(path):
                continue
        except Exception:
            continue
        probes += 1
        version = probe_openssl(path)
        if not version:
            continue
        if logger:
            logger.info("发现 OpenSSL：%s（%s，来源：%s）" % (path, version, source))
        results.append((path, version, source))
        if source == "手动指定":
            return results          # 手动指定的路径可用就不再挑别的
    results.sort(key=lambda item: _version_key(item[1]), reverse=True)
    return results


def resolve_openssl(preferred=None, deep=False, logger=None, time_budget=25.0):
    """挑一个最合适的 OpenSSL。返回 (路径, 版本, 来源)；找不到返回 None"""
    results = find_openssl(preferred=preferred, deep=deep, logger=logger,
                           time_budget=time_budget)
    return results[0] if results else None


# ============================================================================
# 6. OpenSSL 运行器
# ============================================================================

class CmdResult(object):
    __slots__ = ("rc", "out", "err")

    def __init__(self, rc, out, err):
        self.rc = rc
        self.out = out
        self.err = err

    @property
    def ok(self):
        return self.rc == 0

    def error_text(self):
        return scrub((self.err or "").strip() or (self.out or "").strip())


class OpenSSLRunner(object):
    """OpenSSL 命令封装：密码走环境变量，输出脱敏，不打印私钥

    路径不再写死：指定路径不可用时自动在本机查找（环境变量 / 程序目录 / PATH /
    常见安装位置 / 注册表，可选全盘扫描），找到后自动改用并记录来源。
    """

    def __init__(self, openssl_path=None, logger=None, auto_detect=True, deep_scan=False,
                 deep_fallback=False):
        self.logger = logger or NullLogger()
        self.auto_detect = auto_detect
        self.deep_scan = deep_scan
        self.deep_fallback = deep_fallback   # 常规位置找不到时，是否再自动做全盘扫描
        self.source = ""            # 当前路径的来源说明（手动指定 / 自动查找…）
        self._path = ""
        self._explicit = False      # 路径是否由调用方明确给出
        self._verified = False      # 当前路径已实测可用
        self._auto_tried = False    # 已做过一次自动查找，避免重复扫描
        self._version_cache = None
        # 留空即代表「不确定」，交给自动查找；内置默认路径仍在候选列表里
        self.path = (openssl_path or "").strip()

    # ---- 路径（赋值即失效缓存：界面改路径后必须重新实测） ----
    @property
    def path(self):
        return self._path

    @path.setter
    def path(self, value):
        value = (value or "").strip()
        if value != self._path:
            self._verified = False
            self._auto_tried = False
            self._version_cache = None
            self.source = ""
        self._path = value
        self._explicit = bool(value)

    # ---- 基础 ----
    def exists(self):
        return bool(self._path) and os.path.isfile(self._path)

    def autodetect(self, deep=None, time_budget=25.0):
        """在本机查找可用的 OpenSSL，成功则改用并返回 True"""
        if deep is None:
            deep = self.deep_scan
        preferred = self._path or None
        self._auto_tried = True
        self.logger.info("正在本机查找 OpenSSL%s…" % ("（含全盘扫描，可能需要几十秒）" if deep else ""))
        found = resolve_openssl(preferred=preferred, deep=deep, logger=self.logger,
                                time_budget=time_budget)
        if not found:
            return False
        path, version, source = found
        self.adopt(path, version, source)
        if preferred and os.path.normcase(preferred) != os.path.normcase(path):
            self.logger.warn("原路径不可用，已自动改用：%s（来源：%s）" % (path, source))
        else:
            self.logger.ok("已定位 OpenSSL：%s（%s，来源：%s）" % (path, version, source))
        return True

    def adopt(self, path, version="", source=""):
        """直接采用一个已实测可用的路径（界面异步检测回来后用）"""
        self.path = path
        if source:
            self.source = source
        if version:
            self._version_cache = version
            self._verified = True

    def ensure(self):
        if self._verified and self.exists():
            return
        if self.exists() and probe_openssl(self._path):
            self._verified = True
            if not self.source:
                self.source = "手动指定" if self._explicit else "当前路径"
            return
        if self.exists():
            self.logger.warn("路径存在但无法执行：%s" % self._path)
        if self.auto_detect and not self._auto_tried:
            # 第一轮：常规位置（快）；第二轮：全盘扫描（慢，只在允许时做）
            if self.autodetect(deep=self.deep_scan):
                return
            if self.deep_fallback and not self.deep_scan:
                if self.autodetect(deep=True, time_budget=40.0):
                    return
        raise CertManagerError(
            "未找到可用的 OpenSSL。\n"
            "已尝试：手动指定路径、OPENSSL_* 环境变量、程序所在目录、系统 PATH、"
            "常见安装位置（Program Files / 各盘根目录 / Git / Anaconda 等）、注册表%s。\n"
            "请在「设置」页或顶部「自动查找」指定正确的 openssl.exe。" %
            ("、全盘扫描" if (self.deep_scan or self.deep_fallback)
             else "（未做全盘扫描，可点「自动查找」深度搜索）"))

    def version(self, refresh=False):
        if self._version_cache and not refresh:
            return self._version_cache
        self.ensure()
        res = self.run(["version"], log_cmd=False)
        if not res.ok:
            raise CertManagerError("OpenSSL 无法执行：%s" % res.error_text())
        self._version_cache = res.out.strip().splitlines()[0] if res.out.strip() else "未知版本"
        return self._version_cache

    def run(self, args, stdin_data=None, extra_env=None, timeout=300, log_cmd=True):
        """执行 openssl 子命令。密码只通过 extra_env 传入，不写进 argv。"""
        self.ensure()
        cmd = [self.path] + [str(a) for a in args]
        if log_cmd:
            self.logger.cmd("openssl " + " ".join(str(a) for a in args))

        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)

        kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": env,
                  "stdin": subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL}
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000  # 隐藏控制台窗口

        try:
            proc = subprocess.Popen(cmd, **kwargs)
            try:
                out, err = proc.communicate(stdin_data, timeout=timeout)
            except TypeError:  # 兼容旧版本 communicate
                out, err = proc.communicate(stdin_data)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            raise CertManagerError("OpenSSL 命令超时（%d 秒）：%s" % (timeout, args[0] if args else ""))
        except OSError as exc:
            raise CertManagerError("无法启动 OpenSSL：%s" % scrub(str(exc)))

        result = CmdResult(rc, decode_bytes(out), decode_bytes(err))
        if not result.ok:
            self.logger.error("命令失败(exit=%d)：%s" % (rc, result.error_text()[:800]))
        return result

    # ---- 常用封装 ----
    def pubkey_of_cert(self, cert_path, inform="PEM"):
        res = self.run(["x509", "-in", cert_path, "-inform", inform, "-noout", "-pubkey"])
        if not res.ok:
            raise CertManagerError("无法读取证书公钥：%s" % res.error_text())
        return _normalize_pem(res.out)

    def pubkey_of_key(self, key_path, password="", inform="PEM"):
        args = ["pkey", "-in", key_path, "-inform", inform, "-pubout"]
        env = None
        if password:
            args += ["-passin", "env:" + ENV_KEY_PASS]
            env = {ENV_KEY_PASS: password}
        res = self.run(args, extra_env=env)
        if not res.ok:
            raise CertManagerError("无法读取私钥（密码错误或格式不支持）：%s" % res.error_text())
        return _normalize_pem(res.out)


def _normalize_pem(text):
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return "\n".join(lines)


# ============================================================================
# 7. 证书规格与 OpenSSL 配置生成
# ============================================================================

def _cfg_quote(value):
    return '"%s"' % str(value).replace("\\", "\\\\").replace('"', '\\"')


def _clean_subject(label, value):
    """主题字段清洗：拒绝控制字符，避免用户输入破坏 openssl 配置文件结构"""
    text = "" if value is None else str(value)
    if any(ord(ch) < 32 for ch in text):
        raise ValidationError("%s 含有控制字符（如换行或制表符），请检查输入" % label)
    return text.strip()


def _safe_pfx_name(spec):
    """PKCS12 友好名必须是纯 ASCII：OpenSSL 遇到中文会报 invalid utf8string 导致导出失败"""
    name = (spec.pfx_friendly_name or spec.cn or "").strip()
    if name and all(ord(ch) < 128 for ch in name):
        return name
    base = spec.file_base
    if all(ord(ch) < 128 for ch in base):
        return base
    return "certificate"


class CertSpec(object):
    """一次证书生成请求的完整参数"""

    def __init__(self):
        self.cn = ""
        self.sans = []                 # [(类型, 值)]，类型 DNS / IP
        self.country = "CN"
        self.state = ""
        self.city = ""
        self.org = ""
        self.ou = ""
        self.email = ""

        self.algorithm = DEFAULT_ALGORITHM   # RSA / ECC
        self.key_size = DEFAULT_KEY_SIZE
        self.curve = DEFAULT_CURVE
        self.digest = DEFAULT_DIGEST
        self.days = DEFAULT_DAYS
        self.usage = USE_SERVER
        self.mode = MODE_SELF                # self / ca

        self.ca_cert = ""
        self.ca_key = ""
        self.ca_key_password = ""

        self.key_password = ""               # 私钥加密密码（留空则不加密）
        self.pfx_password = ""
        self.pfx_legacy = False              # 兼容旧版 Windows / IIS
        self.pfx_friendly_name = ""

        self.formats = [FMT_PEM, FMT_CRT, FMT_KEY, FMT_PFX, FMT_DER, FMT_CSR]
        self.out_dir = ""
        self.overwrite_policy = POLICY_REFUSE
        self.harden_key = True
        self.note = ""

    # ---- 派生属性 ----
    @property
    def is_ca(self):
        return self.usage == USE_CA

    @property
    def file_base(self):
        base = self.cn or (self.sans[0][1] if self.sans else "certificate")
        return safe_file_name(base)

    def key_desc(self):
        if self.algorithm == "RSA":
            return "RSA %d" % int(self.key_size)
        if self.algorithm == "RSAPSS":
            return "RSA-PSS %d" % int(self.key_size)
        if self.algorithm == "ECC":
            return "ECC %s" % self.curve
        return ALGO_SPECS.get(self.algorithm, (self.algorithm,))[0]

    def sign_digest(self):
        """签发时传给 OpenSSL 的摘要；None 表示算法自带摘要，不传 -<digest>"""
        if self.algorithm == "SM2":
            return "sm3"          # SM2 只能配 SM3，用 sha256 会直接报错
        if ALGO_SPECS.get(self.algorithm, ("", "", False))[2]:
            return None
        return self.digest

    def key_usage_list(self):
        if self.is_ca:
            return ["digitalSignature", "keyCertSign", "cRLSign"]
        items = ["digitalSignature"]
        if self.algorithm == "RSA" and self.usage in (USE_SERVER, USE_BOTH):
            items.append("keyEncipherment")
        return items

    def eku_list(self):
        if self.is_ca:
            return []
        return {
            USE_SERVER: ["serverAuth"],
            USE_CLIENT: ["clientAuth"],
            USE_BOTH: ["serverAuth", "clientAuth"],
            USE_CODESIGN: ["codeSigning"],
        }.get(self.usage, ["serverAuth"])

    # ---- 校验 ----
    def normalize(self):
        self.cn = _clean_subject("通用名称 CN", self.cn)
        self.country = _clean_subject("国家 C", self.country).upper()
        self.state = _clean_subject("省份 ST", self.state)
        self.city = _clean_subject("城市 L", self.city)
        self.org = _clean_subject("组织 O", self.org)
        self.ou = _clean_subject("部门 OU", self.ou)
        self.email = _clean_subject("邮箱", self.email)
        self.digest = (self.digest or DEFAULT_DIGEST).lower()
        self.algorithm = (self.algorithm or DEFAULT_ALGORITHM).upper()

        if self.country and not re.match(r"^[A-Z]{2}$", self.country):
            raise ValidationError("国家代码必须是两位英文字母，如 CN")
        if self.mode not in (MODE_SELF, MODE_CA):
            raise ValidationError("未知的签发方式：%s" % self.mode)

        if self.digest not in DIGESTS:
            raise ValidationError("不支持的摘要算法：%s" % self.digest)
        if self.algorithm not in ALGO_SPECS:
            raise ValidationError("不支持的密钥算法：%s" % self.algorithm)
        if self.algorithm in ("RSA", "RSAPSS"):
            try:
                self.key_size = int(self.key_size)
            except (TypeError, ValueError):
                raise ValidationError("RSA 密钥长度必须是数字")
            if self.key_size not in RSA_SIZES:
                raise ValidationError("RSA 密钥长度仅支持 %s" % " / ".join(str(s) for s in RSA_SIZES))
        elif self.algorithm == "ECC":
            if self.curve not in EC_CURVES:
                raise ValidationError("ECC 曲线仅支持 %s" % " / ".join(EC_CURVES))

        try:
            self.days = int(self.days)
        except (TypeError, ValueError):
            raise ValidationError("有效期必须是整数天数")
        if not 1 <= self.days <= MAX_DAYS:
            raise ValidationError("有效期需在 1 ~ %d 天之间" % MAX_DAYS)

        if self.usage not in [u for _, u in USAGE_LABELS]:
            raise ValidationError("未知的证书用途：%s" % self.usage)

        # CN：为空时用第一个 SAN 顶上
        if not self.cn and self.sans:
            self.cn = self.sans[0][1]
        if not self.cn:
            raise ValidationError("通用名称 (CN) 不能为空")

        if not self.is_ca and not self.sans:
            raise ValidationError("服务器/客户端证书至少需要一个 SAN 域名或 IP")

        # CN 是域名或 IP 时自动补进 SAN（现代客户端只看 SAN）
        if not self.is_ca:
            if is_ip_address(self.cn):
                key = ("IP", self.cn.lower())
                if key not in [(t, v.lower()) for t, v in self.sans]:
                    self.sans.insert(0, ("IP", self.cn))
            else:
                ok, value, _ = validate_dns_name(self.cn)
                if ok:
                    key = ("DNS", value.lower())
                    if key not in [(t, v.lower()) for t, v in self.sans]:
                        self.sans.insert(0, ("DNS", value))

        if self.mode == MODE_CA:
            if self.is_ca:
                raise ValidationError("CA 根证书请使用「自签名」方式生成")
            if not self.ca_cert or not self.ca_key:
                raise ValidationError("使用 CA 签发时必须指定 CA 证书与 CA 私钥")
            if not os.path.isfile(self.ca_cert):
                raise ValidationError("CA 证书不存在：%s" % self.ca_cert)
            if not os.path.isfile(self.ca_key):
                raise ValidationError("CA 私钥不存在：%s" % self.ca_key)

        if FMT_PFX in self.formats and not self.pfx_password:
            self.pfx_password = ""

        if not self.out_dir:
            raise ValidationError("请指定输出目录")
        return self

    def clone(self):
        other = CertSpec()
        other.__dict__.update(self.__dict__)
        other.sans = list(self.sans)
        other.formats = list(self.formats)
        return other


def build_openssl_config(spec):
    """生成 openssl.cnf 内容（含 SAN / keyUsage / EKU / basicConstraints）

    区分两个扩展段：
      v3_req —— 写进 CSR 的扩展（不能含 authorityKeyIdentifier，CSR 没有签发者）
      v3_ext —— 签发证书时使用的扩展
    """
    lines = ["# 由 %s v%s 自动生成 (%s)" % (APP_NAME, APP_VERSION, now_str())]
    digest = spec.sign_digest()
    head = ["[ req ]"]
    if digest:                      # 摘要固定的算法（Ed25519/Ed448/SM2/ML-DSA）不写 default_md
        head.append("default_md = %s" % digest)
    head += ["distinguished_name = dn",
             "prompt = no",
             "req_extensions = v3_req",
             "x509_extensions = v3_ext",
             "string_mask = utf8only",
             "",
             "[ dn ]"]
    lines += head
    for key, value in (("C", spec.country), ("ST", spec.state), ("L", spec.city),
                       ("O", spec.org), ("OU", spec.ou), ("CN", spec.cn),
                       ("emailAddress", spec.email)):
        if value:
            lines.append("%s = %s" % (key, _cfg_quote(value)))

    common = ["basicConstraints = critical,%s" % ("CA:TRUE,pathlen:0" if spec.is_ca else "CA:FALSE")]
    ku = spec.key_usage_list()
    if ku:
        common.append("keyUsage = critical,%s" % ",".join(ku))
    eku = spec.eku_list()
    if eku:
        common.append("extendedKeyUsage = %s" % ",".join(eku))
    if spec.sans:
        common.append("subjectAltName = @alt_names")

    lines += ["", "[ v3_req ]"] + common
    lines += ["", "[ v3_ext ]"] + common + ["subjectKeyIdentifier = hash"]
    if spec.mode == MODE_CA:
        lines.append("authorityKeyIdentifier = keyid,issuer")

    if spec.sans:
        lines += ["", "[ alt_names ]"]
        counters = {}
        for kind, value in spec.sans:
            counters[kind] = counters.get(kind, 0) + 1
            lines.append("%s.%d = %s" % (kind, counters[kind], _cfg_quote(value)))
    return "\n".join(lines) + "\n"


# ============================================================================
# 8. 证书解析（检测引擎的基础）
# ============================================================================

def _parse_ext_sections(text):
    sections = {}
    current = None
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        if raw[:1] not in (" ", "\t"):
            current = raw.split(":")[0].strip()
            sections.setdefault(current, [])
        elif current:
            sections[current].append(raw.strip())
    return sections


def _find_section(sections, keyword):
    for name, values in sections.items():
        if keyword.lower() in name.lower():
            return values
    return []


def _parse_san_values(values):
    dns, ips, others = [], [], []
    for line in values:
        for item in line.split(","):
            item = item.strip()
            if not item:
                continue
            upper = item.upper()
            if upper.startswith("DNS:"):
                dns.append(item[4:].strip())
            elif upper.startswith("IP ADDRESS:"):
                ips.append(item[len("IP Address:"):].strip())
            elif upper.startswith("IP:"):
                ips.append(item[3:].strip())
            else:
                others.append(item)
    return dns, ips, others


def read_cert_info(runner, cert_path, inform="PEM"):
    """读取证书信息，返回结构化字典（不含任何私钥内容）"""
    if not os.path.isfile(cert_path):
        raise CertManagerError("证书文件不存在：%s" % cert_path)

    base = ["x509", "-in", cert_path, "-inform", inform, "-noout"]
    info = {"path": cert_path, "inform": inform}

    # 主题 / 颁发者 / 序列号 / 有效期
    res = runner.run(base + ["-subject", "-issuer", "-serial", "-dates",
                             "-nameopt", "utf8", "-dateopt", "iso_8601"])
    if not res.ok:
        res = runner.run(base + ["-subject", "-issuer", "-serial", "-dates", "-nameopt", "utf8"])
    if not res.ok:
        raise CertManagerError("无法解析证书（格式可能不正确）：%s" % res.error_text())

    for line in res.out.splitlines():
        line = line.strip()
        for prefix, field in (("subject=", "subject"), ("issuer=", "issuer"),
                              ("serial=", "serial"), ("notBefore=", "not_before_raw"),
                              ("notAfter=", "not_after_raw")):
            if line.startswith(prefix):
                info[field] = line[len(prefix):].strip()

    try:
        info["not_before"] = parse_openssl_date(info.get("not_before_raw", ""))
        info["not_after"] = parse_openssl_date(info.get("not_after_raw", ""))
    except Exception:
        info["not_before"] = None
        info["not_after"] = None

    # 指纹
    for alg in ("sha256", "sha1"):
        res = runner.run(base + ["-fingerprint", "-" + alg], log_cmd=False)
        if res.ok and "=" in res.out:
            info["fingerprint_" + alg] = res.out.split("=", 1)[1].strip()

    # 扩展
    res = runner.run(base + ["-ext", "subjectAltName,keyUsage,extendedKeyUsage,basicConstraints"],
                     log_cmd=False)
    sections = _parse_ext_sections(res.out if res.ok else "")
    dns, ips, others = _parse_san_values(_find_section(sections, "Subject Alternative Name"))
    info["san_dns"] = dns
    info["san_ip"] = ips
    info["san_other"] = others
    info["key_usage"] = ", ".join(_find_section(sections, "Key Usage"))
    info["extended_key_usage"] = ", ".join(_find_section(sections, "Extended Key Usage"))
    bc = " ".join(_find_section(sections, "Basic Constraints"))
    info["basic_constraints"] = bc
    info["is_ca"] = "CA:TRUE" in bc.upper().replace(" ", "")

    # 文本细节：签名算法 / 公钥算法 / 长度 / 曲线
    res = runner.run(base + ["-text"], log_cmd=False)
    text = res.out if res.ok else ""
    info["raw_text"] = text
    match = re.search(r"Signature Algorithm:\s*([^\s]+)", text)
    info["signature_algorithm"] = match.group(1) if match else ""
    match = re.search(r"Public Key Algorithm:\s*([^\s]+)", text)
    info["public_key_algorithm"] = match.group(1) if match else ""
    match = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
    info["key_bits"] = int(match.group(1)) if match else None
    match = re.search(r"ASN1 OID:\s*([^\s]+)", text)
    info["curve"] = match.group(1) if match else ""
    match = re.search(r"Version:\s*(\d+)", text)
    info["version"] = match.group(1) if match else ""

    info["self_signed"] = bool(info.get("subject")) and info.get("subject") == info.get("issuer")

    now = utc_now()
    if info.get("not_after"):
        delta = info["not_after"] - now
        info["days_left"] = delta.days
        info["expired"] = delta.total_seconds() < 0
    else:
        info["days_left"] = None
        info["expired"] = None
    if info.get("not_before"):
        info["not_yet_valid"] = info["not_before"] > now
    else:
        info["not_yet_valid"] = None

    return info


def match_hostname(dns_names, ip_names, hostname):
    """按 RFC 6125 简化规则判断证书是否覆盖某个主机名。返回 (是否匹配, 命中的模式)"""
    host = (hostname or "").strip().rstrip(".")
    if not host:
        return False, None

    if is_ip_address(host):
        target = normalize_ip(host)
        for ip in ip_names or []:
            if normalize_ip(ip) == target:
                return True, "IP:%s" % ip
        return False, None

    ascii_host = to_ascii_domain(host)
    for pattern in dns_names or []:
        pattern = (pattern or "").strip().rstrip(".")
        if not pattern:
            continue
        if "*" not in pattern:
            if ascii_host == to_ascii_domain(pattern):
                return True, pattern
            continue
        if not pattern.startswith("*."):
            continue
        suffix = to_ascii_domain(pattern[2:])
        suffix_labels = suffix.split(".")
        if len(suffix_labels) < 2:
            continue
        host_labels = ascii_host.split(".")
        if len(host_labels) == len(suffix_labels) + 1 and ascii_host.endswith("." + suffix):
            return True, pattern
    return False, None


# ============================================================================
# 9. 证书生成引擎
# ============================================================================

class CertGenerator(object):
    def __init__(self, runner, logger=None):
        self.os = runner
        self.log = logger or NullLogger()

    # ---- 目录与防覆盖 ----
    def _prepare_dir(self, spec):
        root = spec.out_dir
        if not os.path.isdir(root):
            try:
                os.makedirs(root)
            except Exception as exc:
                raise CertManagerError("无法创建输出目录 %s：%s" % (root, scrub(str(exc))))

        stamp = time.strftime("%Y%m%d_%H%M%S")
        candidate = os.path.join(root, "%s_%s" % (spec.file_base, stamp))
        if os.path.exists(candidate):
            if spec.overwrite_policy == POLICY_REFUSE:
                raise CertManagerError(
                    "目标目录已存在，为避免覆盖已有证书已中止：\n%s\n"
                    "可改用新的输出目录，或把覆盖策略改为「自动新建目录」。" % candidate)
            index = 2
            while os.path.exists("%s_%d" % (candidate, index)):
                index += 1
            candidate = "%s_%d" % (candidate, index)

        try:
            os.makedirs(candidate)  # 独占创建，绝不复用已有目录
        except OSError as exc:
            raise CertManagerError("无法创建证书目录：%s" % scrub(str(exc)))
        return candidate

    @staticmethod
    def _ensure_absent(paths):
        existing = [p for p in paths if os.path.exists(p)]
        if existing:
            raise CertManagerError("目标文件已存在，为避免覆盖已中止：\n" + "\n".join(existing))

    # ---- 主流程 ----
    def generate(self, spec, progress=None):
        """生成一张证书。任何异常都会清理本次创建的目录，不留半成品。"""
        spec.normalize()
        self.os.ensure()

        # CA 预检放在创建任何文件之前：CA 不合格时不会留下私钥 / CSR / 配置文件
        if spec.mode == MODE_CA:
            self.log.info("预检：校验 CA 证书与 CA 私钥是否可用")
            self._precheck_ca(spec)

        out_dir = self._prepare_dir(spec)
        try:
            return self._run_generation(spec, out_dir, progress)
        except Exception:
            self._cleanup_dir(out_dir)
            raise

    def _cleanup_dir(self, out_dir):
        """失败回滚：目录由本次任务独占创建，里面全是本次产物，可整体删除"""
        try:
            if os.path.isdir(out_dir):
                shutil.rmtree(out_dir, ignore_errors=True)
                self.log.warn("生成失败，已清理本次创建的目录：%s" % out_dir)
        except Exception as exc:
            self.log.warn("清理失败目录 %s 时出错：%s" % (out_dir, scrub(str(exc))))

    def _run_generation(self, spec, out_dir, progress=None):
        def report(stage, percent, message):
            self.log.info("[%d%%] %s：%s" % (percent, stage, message))
            if progress:
                try:
                    progress(stage, percent, message)
                except Exception:
                    pass

        base = spec.file_base
        paths = {
            "key": os.path.join(out_dir, base + ".key"),
            "pem": os.path.join(out_dir, base + ".pem"),
            "fullchain": os.path.join(out_dir, base + "_fullchain.pem"),
            "crt": os.path.join(out_dir, base + ".crt"),
            "der": os.path.join(out_dir, base + ".der"),
            "pfx": os.path.join(out_dir, base + ".pfx"),
            "csr": os.path.join(out_dir, base + ".csr"),
            "cnf": os.path.join(out_dir, base + ".openssl.cnf"),
            "info": os.path.join(out_dir, INFO_FILENAME),
            "guide": os.path.join(out_dir, GUIDE_FILENAME),
        }
        self._ensure_absent(list(paths.values()))

        report("准备", 5, "输出目录 %s" % out_dir)
        write_text(paths["cnf"], build_openssl_config(spec))

        key_env = {ENV_KEY_PASS: spec.key_password} if spec.key_password else None

        # 1) 生成私钥
        report("密钥", 15, "生成 %s 私钥" % spec.key_desc())
        args = ["genpkey"]
        if spec.algorithm in ("RSA", "RSAPSS"):
            args += ["-algorithm", ALGO_SPECS[spec.algorithm][1],
                     "-pkeyopt", "rsa_keygen_bits:%d" % spec.key_size]
        elif spec.algorithm == "ECC":
            args += ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:%s" % spec.curve]
        else:
            args += ["-algorithm", ALGO_SPECS[spec.algorithm][1]]
        if spec.key_password:
            args += ["-aes256", "-pass", "env:" + ENV_KEY_PASS]
        args += ["-out", paths["key"]]
        res = self.os.run(args, extra_env=key_env)
        if not res.ok:
            raise CertManagerError("生成私钥失败：%s" % res.error_text())
        if spec.harden_key:
            if harden_private_key(paths["key"], self.log):
                self.log.info("已收紧私钥文件权限（仅当前用户可访问）")
            else:
                self.log.warn("未能收紧私钥文件权限，请自行确保目录安全")

        # 2) 生成 CSR
        report("请求", 35, "生成证书签名请求 (CSR)")
        digest = spec.sign_digest()
        args = ["req", "-new", "-key", paths["key"]]
        if digest:
            args.append("-" + digest)
        args += ["-utf8", "-config", paths["cnf"], "-out", paths["csr"]]
        if spec.key_password:
            args += ["-passin", "env:" + ENV_KEY_PASS]
        res = self.os.run(args, extra_env=key_env)
        if not res.ok:
            raise CertManagerError("生成 CSR 失败：%s" % res.error_text())

        # 3) 签发证书
        serial = random_serial_hex()
        if spec.mode == MODE_SELF:
            report("签发", 55, "自签名签发证书（有效期 %d 天）" % spec.days)
            args = ["x509", "-req", "-in", paths["csr"], "-signkey", paths["key"],
                    "-days", str(spec.days)]
            if digest:
                args.append("-" + digest)
            args += ["-set_serial", serial,
                     "-extfile", paths["cnf"], "-extensions", "v3_ext",
                     "-out", paths["pem"]]
            if spec.key_password:
                args += ["-passin", "env:" + ENV_KEY_PASS]
            res = self.os.run(args, extra_env=key_env)
        else:
            report("签发", 55, "使用本地 CA 签发证书（有效期 %d 天）" % spec.days)
            ca_env = {ENV_CA_PASS: spec.ca_key_password} if spec.ca_key_password else None
            args = ["x509", "-req", "-in", paths["csr"],
                    "-CA", spec.ca_cert, "-CAkey", spec.ca_key,
                    "-days", str(spec.days)]
            if digest:
                args.append("-" + digest)
            args += ["-set_serial", serial,
                     "-extfile", paths["cnf"], "-extensions", "v3_ext",
                     "-out", paths["pem"]]
            if spec.ca_key_password:
                args += ["-passin", "env:" + ENV_CA_PASS]
            res = self.os.run(args, extra_env=ca_env)
        if not res.ok:
            raise CertManagerError("签发证书失败：%s" % res.error_text())

        # 4) 证书链 / 附加格式
        report("导出", 70, "导出 PEM / CRT / DER / PFX")
        pem_text = read_text(paths["pem"])
        if spec.mode == MODE_CA:
            chain = pem_text.rstrip() + "\n" + read_text(spec.ca_cert).rstrip() + "\n"
        else:
            chain = pem_text
        write_text(paths["fullchain"], chain)

        files = {"key": paths["key"], "pem": paths["pem"], "fullchain": paths["fullchain"]}
        export_errors = []
        if FMT_CRT in spec.formats:
            write_text(paths["crt"], pem_text)
            files["crt"] = paths["crt"]
        if FMT_CSR in spec.formats:
            files["csr"] = paths["csr"]
        else:
            try:
                os.remove(paths["csr"])
            except Exception:
                pass
        if FMT_DER in spec.formats:
            res = self.os.run(["x509", "-in", paths["pem"], "-outform", "DER", "-out", paths["der"]])
            if res.ok:
                files["der"] = paths["der"]
            else:
                self.log.warn("DER 导出失败：%s" % res.error_text())
                export_errors.append("DER 导出失败")
        if FMT_PFX in spec.formats:
            if self._export_pfx(spec, paths, files):
                files["pfx"] = paths["pfx"]
            else:
                export_errors.append("PFX 导出失败")
        if FMT_KEY not in spec.formats:
            # 私钥始终保留：没有私钥的证书无法部署
            self.log.warn("KEY 格式为基础格式，已保留私钥文件")

        # 5) 自动校验
        report("校验", 85, "校验证书与私钥是否匹配、SAN 是否完整")
        info = read_cert_info(self.os, paths["pem"])
        checks = []

        try:
            cert_pub = self.os.pubkey_of_cert(paths["pem"])
            key_pub = self.os.pubkey_of_key(paths["key"], spec.key_password)
            key_match = bool(cert_pub) and cert_pub == key_pub
        except CertManagerError as exc:
            key_match = False
            self.log.error("密钥匹配校验失败：%s" % exc)
        checks.append({"name": "证书与私钥匹配", "ok": key_match,
                       "detail": "公钥一致" if key_match else "公钥不一致，证书与私钥不是一对"})

        if spec.mode == MODE_SELF:
            res = self.os.run(["verify", "-CAfile", paths["pem"], paths["pem"]], log_cmd=False)
        else:
            res = self.os.run(["verify", "-CAfile", spec.ca_cert, paths["pem"]], log_cmd=False)
        chain_ok = res.ok
        checks.append({"name": "证书链验证", "ok": chain_ok,
                       "detail": "通过" if chain_ok else res.error_text()[:200]})

        missing = []
        actual_ips = set(normalize_ip(x) for x in info.get("san_ip", []))
        actual_dns = set(x.lower() for x in info.get("san_dns", []))
        for kind, value in spec.sans:
            if kind == "IP":
                # OpenSSL 会把 IPv6 规范化后写入证书，必须归一化后再比对，否则误报缺失
                if normalize_ip(value) not in actual_ips:
                    missing.append(value)
            else:
                if value.lower() not in actual_dns:
                    missing.append(value)
        checks.append({"name": "SAN 完整性", "ok": not missing,
                       "detail": "全部 %d 个 SAN 已写入" % len(spec.sans) if not missing
                       else "缺失：%s" % ", ".join(missing)})

        days_ok = False
        if info.get("not_before") and info.get("not_after"):
            span = (info["not_after"] - info["not_before"]).days
            days_ok = abs(span - spec.days) <= 1
            detail = "实际 %d 天（设定 %d 天）" % (span, spec.days)
        else:
            detail = "无法解析有效期"
        checks.append({"name": "有效期", "ok": days_ok, "detail": detail})

        # 密钥强度：按实际证书的公钥算法与长度判断，而不是照抄请求参数
        alg = (info.get("public_key_algorithm") or "").lower()
        bits = info.get("key_bits")
        curve = (info.get("curve") or "").lower()
        if alg in ("ed25519", "ed448"):
            strength_ok = True
            strength_detail = "%s（算法自带安全强度，约 %s 位）" % (
                info.get("public_key_algorithm"), "128" if alg == "ed25519" else "224")
        elif "ml-dsa" in alg or "mldsa" in alg or "slh-dsa" in alg:
            strength_ok = True
            strength_detail = "后量子签名 %s" % info.get("public_key_algorithm")
        elif "rsa" in alg:
            strength_ok = bool(bits) and bits >= 2048
            strength_detail = "RSA %s bit%s" % (bits or "未知", "" if strength_ok else "（低于 2048，不建议）")
        elif "ec" in alg:
            strength_ok = curve in ("prime256v1", "secp384r1", "secp521r1",
                                    "p-256", "p-384", "p-521", "sm2")
            strength_detail = "ECC %s" % (info.get("curve") or "未知曲线")
        else:
            strength_ok = False
            strength_detail = "未知公钥算法：%s" % (info.get("public_key_algorithm") or "无")
        checks.append({"name": "密钥强度", "ok": strength_ok, "detail": strength_detail})

        # 用户勾选的格式必须真正导出成功，否则不能报告"生成成功"
        for name in export_errors:
            checks.append({"name": name, "ok": False, "detail": "所选格式未成功导出，请查看日志"})

        # 6) 落盘：证书信息 + 宝塔部署说明（均不含私钥内容）
        record = {
            "id": uuid.uuid4().hex,
            "created_at": now_str(),
            "cn": spec.cn,
            "sans": ["%s:%s" % (k, v) for k, v in spec.sans],
            "mode": spec.mode,
            "usage": spec.usage,
            "algorithm": spec.algorithm,
            "key_desc": spec.key_desc(),
            "digest": spec.digest,
            "days": spec.days,
            "out_dir": out_dir,
            "files": files,
            "subject": info.get("subject", ""),
            "issuer": info.get("issuer", ""),
            "serial": info.get("serial", ""),
            "not_before": info.get("not_before_raw", ""),
            "not_after": info.get("not_after_raw", ""),
            "fingerprint_sha256": info.get("fingerprint_sha256", ""),
            "fingerprint_sha1": info.get("fingerprint_sha1", ""),
            "key_match": key_match,
            "chain_ok": chain_ok,
            "checks": checks,
            "note": spec.note,
        }
        write_json(paths["info"], record)
        write_text(paths["guide"], build_baota_guide(record), encoding="utf-8-sig")
        files["info"] = paths["info"]
        files["guide"] = paths["guide"]

        ok = all(c["ok"] for c in checks)
        if ok:
            report("完成", 100, "证书已生成并通过全部校验：%s" % out_dir)
            self.log.ok("证书生成成功：%s" % out_dir)
        else:
            failed = "、".join(c["name"] for c in checks if not c["ok"])
            self.log.error("证书已生成但校验未通过：%s" % failed)

        return {"ok": ok, "out_dir": out_dir, "files": files, "info": info,
                "checks": checks, "key_match": key_match, "record": record,
                "error": None if ok else "校验未通过：%s" % failed}

    def _precheck_ca(self, spec):
        """签发前预检 CA：可解析、是 CA、未过期、与私钥匹配。提前失败，避免产出废证书。"""
        fmt = detect_cert_format(spec.ca_cert)
        if fmt == "PFX":
            raise CertManagerError("CA 证书请使用 PEM / CRT / DER 格式，不要用 PFX")
        try:
            ca_info = read_cert_info(self.os, spec.ca_cert, "DER" if fmt == "DER" else "PEM")
        except CertManagerError as exc:
            raise CertManagerError("CA 证书无法解析：%s" % exc)
        if not ca_info.get("is_ca"):
            raise CertManagerError("所选证书不是 CA（缺少 CA:TRUE），不能用它签发下级证书")
        if ca_info.get("expired"):
            raise CertManagerError("CA 证书已过期，无法继续签发")
        if ca_info.get("not_yet_valid"):
            raise CertManagerError("CA 证书尚未生效，无法签发")
        usage = ca_info.get("key_usage") or ""
        if usage and "Certificate Sign" not in usage and "keyCertSign" not in usage:
            raise CertManagerError(
                "CA 证书的密钥用途不含「签发证书」(keyCertSign)，不能用于签发下级证书")
        ca_not_after = ca_info.get("not_after")
        if ca_not_after:
            leaf_end = utc_now() + datetime.timedelta(days=int(spec.days))
            if leaf_end > ca_not_after:
                remain = max((ca_not_after - utc_now()).days, 0)
                raise CertManagerError(
                    "签发有效期 %d 天会超过 CA 的到期时间（CA 剩余 %d 天）。\n"
                    "请把有效期改短，或换一张有效期更长的 CA。" % (spec.days, remain))
        try:
            cert_pub = self.os.pubkey_of_cert(spec.ca_cert, "DER" if fmt == "DER" else "PEM")
            key_pub = self.os.pubkey_of_key(spec.ca_key, spec.ca_key_password)
        except CertManagerError as exc:
            raise CertManagerError("无法读取 CA 私钥（密码错误或格式不支持）：%s" % exc)
        if not cert_pub or cert_pub != key_pub:
            raise CertManagerError("CA 证书与 CA 私钥不匹配，无法签发")

    def _export_pfx(self, spec, paths, files):
        friendly = _safe_pfx_name(spec)
        args = ["pkcs12", "-export", "-inkey", paths["key"], "-in", paths["pem"],
                "-out", paths["pfx"], "-passout", "env:" + ENV_PFX_PASS]
        env = {ENV_PFX_PASS: spec.pfx_password or ""}
        if spec.key_password:
            args += ["-passin", "env:" + ENV_KEY_PASS]
            env[ENV_KEY_PASS] = spec.key_password
        if spec.mode == MODE_CA and os.path.isfile(spec.ca_cert):
            args += ["-certfile", spec.ca_cert]
        if friendly:
            args += ["-name", friendly]
        if spec.pfx_legacy:
            args += ["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"]
        res = self.os.run(args, extra_env=env)
        if not res.ok:
            self.log.warn("PFX 导出失败：%s" % res.error_text())
            return False
        if spec.harden_key and os.path.isfile(paths["pfx"]):
            # PFX 内含私钥，权限收紧标准与 .key 一致
            if harden_private_key(paths["pfx"], self.log):
                self.log.info("已收紧 PFX 文件权限（含私钥，仅当前用户可访问）")
        if not spec.pfx_password:
            self.log.warn("PFX 未设置密码，安全性较低，建议在正式环境设置密码")
        return True


# ============================================================================
# 10. 证书检测引擎
# ============================================================================

def detect_cert_format(path):
    """判断证书文件格式：PEM / DER / PFX"""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except Exception as exc:
        raise CertManagerError("无法读取文件：%s" % scrub(str(exc)))
    if b"-----BEGIN" in head:
        return "PEM"
    ext = os.path.splitext(path)[1].lower()
    if ext in (".pfx", ".p12"):
        return "PFX"
    if head[:1] == b"\x30":
        return "DER"
    return "PEM"


class CertInspector(object):
    """证书检测：有效期 / 域名匹配 / 指纹 / 密钥匹配"""

    def __init__(self, runner, logger=None):
        self.os = runner
        self.log = logger or NullLogger()

    def inspect(self, cert_path, key_path=None, key_password="", pfx_password="",
                domains=None, want_text=False):
        domains = [d.strip() for d in (domains or []) if d.strip()]
        fmt = detect_cert_format(cert_path)
        tmp_dir = None
        try:
            if fmt == "PFX":
                tmp_dir = _make_private_temp_dir()
                cert_file, embedded_key = self._extract_pfx(cert_path, pfx_password, tmp_dir)
                info = read_cert_info(self.os, cert_file, "PEM")
                info["path"] = cert_path
                info["inform"] = "PFX"
                info["pfx_key_available"] = embedded_key is not None
            else:
                info = read_cert_info(self.os, cert_path, fmt)
                embedded_key = None

            info["format"] = fmt
            info["domains"] = []
            for domain in domains:
                matched, pattern = match_hostname(info.get("san_dns", []), info.get("san_ip", []), domain)
                if not matched and not info.get("san_dns") and not info.get("san_ip"):
                    # 无 SAN 的老证书退回比对 CN
                    cn = _extract_cn(info.get("subject", ""))
                    if cn:
                        matched, pattern = match_hostname([cn], [], domain)
                info["domains"].append({"domain": domain, "matched": matched, "pattern": pattern})

            # 密钥匹配
            info["key_match"] = None
            info["key_detail"] = "未提供私钥，未做匹配校验"
            if key_path:
                if not os.path.isfile(key_path):
                    info["key_match"] = False
                    info["key_detail"] = "私钥文件不存在：%s" % key_path
                elif fmt == "PFX":
                    # PFX 不能直接当 PEM 证书读，必须用已提取出来的临时证书文件比对
                    info["key_match"] = self._compare_pem(cert_file, key_path, key_password)
                    info["key_detail"] = "证书与私钥匹配" if info["key_match"] else "证书与私钥不匹配"
                else:
                    info["key_match"] = self._compare(cert_path, fmt, key_path, key_password)
                    info["key_detail"] = "证书与私钥匹配" if info["key_match"] else "证书与私钥不匹配"
            elif embedded_key:
                info["key_match"] = self._compare_pem(cert_file, embedded_key)
                info["key_detail"] = "PFX 内私钥与证书匹配" if info["key_match"] else "PFX 内私钥与证书不匹配"

            info["checks"] = self._build_checks(info)
            info["report"] = format_report(info)
            if not want_text:
                info.pop("raw_text", None)
            return info
        finally:
            if tmp_dir:
                for name in ("key.pem", "cert.pem"):
                    candidate = os.path.join(tmp_dir, name)
                    if os.path.isfile(candidate):
                        _shred_file(candidate)   # 先覆盖再删除
                shutil.rmtree(tmp_dir, ignore_errors=True)

    # ---- 内部 ----
    def _compare(self, cert_path, fmt, key_path, key_password):
        try:
            cert_pub = self.os.pubkey_of_cert(cert_path, "DER" if fmt == "DER" else "PEM")
            key_pub = self.os.pubkey_of_key(key_path, key_password)
            return bool(cert_pub) and cert_pub == key_pub
        except CertManagerError as exc:
            self.log.error("密钥匹配检测失败：%s" % exc)
            return False

    def _compare_pem(self, cert_file, key_file, key_password=""):
        try:
            cert_pub = self.os.pubkey_of_cert(cert_file, "PEM")
            key_pub = self.os.pubkey_of_key(key_file, key_password)
            return bool(cert_pub) and cert_pub == key_pub
        except CertManagerError as exc:
            self.log.error("密钥匹配检测失败：%s" % exc)
            return False

    def _extract_pfx(self, pfx_path, password, tmp_dir):
        """把 PFX 拆成临时证书与私钥文件（仅用于检测，结束即删除，绝不写日志）"""
        cert_file = os.path.join(tmp_dir, "cert.pem")
        key_file = os.path.join(tmp_dir, "key.pem")
        env = {ENV_TMP_PASS: password or ""}

        res = self.os.run(["pkcs12", "-in", pfx_path, "-nokeys", "-clcerts",
                           "-passin", "env:" + ENV_TMP_PASS, "-out", cert_file],
                          extra_env=env, log_cmd=False)
        if not res.ok:
            res = self.os.run(["pkcs12", "-in", pfx_path, "-nokeys",
                               "-passin", "env:" + ENV_TMP_PASS, "-out", cert_file],
                              extra_env=env, log_cmd=False)
        if not res.ok:
            raise CertManagerError("无法读取 PFX（密码错误或文件损坏）：%s" % res.error_text())

        embedded_key = None
        for flag in ("-noenc", "-nodes"):
            res = self.os.run(["pkcs12", "-in", pfx_path, "-nocerts", flag,
                               "-passin", "env:" + ENV_TMP_PASS, "-out", key_file],
                              extra_env=env, log_cmd=False)
            if res.ok and os.path.isfile(key_file) and os.path.getsize(key_file) > 0:
                embedded_key = key_file
                break
        return cert_file, embedded_key

    def _build_checks(self, info):
        checks = []
        expired = info.get("expired")
        days_left = info.get("days_left")
        if expired is None:
            checks.append({"name": "有效期", "ok": False, "detail": "无法解析有效期"})
        elif expired:
            checks.append({"name": "有效期", "ok": False, "detail": "证书已过期"})
        elif days_left is not None and days_left <= 30:
            checks.append({"name": "有效期", "ok": False,
                           "detail": "即将过期，剩余 %d 天" % days_left})
        else:
            checks.append({"name": "有效期", "ok": True, "detail": "剩余 %d 天" % (days_left or 0)})

        if info.get("not_yet_valid"):
            checks.append({"name": "生效时间", "ok": False, "detail": "证书尚未生效"})

        domains = info.get("domains") or []
        if domains:
            bad = [d["domain"] for d in domains if not d["matched"]]
            checks.append({"name": "域名匹配", "ok": not bad,
                           "detail": "全部匹配" if not bad else "不匹配：%s" % "、".join(bad)})

        if info.get("key_match") is not None:
            checks.append({"name": "密钥匹配", "ok": bool(info["key_match"]),
                           "detail": info.get("key_detail", "")})

        if info.get("self_signed"):
            checks.append({"name": "信任状态", "ok": True,
                           "detail": "自签名：证书结构与自身签名有效，但客户端不会自动信任，"
                                     "需手动导入到受信任根"})
        return checks


def _make_private_temp_dir():
    """临时目录：Windows 下用 icacls 收紧为仅当前用户，避免明文私钥被其他账户读取"""
    import tempfile
    path = tempfile.mkdtemp(prefix="sslcmp_")
    try:
        if os.name != "nt":
            os.chmod(path, 0o700)
        else:
            user = _current_windows_user()
            if user:
                proc = subprocess.Popen(
                    ["icacls", path, "/inheritance:r", "/grant:r", "%s:(OI)(CI)F" % user],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=0x08000000)
                proc.communicate()
    except Exception:
        pass
    return path


def _shred_file(path):
    """删除前用 0 覆盖一次，降低明文私钥残留风险（Windows 的删除不等于安全擦除）"""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(b"\x00" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        pass


def _extract_cn(subject):
    match = re.search(r"CN\s*=\s*([^,/]+)", subject or "")
    return match.group(1).strip() if match else ""


def format_report(info):
    """把检测结果渲染成可读文本（不含私钥内容）"""
    lines = []
    add = lines.append
    add("=" * 62)
    add(" 证书检测报告")
    add("=" * 62)
    add("文件      : %s" % info.get("path", ""))
    add("格式      : %s" % info.get("format", ""))
    add("主题      : %s" % info.get("subject", ""))
    add("颁发者    : %s" % info.get("issuer", ""))
    add("序列号    : %s" % info.get("serial", ""))
    add("版本      : X.509 v%s" % info.get("version", "?"))
    add("签名算法  : %s" % info.get("signature_algorithm", ""))
    add("公钥算法  : %s%s" % (info.get("public_key_algorithm", ""),
                              " (%s bit)" % info["key_bits"] if info.get("key_bits") else ""))
    if info.get("curve"):
        add("椭圆曲线  : %s" % info["curve"])
    add("自签名    : %s" % ("是" if info.get("self_signed") else "否"))
    add("CA 证书   : %s" % ("是" if info.get("is_ca") else "否"))
    add("密钥用途  : %s" % (info.get("key_usage") or "未声明"))
    add("增强用途  : %s" % (info.get("extended_key_usage") or "未声明"))

    add("")
    add("-" * 62)
    add(" 有效期")
    add("-" * 62)
    add("生效时间  : %s" % info.get("not_before_raw", "未知"))
    add("到期时间  : %s" % info.get("not_after_raw", "未知"))
    if info.get("days_left") is not None:
        if info.get("expired"):
            add("状态      : 已过期 %d 天" % abs(info["days_left"]))
        else:
            add("状态      : 有效，剩余 %d 天" % info["days_left"])

    add("")
    add("-" * 62)
    add(" 指纹")
    add("-" * 62)
    add("SHA-256   : %s" % info.get("fingerprint_sha256", "未知"))
    add("SHA-1     : %s" % info.get("fingerprint_sha1", "未知"))

    add("")
    add("-" * 62)
    add(" SAN（主题备用名称）")
    add("-" * 62)
    dns = info.get("san_dns") or []
    ips = info.get("san_ip") or []
    if not dns and not ips:
        add("（证书未包含 SAN，仅能通过 CN 匹配，主流浏览器会拒绝）")
    for name in dns:
        add("DNS       : %s" % name)
    for ip in ips:
        add("IP        : %s" % ip)
    for other in info.get("san_other") or []:
        add("其他      : %s" % other)

    if info.get("domains"):
        add("")
        add("-" * 62)
        add(" 域名匹配")
        add("-" * 62)
        for item in info["domains"]:
            mark = "匹配" if item["matched"] else "不匹配"
            suffix = "（命中 %s）" % item["pattern"] if item["matched"] and item["pattern"] else ""
            add("%-8s: %s %s" % (mark, item["domain"], suffix))

    add("")
    add("-" * 62)
    add(" 密钥匹配")
    add("-" * 62)
    add("结果      : %s" % info.get("key_detail", "未检测"))

    add("")
    add("-" * 62)
    add(" 结论")
    add("-" * 62)
    for check in info.get("checks") or []:
        add("[%s] %s：%s" % ("通过" if check["ok"] else "注意", check["name"], check["detail"]))
    add("=" * 62)
    return "\n".join(lines)


# ============================================================================
# 11. 历史记录
# ============================================================================

class HistoryStore(object):
    def __init__(self, path=None):
        self.path = path or os.path.join(app_data_dir(), "history.json")

    def load(self):
        data = read_json(self.path, default=[])
        return data if isinstance(data, list) else []

    def save(self, records):
        write_json(self.path, records)

    def add(self, record):
        records = self.load()
        records.insert(0, record)
        self.save(records)
        return record

    def remove(self, record_id):
        records = [r for r in self.load() if r.get("id") != record_id]
        self.save(records)

    def clear(self):
        self.save([])

    def export_csv(self, target):
        import csv
        rows = self.load()
        with io.open(target, "w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["生成时间", "CN", "SAN", "类型", "算法", "摘要", "有效期(天)",
                             "到期时间", "SHA-256 指纹", "密钥匹配", "输出目录"])
            for r in rows:
                writer.writerow([
                    r.get("created_at", ""), r.get("cn", ""), " | ".join(r.get("sans", [])),
                    "CA签发" if r.get("mode") == MODE_CA else "自签名",
                    r.get("key_desc", ""), r.get("digest", ""), r.get("days", ""),
                    r.get("not_after", ""), r.get("fingerprint_sha256", ""),
                    "是" if r.get("key_match") else "否", r.get("out_dir", ""),
                ])


# ============================================================================
# 12. 宝塔部署说明
# ============================================================================

def build_baota_guide(record):
    files = record.get("files", {})
    sans = record.get("sans", [])
    lines = []
    add = lines.append
    add("=" * 62)
    add(" 宝塔面板 SSL 证书部署说明")
    add("=" * 62)
    add("生成工具  : %s v%s" % (APP_NAME, APP_VERSION))
    add("生成时间  : %s" % record.get("created_at", ""))
    add("证书类型  : %s" % ("本地 CA 签发" if record.get("mode") == MODE_CA else "自签名"))
    add("通用名称  : %s" % record.get("cn", ""))
    add("SAN 域名  : %s" % ("、".join(sans) if sans else "无"))
    add("密钥算法  : %s / %s" % (record.get("key_desc", ""), record.get("digest", "")))
    add("有效期    : %s ~ %s（%s 天）" % (record.get("not_before", ""), record.get("not_after", ""),
                                        record.get("days", "")))
    add("SHA-256   : %s" % record.get("fingerprint_sha256", ""))
    add("")
    add("-" * 62)
    add(" 文件清单")
    add("-" * 62)
    add("私钥 KEY        : %s" % files.get("key", "（未生成）"))
    add("证书 PEM        : %s" % files.get("pem", "（未生成）"))
    add("证书链 fullchain: %s" % files.get("fullchain", "（未生成）"))
    add("证书 CRT        : %s" % files.get("crt", "（未生成）"))
    add("PFX 证书包      : %s" % files.get("pfx", "（未生成）"))
    add("DER 二进制      : %s" % files.get("der", "（未生成）"))
    add("CSR 请求        : %s" % files.get("csr", "（未生成）"))
    add("")
    add("-" * 62)
    add(" 一、宝塔面板部署步骤")
    add("-" * 62)
    add("1. 登录宝塔面板 → 左侧「网站」→ 找到对应站点 → 点击「设置」")
    add("2. 切换到「SSL」选项卡 → 选择「其他证书」（部分版本叫「自定义证书」）")
    add("3. 用记事本打开【证书 PEM】文件，全选复制，粘贴到「证书」输入框")
    add("   · CA 签发的证书请改用 fullchain.pem（已包含中间证书）")
    add("4. 用记事本打开【私钥 KEY】文件，全选复制，粘贴到「私钥」输入框")
    add("5. 点击「保存」，宝塔会自动重载 Nginx / Apache 配置")
    add("6. 需要全站强制 HTTPS 时，再打开「强制 HTTPS」开关")
    add("")
    add("注意：私钥文件请通过安全渠道传到服务器，不要放进公开网盘或代码仓库。")
    add("")
    add("-" * 62)
    add(" 二、Nginx 手动配置参考")
    add("-" * 62)
    dns_names = [s.split(":", 1)[1] for s in sans if str(s).upper().startswith("DNS:")]
    server_name = " ".join(dns_names) if dns_names else record.get("cn", "example.com")
    key_name = os.path.basename(files.get("key", "") or "") or ("%s.key" % safe_file_name(record.get("cn", "")))
    full_name = (os.path.basename(files.get("fullchain", "") or "")
                 or ("%s_fullchain.pem" % safe_file_name(record.get("cn", ""))))
    add("server {")
    add("    listen 443 ssl;")
    add("    server_name %s;" % server_name)
    add("")
    add("    # 下面两行是宝塔默认存放证书的目录示例，请以宝塔实际生成的路径为准")
    add("    ssl_certificate     /www/server/panel/vhost/cert/%s/%s;" % (
        safe_file_name(record.get("cn", "")), full_name))
    add("    ssl_certificate_key /www/server/panel/vhost/cert/%s/%s;" % (
        safe_file_name(record.get("cn", "")), key_name))
    add("    ssl_protocols       TLSv1.2 TLSv1.3;")
    add("    ssl_ciphers         HIGH:!aNULL:!MD5;")
    add("}")
    add("")
    add("-" * 62)
    add(" 三、Windows IIS / 远程桌面")
    add("-" * 62)
    add("双击 PFX 文件导入「本地计算机 → 个人」证书存储，")
    add("密码为生成时设置的 PFX 密码（未设置则留空）。")
    add("")
    add("-" * 62)
    add(" 四、重要提示")
    add("-" * 62)
    if record.get("mode") != MODE_CA:
        add("* 本证书为自签名证书，浏览器会提示「不受信任」，属正常现象。")
        add("  内网/测试环境可在客户端手动导入该证书到「受信任的根证书颁发机构」。")
        add("  公网站点请改用 CA 签发模式或申请正式证书。")
    else:
        add("* 本证书由本地 CA 签发，客户端需先导入 CA 根证书才会受信任。")
    add("* 证书到期前请重新生成并替换，建议提前 30 天处理。")
    add("* 私钥一旦泄露，请立即重新生成证书并作废旧证书。")
    add("")
    add("-" * 62)
    add(" 五、TLS 密钥协商（可选，与证书算法无关）")
    add("-" * 62)
    add("证书里的密钥算法，和 TLS 握手用的密钥交换组是两件事，互不依赖。")
    add("例：证书用 ECC P-256，握手用后量子混合组 X25519MLKEM768，完全可以。")
    add("")
    add("如果服务器 OpenSSL 较新（3.5 及以上），可在 Nginx 配置里启用混合组：")
    add("")
    add("    ssl_ecdh_curve X25519MLKEM768:X25519:P-256;")
    add("")
    add("OpenSSL 4.x 提供的混合组：X25519MLKEM768、X448MLKEM1024、")
    add("SecP256r1MLKEM768、SecP384r1MLKEM1024、curveSM2MLKEM768。")
    add("")
    add("启用前务必确认服务器与客户端都支持，可这样验证：")
    add("    openssl s_client -connect 你的域名:443 -groups X25519MLKEM768 -brief")
    add("")
    add("注意：混合组会让握手数据变大，老客户端可能握手失败；")
    add("不确定就保持默认配置，不要改。")
    add("=" * 62)
    return "\n".join(lines) + "\n"


# ============================================================================
# 13. 批量生成
# ============================================================================

def parse_batch_lines(text):
    """解析批量域名文本。返回 [(行号, CN, [SAN...])]

    每行一张证书：第一个是 CN，其余是附加 SAN，用逗号/空格/分号分隔。
    支持 # 注释与空行。
    """
    jobs = []
    for index, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"[,;，；\s]+", line) if p.strip()]
        if not parts:
            continue
        jobs.append((index, parts[0], parts))
    return jobs


class BatchRunner(object):
    def __init__(self, generator, logger=None, history=None):
        self.generator = generator
        self.log = logger or NullLogger()
        self.history = history

    def run(self, jobs, template, root_dir, auto_www=False, progress=None, cancel=None,
            on_result=None):
        results = []
        total = max(len(jobs), 1)

        def emit(row):
            results.append(row)
            if on_result:
                try:
                    on_result(row)   # 每完成一张立即通知界面，不必等整批结束
                except Exception:
                    pass

        for position, (line_no, cn, names) in enumerate(jobs, 1):
            if cancel is not None and cancel.is_set():
                self.log.warn("已收到停止指令，剩余 %d 项未处理" % (len(jobs) - position + 1))
                break

            spec = template.clone()
            spec.cn = cn
            entries = []
            seen = set()
            invalid = None
            for name in names:
                if is_ip_address(name):
                    kind, value = "IP", normalize_ip(name)
                else:
                    ok, value, err = validate_dns_name(name)
                    if not ok:
                        invalid = "第 %d 行「%s」不合法：%s" % (line_no, name, err)
                        break
                    kind = "DNS"
                key = (kind, value.lower())
                if key in seen:      # 同一张证书内重复的 SAN 直接去重
                    continue
                seen.add(key)
                entries.append((kind, value))
            if invalid:
                self.log.error(invalid)
                emit({"line": line_no, "cn": cn, "ok": False, "error": invalid})
                continue

            if auto_www and not is_ip_address(cn) and not cn.startswith("*.") and "." in cn:
                ok, value, _ = validate_dns_name("www." + cn)
                if ok and ("DNS", value.lower()) not in [(k, v.lower()) for k, v in entries]:
                    entries.append(("DNS", value))

            spec.sans = entries
            spec.out_dir = root_dir

            def sub_progress(stage, percent, message, _p=position):
                if progress:
                    overall = int(((_p - 1) + percent / 100.0) / total * 100)
                    progress("批量", overall, "[%d/%d] %s：%s" % (_p, len(jobs), stage, message))

            try:
                result = self.generator.generate(spec, progress=sub_progress)
                if self.history and result.get("record"):
                    self.history.add(result["record"])
                emit({"line": line_no, "cn": cn, "ok": result["ok"],
                      "out_dir": result["out_dir"], "record": result["record"],
                      "error": result.get("error")})
                if not result["ok"]:
                    self.log.error("「%s」生成完成但校验未通过" % cn)
            except CertManagerError as exc:
                message = scrub(str(exc))
                emit({"line": line_no, "cn": cn, "ok": False, "error": message})
                self.log.error("「%s」生成失败：%s" % (cn, message))
            except Exception as exc:  # 兜底，避免单条失败中断整批
                message = scrub("%s: %s" % (type(exc).__name__, exc))
                emit({"line": line_no, "cn": cn, "ok": False, "error": message})
                self.log.error("「%s」出现未预期错误：%s" % (cn, message))
        return results


# ============================================================================
# 14. 应用配置
# ============================================================================

class AppConfig(object):
    DEFAULTS = {
        "openssl_path": DEFAULT_OPENSSL_PATH,
        "output_dir": "",
        "algorithm": DEFAULT_ALGORITHM,
        "key_size": DEFAULT_KEY_SIZE,
        "curve": DEFAULT_CURVE,
        "digest": DEFAULT_DIGEST,
        "days": DEFAULT_DAYS,
        "harden_key": True,
        "pfx_legacy": False,
        "overwrite_policy": POLICY_REFUSE,
    }

    def __init__(self, path=None):
        self.path = path or os.path.join(app_data_dir(), "config.json")
        self.data = dict(self.DEFAULTS)
        stored = read_json(self.path, default={})
        if isinstance(stored, dict):
            self.data.update(stored)
        if not self.data.get("output_dir"):
            self.data["output_dir"] = os.path.join(
                os.path.dirname(os.path.abspath(sys.argv[0])), "output")

    def get(self, key, default=None):
        return self.data.get(key, self.DEFAULTS.get(key, default))

    def set(self, key, value):
        self.data[key] = value

    def save(self):
        write_json(self.path, self.data)


# ============================================================================
# 15. 无界面自检（--selftest）
# ============================================================================

def _self_test(openssl_path=None):
    """全链路自检：生成 / 校验 / 检测 / 批量 / 防覆盖 / 脱敏"""
    import tempfile

    passed, failed = [], []

    def check(name, condition, detail=""):
        if condition:
            passed.append(name)
            print("  [通过] %s%s" % (name, ("  — " + detail) if detail else ""))
        else:
            failed.append(name)
            print("  [失败] %s%s" % (name, ("  — " + detail) if detail else ""))
        return condition

    print("=" * 62)
    print(" %s v%s 自检" % (APP_NAME, APP_VERSION))
    print("=" * 62)

    runner = OpenSSLRunner(openssl_path, deep_fallback=True)   # 自检在后台线程，可放心做全盘扫描
    try:
        print("\n[1] OpenSSL 环境")
        version = runner.version()
        check("OpenSSL 可执行", True, version)
    except CertManagerError as exc:
        print("  [失败] OpenSSL 不可用：%s" % exc)
        print("\n自检中止：请先在「设置」页指定正确的 openssl.exe 路径。")
        return 1

    workdir = tempfile.mkdtemp(prefix="sslcmp_selftest_")
    logger = SafeLogger(log_dir=os.path.join(workdir, "logs"))
    generator = CertGenerator(runner, logger)
    inspector = CertInspector(runner, logger)

    try:
        # ---- 2. 默认参数自签名（RSA 2048 + SHA-256 + 365 天 + SAN + 泛域名 + IP） ----
        print("\n[2] 默认参数自签名证书")
        spec = CertSpec()
        spec.cn = "example.com"
        spec.sans = parse_san_text("example.com, www.example.com, *.example.com, 192.168.1.10")
        spec.org = "自检测试公司"
        spec.out_dir = os.path.join(workdir, "single")
        spec.pfx_password = "SelfTest#123"
        result = generator.generate(spec)
        info = result["info"]
        check("生成成功", result["ok"], result.get("error") or "")
        check("默认 RSA 2048", info.get("key_bits") == 2048, "实际 %s bit" % info.get("key_bits"))
        check("默认 SHA-256", "sha256" in (info.get("signature_algorithm") or "").lower(),
              info.get("signature_algorithm", ""))
        check("默认 365 天", info.get("days_left") in (364, 365), "剩余 %s 天" % info.get("days_left"))
        check("证书与私钥自动匹配", result["key_match"] is True)
        check("SAN 全部写入", all(c["ok"] for c in result["checks"] if c["name"] == "SAN 完整性"))
        check("中文主题正确编码", "自检测试公司" in info.get("subject", ""), info.get("subject", ""))
        for key in ("key", "pem", "fullchain", "crt", "der", "pfx", "csr"):
            check("输出 %s" % key.upper(), os.path.isfile(result["files"].get(key, "")))

        # ---- 3. 检测引擎 ----
        print("\n[3] 证书检测")
        domains = ["example.com", "www.example.com", "a.example.com",
                   "a.b.example.com", "example.org", "192.168.1.10", "192.168.1.11"]
        det = inspector.inspect(result["files"]["pem"], result["files"]["key"],
                                key_password="", domains=domains)
        by_domain = {d["domain"]: d["matched"] for d in det["domains"]}
        check("域名匹配 example.com", by_domain["example.com"])
        check("域名匹配 www.example.com", by_domain["www.example.com"])
        check("泛域名匹配 a.example.com", by_domain["a.example.com"])
        check("泛域名不匹配多级 a.b.example.com", not by_domain["a.b.example.com"])
        check("泛域名不匹配裸域 example.org", not by_domain["example.org"])
        check("IP 匹配 192.168.1.10", by_domain["192.168.1.10"])
        check("IP 不匹配 192.168.1.11", not by_domain["192.168.1.11"])
        check("指纹可读取", bool(det.get("fingerprint_sha256")), det.get("fingerprint_sha256", "")[:32])
        check("检测报告生成", "证书检测报告" in det.get("report", ""))
        check("私钥未出现在报告中", "PRIVATE KEY" not in det.get("report", ""))

        # ---- 4. 密钥不匹配应被识别 ----
        print("\n[4] 密钥匹配校验")
        other = CertSpec()
        other.cn = "other.example.com"
        other.sans = parse_san_text("other.example.com")
        other.out_dir = os.path.join(workdir, "other")
        other_result = generator.generate(other)
        mismatch = inspector.inspect(result["files"]["pem"], other_result["files"]["key"])
        check("错误私钥被判定为不匹配", mismatch["key_match"] is False, mismatch["key_detail"])

        # ---- 5. PFX 检测 ----
        print("\n[5] PFX 检测")
        pfx = inspector.inspect(result["files"]["pfx"], pfx_password="SelfTest#123")
        check("PFX 可解析", pfx.get("subject", "") != "")
        check("PFX 内私钥与证书匹配", pfx.get("key_match") is True, pfx.get("key_detail", ""))
        pfx_key = inspector.inspect(result["files"]["pfx"], result["files"]["key"],
                                    pfx_password="SelfTest#123")
        check("PFX 配合外部私钥也能正确匹配", pfx_key.get("key_match") is True,
              pfx_key.get("key_detail", ""))

        # ---- 5b. 中文 CN 与 IPv6 ----
        print("\n[5b] 中文 CN 与 IPv6 规范化")
        cn_spec = CertSpec()
        cn_spec.cn = "中文证书测试"
        cn_spec.sans = parse_san_text("cn-test.example.com")
        cn_spec.out_dir = os.path.join(workdir, "cnname")
        cn_result = generator.generate(cn_spec)
        check("中文 CN 也能成功导出 PFX",
              cn_result["ok"] and os.path.isfile(cn_result["files"].get("pfx", "")),
              cn_result.get("error") or "")
        ok_v6, _ = match_hostname([], ["2001:db8::1"],
                                  "2001:0db8:0000:0000:0000:0000:0000:0001")
        check("IPv6 等价写法视为同一地址", ok_v6)

        # ---- 6. ECC ----
        print("\n[6] ECC 密钥算法")
        ecc = CertSpec()
        ecc.cn = "ecc.example.com"
        ecc.sans = parse_san_text("ecc.example.com, *.ecc.example.com")
        ecc.algorithm = "ECC"
        ecc.curve = "P-256"
        ecc.out_dir = os.path.join(workdir, "ecc")
        ecc_result = generator.generate(ecc)
        ecc_info = ecc_result["info"]
        check("ECC 生成成功", ecc_result["ok"], ecc_result.get("error") or "")
        check("ECC 公钥算法正确", "ec" in (ecc_info.get("public_key_algorithm") or "").lower(),
              ecc_info.get("public_key_algorithm", ""))
        check("ECC 证书与私钥匹配", ecc_result["key_match"] is True)

        # ---- 6b. 其他签名算法 ----
        print("\n[6b] RSA-PSS / Ed25519 / SM2 / ML-DSA")
        for algo, label in (("RSAPSS", "RSA-PSS"), ("ED25519", "Ed25519"),
                            ("SM2", "SM2"), ("MLDSA44", "ML-DSA-44")):
            alt = CertSpec()
            alt.cn = "%s.example.com" % algo.lower()
            alt.sans = parse_san_text("%s.example.com" % algo.lower())
            alt.algorithm = algo
            alt.out_dir = os.path.join(workdir, algo.lower())
            try:
                alt_result = generator.generate(alt)
                check("%s 生成成功" % label, alt_result["ok"], alt_result.get("error") or "")
                check("%s 证书与私钥匹配" % label, alt_result["key_match"] is True)
                check("%s 导出 PFX" % label, os.path.isfile(alt_result["files"].get("pfx", "")))
            except CertManagerError as exc:
                check("%s 生成成功" % label, False, scrub(str(exc))[:160])

        # ---- 7. 本地 CA 签发 ----
        print("\n[7] 本地 CA 签发")
        ca_spec = CertSpec()
        ca_spec.cn = "自检本地根 CA"
        ca_spec.usage = USE_CA
        ca_spec.days = 3650
        ca_spec.out_dir = os.path.join(workdir, "ca")
        ca_result = generator.generate(ca_spec)
        check("CA 根证书生成", ca_result["ok"], ca_result.get("error") or "")
        check("CA 标记正确", ca_result["info"].get("is_ca") is True)

        leaf = CertSpec()
        leaf.cn = "ca-signed.example.com"
        leaf.sans = parse_san_text("ca-signed.example.com, *.ca-signed.example.com")
        leaf.mode = MODE_CA
        leaf.ca_cert = ca_result["files"]["pem"]
        leaf.ca_key = ca_result["files"]["key"]
        leaf.out_dir = os.path.join(workdir, "leaf")
        leaf_result = generator.generate(leaf)
        check("CA 签发服务器证书", leaf_result["ok"], leaf_result.get("error") or "")
        check("CA 签发链验证通过", leaf_result["record"].get("chain_ok") is True)
        chain_text = read_text(leaf_result["files"]["fullchain"])
        check("fullchain 含服务器证书与 CA",
              chain_text.count("-----BEGIN CERTIFICATE-----") == 2)

        # ---- 7b. CA 签发预检 ----
        print("\n[7b] CA 签发预检")
        bad_ca = leaf.clone()
        bad_ca.ca_cert = result["files"]["pem"]     # 服务器证书，不是 CA
        bad_ca.ca_key = result["files"]["key"]
        bad_ca.out_dir = os.path.join(workdir, "badca")
        rejected = False
        try:
            generator.generate(bad_ca)
        except CertManagerError as exc:
            rejected = "不是 CA" in str(exc)
        check("拒绝用非 CA 证书签发", rejected)

        bad_key = leaf.clone()
        bad_key.ca_cert = ca_result["files"]["pem"]
        bad_key.ca_key = result["files"]["key"]     # 与 CA 证书不匹配的私钥
        bad_key.out_dir = os.path.join(workdir, "badcakey")
        rejected = False
        try:
            generator.generate(bad_key)
        except CertManagerError as exc:
            rejected = "不匹配" in str(exc)
        check("拒绝 CA 证书与私钥不匹配的组合", rejected)

        # ---- 8. 绝不覆盖已有证书 ----
        print("\n[8] 防覆盖保护")
        conflict_root = os.path.join(workdir, "conflict")
        os.makedirs(conflict_root)
        for delta in (0, 1):  # 覆盖跨秒边界，保证冲突目录一定存在
            stamp = (datetime.datetime.now() + datetime.timedelta(seconds=delta)
                     ).strftime("%Y%m%d_%H%M%S")
            os.makedirs(os.path.join(conflict_root, "%s_%s" % (spec.file_base, stamp)))
        conflict_dirs = [os.path.join(conflict_root, d) for d in os.listdir(conflict_root)]

        blocked = False
        attempt = spec.clone()
        attempt.out_dir = conflict_root
        try:
            generator.generate(attempt)
        except CertManagerError as exc:
            blocked = "已存在" in str(exc)
        check("同名目录已存在时拒绝生成", blocked)
        check("已存在目录未被写入任何文件",
              all(os.path.isdir(d) and not os.listdir(d) for d in conflict_dirs))

        blocked_file = False
        try:
            CertGenerator._ensure_absent([result["files"]["pem"]])
        except CertManagerError:
            blocked_file = True
        check("目标文件已存在时拒绝写入", blocked_file)

        renamed = spec.clone()
        renamed.out_dir = conflict_root
        renamed.overwrite_policy = POLICY_NEWDIR
        renamed_result = generator.generate(renamed)
        check("自动新建目录策略可用",
              renamed_result["ok"] and renamed_result["out_dir"] not in conflict_dirs)

        # ---- 8b. IPv6 / 域名规则 / 曲线摘要 / CA 有效期 / 失败清理 ----
        print("\n[8b] IPv6、域名规则、曲线摘要、CA 有效期与失败清理")
        v6 = CertSpec()
        v6.cn = "v6.example.com"
        v6.sans = parse_san_text("v6.example.com, 2001:0db8:0000:0000:0000:0000:0000:0001")
        v6.out_dir = os.path.join(workdir, "v6")
        v6_result = generator.generate(v6)
        check("IPv6 长写法也能通过 SAN 校验", v6_result["ok"], v6_result.get("error") or "")

        ok_us, _, _ = validate_dns_name("foo_bar.example.com")
        check("拒绝含下划线的主机名", not ok_us)

        p384 = CertSpec()
        p384.cn = "p384.example.com"
        p384.sans = parse_san_text("p384.example.com")
        p384.algorithm = "ECC"
        p384.curve = "P-384"
        p384.digest = "sha384"
        p384.out_dir = os.path.join(workdir, "p384")
        p384_result = generator.generate(p384)
        sig = (p384_result["info"].get("signature_algorithm") or "").lower()
        check("P-384 配 SHA-384 签发成功", p384_result["ok"] and "sha384" in sig,
              p384_result["info"].get("signature_algorithm", ""))

        short_ca = CertSpec()
        short_ca.cn = "短期 CA"
        short_ca.usage = USE_CA
        short_ca.days = 30
        short_ca.out_dir = os.path.join(workdir, "shortca")
        short_ca_result = generator.generate(short_ca)
        long_leaf = leaf.clone()
        long_leaf.ca_cert = short_ca_result["files"]["pem"]
        long_leaf.ca_key = short_ca_result["files"]["key"]
        long_leaf.days = 3650
        long_leaf.out_dir = os.path.join(workdir, "longleaf")
        rejected = False
        try:
            generator.generate(long_leaf)
        except CertManagerError as exc:
            rejected = "超过 CA 的到期时间" in str(exc)
        check("拒绝有效期超过 CA 的签发", rejected)
        check("预检失败时不留下任何文件",
              not os.path.isdir(long_leaf.out_dir) or not os.listdir(long_leaf.out_dir))

        cleanup_root = os.path.join(workdir, "cleanup")
        os.makedirs(cleanup_root)
        probe = CertSpec()
        probe.cn = "cleanup.example.com"
        probe.sans = parse_san_text("cleanup.example.com")
        probe.out_dir = cleanup_root
        created = generator._prepare_dir(probe)
        write_text(os.path.join(created, "x.key"), "dummy")
        generator._cleanup_dir(created)
        check("失败清理会删除本次创建的目录", not os.path.exists(created))

        # ---- 9. 批量生成 ----
        print("\n[9] 批量生成")
        batch_root = os.path.join(workdir, "batch")
        jobs = parse_batch_lines("""
            # 批量测试
            batch1.example.com
            batch2.example.com, www.batch2.example.com, *.batch2.example.com
            10.20.30.40
        """)
        template = CertSpec()
        template.pfx_password = "Batch#123"
        batch = BatchRunner(generator, logger)
        rows = batch.run(jobs, template, batch_root, auto_www=True)
        check("批量解析出 3 条任务", len(jobs) == 3, "实际 %d 条" % len(jobs))
        check("批量全部成功", all(r["ok"] for r in rows), "成功 %d / %d" % (
            sum(1 for r in rows if r["ok"]), len(rows)))
        dirs = set(r.get("out_dir") for r in rows if r.get("out_dir"))
        check("每个证书独立目录", len(dirs) == 3, "%d 个目录" % len(dirs))
        check("自动追加 www 生效", any("www.batch1.example.com" in " ".join(r["record"]["sans"])
                                     for r in rows if r.get("record")))

        # ---- 10. 校验与脱敏 ----
        print("\n[10] 输入校验与日志脱敏")
        for bad in ("*.*.example.com", "exa mple.com", "*.com", ""):
            ok, _, _ = validate_dns_name(bad)
            check("拒绝非法域名「%s」" % (bad or "空"), not ok)
        ok, value, _ = validate_dns_name("*.Example.COM")
        check("泛域名规范化", ok and value == "*.example.com", value)
        check("私钥块被脱敏", "PRIVATE KEY" not in scrub(
            "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"))
        check("密码被脱敏", "hunter2" not in scrub("password=hunter2"))
        key_text = read_text(result["files"]["key"])
        check("日志文件不含私钥", "PRIVATE KEY" not in read_text(logger.log_file)
              if logger.log_file and os.path.isfile(logger.log_file) else True)
        check("历史记录不含私钥", "PRIVATE KEY" not in json.dumps(result["record"], ensure_ascii=False))
        check("部署说明不含私钥", "PRIVATE KEY" not in read_text(result["files"]["guide"]))
        check("私钥文件内容正常", key_text.startswith("-----BEGIN"))

        # ---- 11. 历史记录 ----
        print("\n[11] 历史记录")
        history = HistoryStore(os.path.join(workdir, "history.json"))
        history.add(result["record"])
        history.add(leaf_result["record"])
        check("历史写入与读取", len(history.load()) == 2)
        csv_path = os.path.join(workdir, "history.csv")
        history.export_csv(csv_path)
        check("历史导出 CSV", os.path.isfile(csv_path) and os.path.getsize(csv_path) > 0)

    except Exception as exc:  # 自检本身出错
        import traceback
        print("\n[异常] 自检中断：%s" % exc)
        traceback.print_exc()
        failed.append("自检中断")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    print("\n" + "=" * 62)
    print(" 通过 %d 项，失败 %d 项" % (len(passed), len(failed)))
    if failed:
        print(" 失败项：%s" % "、".join(failed))
    print("=" * 62)
    return 0 if not failed else 1


# ============================================================================
# 16. 图形界面
# ============================================================================

ALGO_CHOICES = [
    ("RSA 2048（默认·兼容性最好）", "RSA", 2048, None,
     "兼容性最好：所有浏览器、服务器、老设备都支持；密钥较大、握手略慢"),
    ("RSA 3072（更高经典安全强度）", "RSA", 3072, None,
     "经典安全强度更高，兼容性仍然良好；握手开销比 2048 大"),
    ("RSA 4096（传统最高强度）", "RSA", 4096, None,
     "传统最高强度；老设备与嵌入式可能握手变慢，常规网站不必用"),
    ("RSA-PSS 2048（高级兼容选项）", "RSAPSS", 2048, None,
     "RSA 的现代填充方式，签名更安全；老客户端与老服务器可能不支持"),
    ("ECC P-256（现代网站首选）", "ECC", None, "P-256",
     "现代网站首选：密钥小、握手快，主流浏览器与宝塔/Nginx 均支持"),
    ("ECC P-384（高安全强度）", "ECC", None, "P-384",
     "安全强度更高（约 192 位）；兼容性略低于 P-256"),
    ("ECC P-521（特殊高安全需求）", "ECC", None, "P-521",
     "安全强度最高但曲线较大，客户端支持较少，仅特殊需求使用"),
    ("Ed25519（现代签名）", "ED25519", None, None,
     "现代签名算法：密钥小、签名快；老浏览器、老 Windows、老 OpenSSL 不支持"),
    ("Ed448（高安全签名）", "ED448", None, None,
     "Ed25519 的高安全版本；客户端支持比 Ed25519 更少"),
    ("SM2（国密）", "SM2", None, None,
     "国密算法，仅适用于国密合规环境；普通浏览器不支持，摘要固定为 SM3"),
    ("ML-DSA-44（后量子·实验）", "MLDSA44", None, None,
     "后量子签名（实验）：OpenSSL 4.x 可签发，但浏览器/宝塔/Nginx 基本不支持"),
    ("ML-DSA-65（后量子·实验）", "MLDSA65", None, None,
     "后量子签名（实验）：安全强度更高，客户端支持几乎为零，仅用于测试"),
    ("ML-DSA-87（后量子·实验）", "MLDSA87", None, None,
     "后量子签名（实验）：最高等级，密钥与签名体积大，仅用于测试"),
]

# 内部算法名 -> (显示名, 传给 OpenSSL 的算法名, 摘要是否固定)
ALGO_SPECS = {
    "RSA": ("RSA", "RSA", False),
    "RSAPSS": ("RSA-PSS", "RSA-PSS", False),
    "ECC": ("ECC", "EC", False),
    "ED25519": ("Ed25519", "ED25519", True),
    "ED448": ("Ed448", "ED448", True),
    "SM2": ("SM2", "SM2", True),
    "MLDSA44": ("ML-DSA-44", "ML-DSA-44", True),
    "MLDSA65": ("ML-DSA-65", "ML-DSA-65", True),
    "MLDSA87": ("ML-DSA-87", "ML-DSA-87", True),
}


def _algo_description(label):
    for item in ALGO_CHOICES:
        if item[0] == label:
            return item[4]
    return ""


def _algo_by_label(label):
    """由下拉框标签取 (算法, 密钥长度, 曲线)"""
    for item in ALGO_CHOICES:
        if item[0] == label:
            return item[1], item[2], item[3]
    return ALGO_CHOICES[0][1], ALGO_CHOICES[0][2], ALGO_CHOICES[0][3]
DIGEST_CHOICES = [("SHA-256（默认）", "sha256"), ("SHA-384", "sha384"), ("SHA-512", "sha512")]

# ECC 曲线 -> 推荐的摘要：让签名强度与曲线强度匹配（P-384 配 SHA-256 会浪费曲线强度）
CURVE_DIGEST = {"P-256": "sha256", "P-384": "sha384", "P-521": "sha512"}
DIGEST_DISPLAY = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
POLICY_CHOICES = [("拒绝生成（推荐）", POLICY_REFUSE), ("自动新建目录", POLICY_NEWDIR)]


def _choice_value(choices, label, index=1):
    for item in choices:
        if item[0] == label:
            return item[index]
    return choices[0][index]


def _choice_label(choices, value, index=1):
    for item in choices:
        if item[index] == value:
            return item[0]
    return choices[0][0]


_TkBase = tk.Tk if TK_AVAILABLE else object


class SSLCertManagerApp(_TkBase):
    """Tkinter 主界面：生成 / 批量 / 检测 / 历史 / 宝塔部署 / 设置"""

    def __init__(self, config=None):
        if not TK_AVAILABLE:
            raise CertManagerError("当前 Python 未安装 Tkinter，无法启动图形界面。\n"
                                   "请安装带 tkinter 的 Python，或使用 --selftest 命令行自检。")
        _TkBase.__init__(self)

        self.cfg = config or AppConfig()
        self.q = _queue.Queue()
        self.logger = SafeLogger(ui_queue=self.q)
        self.runner = OpenSSLRunner(self.cfg.get("openssl_path"), self.logger)
        self.generator = CertGenerator(self.runner, self.logger)
        self.inspector = CertInspector(self.runner, self.logger)
        self.history = HistoryStore()
        self.cancel = threading.Event()
        self._busy = False
        self._records = []

        self.title("%s v%s" % (APP_NAME, APP_VERSION))
        self.geometry("1260x900")
        self.minsize(1024, 640)
        self._setup_icon()
        self._setup_style()
        self._build_menu()
        self._build_header()
        self._build_statusbar()   # 先占位底部，保证任何窗口尺寸下都可见
        self._build_tabs()
        self._build_log_panel()
        self._load_history()
        self.after(120, self._drain)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._refresh_openssl_status()

    # ------------------------------------------------------------------ 外观
    def _setup_icon(self):
        """窗口图标：打包后直接用 EXE 内嵌的图标；源码运行时取同目录的 opensll.ico"""
        candidates = []
        if getattr(sys, "frozen", False):
            candidates.append(sys.executable)     # PyInstaller --icon 已把图标嵌进 EXE
        base = os.path.dirname(os.path.abspath(sys.argv[0]))
        candidates.append(os.path.join(base, "opensll.ico"))
        candidates.append(os.path.join(base, "ico.ico"))
        for path in candidates:
            try:
                if path and os.path.isfile(path):
                    self.iconbitmap(path)
                    return True
            except Exception:
                continue
        return False

    def _setup_style(self):
        try:
            import tkinter.font as tkfont
            for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont",
                         "TkIconFont", "TkTooltipFont"):
                try:
                    tkfont.nametofont(name).configure(family="Microsoft YaHei UI", size=9)
                except Exception:
                    continue
            try:
                tkfont.nametofont("TkFixedFont").configure(family="Consolas", size=9)
            except Exception:
                pass
        except Exception:
            pass
        style = ttk.Style(self)
        for theme in ("vista", "winnative", "clam"):
            try:
                style.theme_use(theme)
                break
            except Exception:
                continue
        try:
            style.configure("Treeview", rowheight=24)
            style.configure("TNotebook.Tab", padding=(12, 5))
            style.configure("Req.TLabel", font=("Microsoft YaHei UI", 9, "bold"))
            style.configure("Hint.TLabel", foreground="#777777",
                            font=("Microsoft YaHei UI", 8))
        except Exception:
            pass

    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="打开输出目录", command=self._open_output_dir)
        file_menu.add_command(label="打开日志目录", command=self._open_log_dir)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self._on_close)
        menubar.add_cascade(label="文件", menu=file_menu)

        tool_menu = tk.Menu(menubar, tearoff=0)
        tool_menu.add_command(label="检测 OpenSSL", command=self._check_openssl)
        tool_menu.add_command(label="运行自检", command=self._run_selftest)
        menubar.add_cascade(label="工具", menu=tool_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="填写说明", command=self._show_field_help)
        help_menu.add_command(label="使用说明", command=self._show_help)
        help_menu.add_command(label="关于", command=self._show_about)
        menubar.add_cascade(label="帮助", menu=help_menu)
        self.configure(menu=menubar)

    def _build_header(self):
        frame = ttk.Frame(self, padding=(10, 8, 10, 4))
        frame.pack(fill="x")
        ttk.Label(frame, text="OpenSSL：").pack(side="left")
        self.var_openssl = tk.StringVar(value=self.cfg.get("openssl_path"))
        entry = ttk.Entry(frame, textvariable=self.var_openssl, width=62)
        entry.pack(side="left", padx=(0, 6))
        ttk.Button(frame, text="浏览...", command=self._browse_openssl).pack(side="left")
        ttk.Button(frame, text="检测", command=self._check_openssl).pack(side="left", padx=6)
        ttk.Button(frame, text="自动查找", command=self._auto_find_openssl).pack(side="left")
        self.lbl_openssl = ttk.Label(frame, text="未检测", foreground="#a05000")
        self.lbl_openssl.pack(side="left", padx=6)

    def _build_tabs(self):
        # 上下可拖拽分栏：保证「标签页」与「运行日志」始终同时可见
        self.panes = ttk.PanedWindow(self, orient="vertical")
        self.panes.pack(fill="both", expand=True, padx=10, pady=4)
        self.nb = ttk.Notebook(self.panes)
        self.panes.add(self.nb, weight=4)
        self._build_generate_tab()
        self._build_batch_tab()
        self._build_inspect_tab()
        self._build_history_tab()
        self._build_deploy_tab()
        self._build_settings_tab()

    def _build_log_panel(self):
        frame = ttk.LabelFrame(self.panes, text="运行日志（私钥内容永不记录）", padding=6)
        self.panes.add(frame, weight=1)
        self.txt_log = scrolledtext.ScrolledText(frame, height=5, wrap="none")
        self.txt_log.pack(fill="both", expand=True)
        for tag, color in (("info", "#1f1f1f"), ("ok", "#0a7d32"), ("warn", "#a05000"),
                           ("error", "#c02020"), ("cmd", "#666666")):
            self.txt_log.tag_configure(tag, foreground=color)
        self.txt_log.configure(state="disabled")

        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=(4, 0))
        self.progress = ttk.Progressbar(bar, mode="determinate", maximum=100)
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 8))
        ttk.Button(bar, text="清空日志", command=self._clear_log).pack(side="right")

    def _build_statusbar(self):
        self.var_status = tk.StringVar(value="就绪")
        bar = ttk.Frame(self, padding=(10, 2, 10, 6))
        bar.pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self.var_status).pack(side="left")
        ttk.Label(bar, text="本地运行 · 无需联网 · 私钥不出本机",
                  foreground="#666666").pack(side="right")

    # ------------------------------------------------------------- 通用控件
    def _add_tab(self, title):
        frame = ttk.Frame(self.nb, padding=10)
        self.nb.add(frame, text=title)
        return frame

    @staticmethod
    def _field(parent, row, label, widget, required=False, hint=None, column=1, **kwargs):
        """放置「标签 + 控件」，可带必填标记与灰色提示行。返回下一个可用行号。"""
        text = label + (" *" if required else "")
        style = "Req.TLabel" if required else "TLabel"
        ttk.Label(parent, text=text, style=style).grid(
            row=row, column=0, sticky="w", pady=3, padx=(0, 8))
        widget.grid(row=row, column=column, sticky="we", pady=3, **kwargs)
        row += 1
        if hint:
            ttk.Label(parent, text=hint, style="Hint.TLabel").grid(
                row=row, column=0, columnspan=3, sticky="w", pady=(0, 4))
            row += 1
        return row

    @staticmethod
    def _path_row(parent, row, label, var, command, required=False, hint=None):
        """放置「标签 + 路径输入框 + 浏览按钮」。返回下一个可用行号。"""
        text = label + (" *" if required else "")
        style = "Req.TLabel" if required else "TLabel"
        ttk.Label(parent, text=text, style=style).grid(
            row=row, column=0, sticky="w", pady=3, padx=(0, 8))
        ttk.Entry(parent, textvariable=var, width=46).grid(row=row, column=1, sticky="we", pady=3)
        ttk.Button(parent, text="浏览...", command=command).grid(row=row, column=2, padx=(6, 0))
        row += 1
        if hint:
            ttk.Label(parent, text=hint, style="Hint.TLabel").grid(
                row=row, column=0, columnspan=3, sticky="w", pady=(0, 4))
            row += 1
        return row

    def _set_text(self, widget, content):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", content)
        widget.configure(state="disabled")

    def _append_log(self, level, message):
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", "[%s] %s\n" % (now_str("%H:%M:%S"), scrub(message)), level)
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def _clear_log(self):
        self._set_text(self.txt_log, "")

    def _set_status(self, text):
        self.var_status.set(text)

    def _set_busy(self, busy, status=None):
        self._busy = busy
        if status:
            self._set_status(status)
        for attr in ("btn_generate", "btn_batch", "btn_inspect", "btn_selftest"):
            widget = getattr(self, attr, None)
            if widget is not None:
                try:
                    widget.configure(state="disabled" if busy else "normal")
                except Exception:
                    pass

    # ------------------------------------------------------------- 线程调度
    def _run_bg(self, func, on_done=None, status="处理中..."):
        if self._busy:
            messagebox.showinfo("请稍候", "当前有任务正在执行，请等待其完成。")
            return

        def target():
            try:
                result = func()
                self.q.put(("done", on_done, result, None))
            except CertManagerError as exc:
                self.q.put(("done", on_done, None, exc))
            except Exception as exc:  # noqa
                import traceback
                self.logger.error("未预期错误：%s" % scrub(str(exc)))
                self.logger.error(scrub(traceback.format_exc())[:1500])
                self.q.put(("done", on_done, None, exc))

        self._set_busy(True, status)
        threading.Thread(target=target, daemon=True).start()

    def _drain(self):
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._append_log(item[1], item[2])
                elif kind == "progress":
                    self.progress.configure(value=item[1])
                    self._set_status(item[2])
                elif kind == "batch_row":
                    self._add_batch_row(item[1])
                elif kind == "done":
                    _, callback, result, error = item
                    self._set_busy(False, "就绪")
                    self.progress.configure(value=0)
                    if callback:
                        try:
                            callback(result, error)
                        except Exception as exc:  # 回调出错不能中断消息循环
                            import traceback
                            self.logger.error("界面回调出错：%s" % scrub(str(exc)))
                            self.logger.error(scrub(traceback.format_exc())[:1200])
        except _queue.Empty:
            pass
        except Exception as exc:
            import traceback
            self.logger.error("消息队列处理出错：%s" % scrub(str(exc)))
            self.logger.error(scrub(traceback.format_exc())[:1200])
        finally:
            self.after(120, self._drain)   # 无论成败都要重新调度，否则界面永久冻结

    # ------------------------------------------------------------- 生成页
    def _build_generate_tab(self):
        tab = self._add_tab("  证书生成  ")
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        legend = ttk.Frame(tab)
        legend.grid(row=0, column=0, columnspan=2, sticky="we", pady=(0, 6))
        ttk.Label(legend, text="带 * 的为必填项，其余均可留空；灰色小字是填写提示",
                  style="Hint.TLabel").pack(side="left")
        ttk.Button(legend, text="详细填写说明", command=self._show_field_help).pack(side="right")

        left = ttk.LabelFrame(tab, text="主题信息", padding=8)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        left.columnconfigure(1, weight=1)

        self.var_cn = tk.StringVar()
        self.var_org = tk.StringVar()
        self.var_ou = tk.StringVar()
        self.var_city = tk.StringVar()
        self.var_state = tk.StringVar()
        self.var_country = tk.StringVar(value="CN")
        self.var_email = tk.StringVar()

        row = 0
        row = self._field(left, row, "通用名称 CN", ttk.Entry(left, textvariable=self.var_cn),
                          required=True,
                          hint="证书名称，填主域名（如 baidu.com）；留空则自动取第一个 SAN")
        row = self._field(left, row, "组织 O", ttk.Entry(left, textvariable=self.var_org),
                          hint="以下身份信息浏览器不校验，只在证书详情里显示，全部可留空")
        row = self._field(left, row, "部门 OU", ttk.Entry(left, textvariable=self.var_ou))
        row = self._field(left, row, "城市 L", ttk.Entry(left, textvariable=self.var_city))
        row = self._field(left, row, "省份 ST", ttk.Entry(left, textvariable=self.var_state))
        row = self._field(left, row, "国家 C", ttk.Entry(left, textvariable=self.var_country, width=8),
                          hint="两位国家代码，默认 CN")
        row = self._field(left, row, "邮箱", ttk.Entry(left, textvariable=self.var_email))

        ttk.Label(left, text="SAN 域名 / IP", style="Req.TLabel").grid(
            row=row, column=0, columnspan=2, sticky="w", pady=(8, 2))
        row += 1
        ttk.Label(left, text="决定证书能用在哪些域名：每行一个或逗号分隔；支持 *.example.com 泛域名与 IP",
                  style="Hint.TLabel").grid(row=row, column=0, columnspan=2, sticky="w", pady=(0, 2))
        row += 1
        ttk.Label(left, text="（泛域名只匹配一级：*.baidu.com 匹配 a.baidu.com，不匹配 baidu.com）",
                  style="Hint.TLabel").grid(row=row, column=0, columnspan=2, sticky="w", pady=(0, 2))
        row += 1
        self.txt_san = scrolledtext.ScrolledText(left, height=4, width=40)
        self.txt_san.grid(row=row, column=0, columnspan=2, sticky="nsew")
        left.rowconfigure(row, weight=1)

        right = ttk.LabelFrame(tab, text="密钥与签发参数", padding=8)
        right.grid(row=1, column=1, sticky="nsew")
        right.columnconfigure(1, weight=1)

        self.var_mode = tk.StringVar(value=MODE_SELF)
        mode_frame = ttk.Frame(right)
        ttk.Radiobutton(mode_frame, text="自签名", variable=self.var_mode, value=MODE_SELF,
                        command=self._on_mode_change).pack(side="left")
        ttk.Radiobutton(mode_frame, text="本地 CA 签发", variable=self.var_mode, value=MODE_CA,
                        command=self._on_mode_change).pack(side="left", padx=10)
        row = 0
        row = self._field(right, row, "签发方式", mode_frame,
                          hint="自签名适合内网/测试；选「本地 CA 签发」需先准备好 CA 证书与私钥")

        self.var_usage = tk.StringVar(value=USAGE_LABELS[0][0])
        row = self._field(right, row, "证书用途", ttk.Combobox(
            right, textvariable=self.var_usage, state="readonly",
            values=[u[0] for u in USAGE_LABELS], width=28),
            hint="网站选「服务器证书」；要签发下级证书才选「CA 根证书」")

        # 密钥算法 + 摘要算法（同一行，节省纵向空间）
        self.var_algo = tk.StringVar(value=ALGO_CHOICES[0][0])
        self.var_digest = tk.StringVar(value=DIGEST_CHOICES[0][0])
        algo_frame = ttk.Frame(right)
        self.cmb_algo = ttk.Combobox(algo_frame, textvariable=self.var_algo, state="readonly", width=26,
                                     values=[a[0] for a in ALGO_CHOICES])
        self.cmb_algo.pack(side="left")
        self.cmb_algo.bind("<<ComboboxSelected>>", lambda _e: self._on_algo_change())
        ttk.Label(algo_frame, text="  摘要").pack(side="left")
        self.cmb_digest = ttk.Combobox(algo_frame, textvariable=self.var_digest, state="readonly", width=13,
                                       values=[d[0] for d in DIGEST_CHOICES])
        self.cmb_digest.pack(side="left")
        row = self._field(right, row, "密钥算法", algo_frame)
        self.lbl_algo_hint = ttk.Label(right, text="", style="Hint.TLabel",
                                       wraplength=500, justify="left")
        self.lbl_algo_hint.grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 4))
        row += 1
        self._on_algo_change()

        # 有效期 + 目录已存在时的策略
        self.var_days = tk.StringVar(value=str(self.cfg.get("days")))
        self.var_policy = tk.StringVar(value=_choice_label(POLICY_CHOICES, self.cfg.get("overwrite_policy")))
        days_frame = ttk.Frame(right)
        ttk.Entry(days_frame, textvariable=self.var_days, width=10).pack(side="left")
        ttk.Label(days_frame, text="  目录已存在时").pack(side="left")
        ttk.Combobox(days_frame, textvariable=self.var_policy, state="readonly", width=16,
                     values=[p[0] for p in POLICY_CHOICES]).pack(side="left")
        row = self._field(right, row, "有效期（天）", days_frame,
                          hint="自签名证书不受浏览器 398 天上限约束，可填较长")

        fmt_frame = ttk.Frame(right)
        self.var_fmt = {}
        for name, label, locked in ((FMT_PEM, "PEM", True), (FMT_KEY, "KEY", True),
                                    (FMT_CRT, "CRT", False), (FMT_PFX, "PFX", False),
                                    (FMT_DER, "DER", False), (FMT_CSR, "CSR", False)):
            var = tk.BooleanVar(value=True)
            self.var_fmt[name] = var
            cb = ttk.Checkbutton(fmt_frame, text=label, variable=var)
            if locked:
                cb.configure(state="disabled")
            cb.pack(side="left", padx=3)
        row = self._field(right, row, "输出格式", fmt_frame,
                          hint="PEM / KEY 是基础格式始终输出；PFX 供 Windows IIS、远程桌面导入")

        self.var_key_pass = tk.StringVar()
        self.var_pfx_pass = tk.StringVar()
        pass_frame = ttk.Frame(right)
        ttk.Label(pass_frame, text="私钥").pack(side="left")
        ttk.Entry(pass_frame, textvariable=self.var_key_pass, show="*", width=14).pack(side="left")
        ttk.Label(pass_frame, text="  PFX").pack(side="left")
        ttk.Entry(pass_frame, textvariable=self.var_pfx_pass, show="*", width=14).pack(side="left")
        row = self._field(right, row, "密码（可空）", pass_frame,
                          hint="宝塔/Nginx 部署：私钥密码必须留空；PFX 密码导入 IIS 时要用，建议填写")

        self.var_pfx_legacy = tk.BooleanVar(value=bool(self.cfg.get("pfx_legacy")))
        row = self._field(right, row, "PFX 兼容性",
                          ttk.Checkbutton(right, text="兼容旧版 Windows / IIS（3DES + SHA1）",
                                          variable=self.var_pfx_legacy))

        self.var_out_dir = tk.StringVar(value=self.cfg.get("output_dir"))
        row = self._path_row(right, row, "输出目录", self.var_out_dir, self._browse_out_dir,
                             required=True,
                             hint="每张证书生成到「域名_时间戳」独立目录，不会覆盖已有证书")

        # 本地 CA 配置入口 + 备注（合并成一行，不额外占用纵向空间）
        self.var_note = tk.StringVar()
        self.var_ca_cert = tk.StringVar()
        self.var_ca_key = tk.StringVar()
        self.var_ca_pass = tk.StringVar()
        ca_box = ttk.Frame(right)
        ttk.Button(ca_box, text="配置 CA...", command=self._show_ca_dialog).pack(side="left")
        self.lbl_ca_summary = ttk.Label(ca_box, text="未配置", style="Hint.TLabel")
        self.lbl_ca_summary.pack(side="left", padx=(6, 14))
        ttk.Label(ca_box, text="备注").pack(side="left")
        ttk.Entry(ca_box, textvariable=self.var_note, width=18).pack(side="left")
        self._field(right, row, "本地 CA", ca_box,
                    hint="仅「本地 CA 签发」需要：点「配置 CA...」选 CA 证书与私钥；备注仅记入历史")

        bottom = ttk.LabelFrame(tab, text="生成结果与自动校验", padding=8)
        bottom.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(8, 0))
        self.txt_gen_result = scrolledtext.ScrolledText(bottom, height=4, wrap="none")
        self.txt_gen_result.pack(fill="both", expand=True)
        self.txt_gen_result.configure(state="disabled")

        bar = ttk.Frame(tab)
        bar.grid(row=3, column=0, columnspan=2, sticky="we", pady=(8, 0))
        self.btn_generate = ttk.Button(bar, text="生成证书", command=self._on_generate)
        self.btn_generate.pack(side="left")
        ttk.Button(bar, text="打开输出目录", command=self._open_output_dir).pack(side="left", padx=6)
        ttk.Button(bar, text="清空表单", command=self._clear_generate_form).pack(side="left")
        ttk.Label(bar, text="默认 RSA 2048 · SHA-256 · 365 天；生成后自动校验证书与私钥是否匹配",
                  foreground="#666666").pack(side="right")

    def _on_algo_change(self):
        """切换密钥算法时：更新说明、按曲线匹配摘要、锁定摘要固定的算法"""
        if not hasattr(self, "lbl_algo_hint"):
            return
        label = self.var_algo.get()
        algo, _size, curve = _algo_by_label(label)
        desc = _algo_description(label)
        fixed = ALGO_SPECS.get(algo, ("", "", False))[2]
        recommended = CURVE_DIGEST.get(curve)
        if recommended:
            self.var_digest.set(_choice_label(DIGEST_CHOICES, recommended))
            desc = "%s；已按曲线强度自动选 %s，可手动调整" % (
                desc, DIGEST_DISPLAY.get(recommended, recommended))
        if algo == "SM2":
            self.lbl_algo_hint.configure(text=desc + "；摘要固定为 SM3，摘要下拉框已锁定")
            self.cmb_digest.configure(state="disabled")
        elif fixed:
            self.lbl_algo_hint.configure(text=desc + "；摘要由算法自带，摘要下拉框已锁定")
            self.cmb_digest.configure(state="disabled")
        else:
            self.lbl_algo_hint.configure(text=desc)
            self.cmb_digest.configure(state="readonly")

    def _on_mode_change(self):
        self._refresh_ca_summary()

    def _refresh_ca_summary(self):
        if not hasattr(self, "lbl_ca_summary"):
            return
        cert = self.var_ca_cert.get().strip()
        if cert:
            self.lbl_ca_summary.configure(text="已配置：%s" % os.path.basename(cert))
        else:
            self.lbl_ca_summary.configure(text="未配置")

    def _show_ca_dialog(self):
        """本地 CA 配置弹窗：CA 证书 / CA 私钥 / 私钥密码"""
        dlg = tk.Toplevel(self)
        dlg.title("配置本地 CA")
        dlg.transient(self)
        dlg.resizable(False, False)
        frame = ttk.Frame(dlg, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)

        ttk.Label(frame, text="用于给服务器证书签名。CA 证书与 CA 私钥必须是同一对。\n"
                              "可先在「证书用途」选「CA 根证书」生成一个。",
                  style="Hint.TLabel", justify="left").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))

        row = 1
        row = self._path_row(frame, row, "CA 证书", self.var_ca_cert,
                             lambda: self._browse_file(self.var_ca_cert, "选择 CA 证书"),
                             required=True)
        row = self._path_row(frame, row, "CA 私钥", self.var_ca_key,
                             lambda: self._browse_file(self.var_ca_key, "选择 CA 私钥"),
                             required=True)
        row = self._field(frame, row, "CA 私钥密码",
                          ttk.Entry(frame, textvariable=self.var_ca_pass, show="*", width=24),
                          hint="CA 私钥未加密则留空")

        bar = ttk.Frame(frame)
        bar.grid(row=row, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(bar, text="清除", command=self._clear_ca).pack(side="right", padx=6)
        ttk.Button(bar, text="确定", command=dlg.destroy).pack(side="right")

        dlg.grab_set()
        self.wait_window(dlg)
        self._refresh_ca_summary()

    def _clear_ca(self):
        self.var_ca_cert.set("")
        self.var_ca_key.set("")
        self.var_ca_pass.set("")
        self._refresh_ca_summary()

    def _clear_generate_form(self):
        for var in (self.var_cn, self.var_org, self.var_ou, self.var_city,
                    self.var_state, self.var_email, self.var_note,
                    self.var_key_pass, self.var_pfx_pass):
            var.set("")
        self.var_country.set("CN")
        self.txt_san.delete("1.0", "end")
        self._set_text(self.txt_gen_result, "")

    def _collect_spec(self):
        spec = CertSpec()
        spec.cn = self.var_cn.get().strip()
        spec.org = self.var_org.get().strip()
        spec.ou = self.var_ou.get().strip()
        spec.city = self.var_city.get().strip()
        spec.state = self.var_state.get().strip()
        spec.country = self.var_country.get().strip()
        spec.email = self.var_email.get().strip()
        spec.sans = parse_san_text(self.txt_san.get("1.0", "end"))
        spec.usage = _choice_value(USAGE_LABELS, self.var_usage.get())
        spec.mode = self.var_mode.get()

        label = self.var_algo.get()
        spec.algorithm, size, curve = _algo_by_label(label)
        if size:
            spec.key_size = size
        if curve:
            spec.curve = curve
        spec.digest = _choice_value(DIGEST_CHOICES, self.var_digest.get())
        try:
            spec.days = int(self.var_days.get())
        except ValueError:
            raise ValidationError("有效期必须是整数天数")

        spec.formats = [name for name, var in self.var_fmt.items() if var.get()]
        for locked in (FMT_PEM, FMT_KEY):
            if locked not in spec.formats:
                spec.formats.append(locked)

        spec.key_password = self.var_key_pass.get()
        spec.pfx_password = self.var_pfx_pass.get()
        spec.pfx_legacy = bool(self.var_pfx_legacy.get())
        spec.out_dir = self.var_out_dir.get().strip()
        spec.overwrite_policy = _choice_value(POLICY_CHOICES, self.var_policy.get())
        spec.ca_cert = self.var_ca_cert.get().strip()
        spec.ca_key = self.var_ca_key.get().strip()
        spec.ca_key_password = self.var_ca_pass.get()
        spec.harden_key = bool(self.cfg.get("harden_key", True))
        spec.note = self.var_note.get().strip()
        return spec

    def _on_generate(self):
        try:
            spec = self._collect_spec()
            spec.normalize()
        except CertManagerError as exc:
            messagebox.showwarning("参数有误", str(exc))
            return

        self._set_text(self.txt_gen_result, "正在生成，请稍候...\n")
        openssl_path = self.var_openssl.get().strip()   # 任务开始即固定，运行中改路径不影响本次

        def work():
            # 后台线程：常规位置找不到时允许全盘扫描，不会卡界面
            runner = OpenSSLRunner(openssl_path, self.logger, deep_fallback=True)
            generator = CertGenerator(runner, self.logger)

            def progress(stage, percent, message):
                self.q.put(("progress", percent, "%s：%s" % (stage, message)))
            return generator.generate(spec, progress=progress)

        self._run_bg(work, self._on_generate_done, "正在生成证书...")

    def _on_generate_done(self, result, error):
        if error is not None:
            self._set_text(self.txt_gen_result, "生成失败：\n%s" % scrub(str(error)))
            messagebox.showerror("生成失败", scrub(str(error)))
            return

        self.history.add(result["record"])
        self._load_history()
        info = result["info"]
        lines = ["证书生成完成", "=" * 56,
                 "输出目录 : %s" % result["out_dir"],
                 "主题     : %s" % info.get("subject", ""),
                 "序列号   : %s" % info.get("serial", ""),
                 "有效期   : %s ~ %s" % (info.get("not_before_raw", ""), info.get("not_after_raw", "")),
                 "SHA-256  : %s" % info.get("fingerprint_sha256", ""),
                 "", "自动校验结果："]
        for check in result["checks"]:
            lines.append("  [%s] %s：%s" % ("通过" if check["ok"] else "失败",
                                          check["name"], check["detail"]))
        lines += ["", "输出文件："]
        for key, path in result["files"].items():
            lines.append("  %-10s %s" % (key.upper(), path))
        self._set_text(self.txt_gen_result, "\n".join(lines))

        if result["ok"]:
            messagebox.showinfo("生成成功", "证书已生成并通过全部校验：\n%s" % result["out_dir"])
        else:
            messagebox.showwarning("校验未通过", "证书已生成，但自动校验发现问题：\n%s" % result.get("error"))

    # ------------------------------------------------------------- 批量页
    def _build_batch_tab(self):
        tab = self._add_tab("  批量生成  ")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        top = ttk.LabelFrame(tab, text="域名列表（每行一张证书：第一个是 CN，其余是附加 SAN）", padding=8)
        top.grid(row=0, column=0, sticky="nsew")
        top.columnconfigure(0, weight=1)
        self.txt_batch = scrolledtext.ScrolledText(top, height=7)
        self.txt_batch.grid(row=0, column=0, sticky="nsew")
        self.txt_batch.insert("end", "# 每行一张证书，逗号分隔多个 SAN\n"
                                     "# 示例：example.com, www.example.com, *.example.com\n")
        top.rowconfigure(0, weight=1)
        ttk.Label(top, text="每行一张证书：第一个域名是 CN，其余是附加 SAN；# 开头为注释行，空行忽略。"
                            "每张证书生成到独立目录",
                  style="Hint.TLabel").grid(row=1, column=0, sticky="w", pady=(4, 0))

        params = ttk.LabelFrame(tab, text="批量参数（每张证书独立目录）", padding=8)
        params.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        params.columnconfigure(1, weight=1)
        params.columnconfigure(3, weight=1)

        self.var_b_algo = tk.StringVar(value=ALGO_CHOICES[0][0])
        self.var_b_digest = tk.StringVar(value=DIGEST_CHOICES[0][0])
        self.var_b_days = tk.StringVar(value=str(self.cfg.get("days")))
        self.var_b_usage = tk.StringVar(value=USAGE_LABELS[0][0])
        self.var_b_org = tk.StringVar()
        self.var_b_pfx_pass = tk.StringVar()
        self.var_b_www = tk.BooleanVar(value=False)

        ttk.Label(params, text="密钥算法").grid(row=0, column=0, sticky="w", pady=3)
        self.cmb_b_algo = ttk.Combobox(params, textvariable=self.var_b_algo, state="readonly", width=26,
                                       values=[a[0] for a in ALGO_CHOICES])
        self.cmb_b_algo.grid(row=0, column=1, sticky="we", pady=3)
        self.cmb_b_algo.bind("<<ComboboxSelected>>", lambda _e: self._on_batch_algo_change())
        ttk.Label(params, text="摘要算法").grid(row=0, column=2, sticky="w", pady=3, padx=(12, 6))
        self.cmb_b_digest = ttk.Combobox(params, textvariable=self.var_b_digest, state="readonly", width=16,
                                         values=[d[0] for d in DIGEST_CHOICES])
        self.cmb_b_digest.grid(row=0, column=3, sticky="we", pady=3)

        ttk.Label(params, text="有效期（天）").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(params, textvariable=self.var_b_days, width=12).grid(row=1, column=1, sticky="w", pady=3)
        ttk.Label(params, text="证书用途").grid(row=1, column=2, sticky="w", pady=3, padx=(12, 6))
        ttk.Combobox(params, textvariable=self.var_b_usage, state="readonly", width=20,
                     values=[u[0] for u in USAGE_LABELS]).grid(row=1, column=3, sticky="we", pady=3)

        ttk.Label(params, text="组织 O").grid(row=2, column=0, sticky="w", pady=3)
        ttk.Entry(params, textvariable=self.var_b_org).grid(row=2, column=1, sticky="we", pady=3)
        ttk.Label(params, text="PFX 密码").grid(row=2, column=2, sticky="w", pady=3, padx=(12, 6))
        ttk.Entry(params, textvariable=self.var_b_pfx_pass, show="*").grid(row=2, column=3, sticky="we", pady=3)

        ttk.Label(params, text="输出根目录").grid(row=3, column=0, sticky="w", pady=3)
        self.var_b_root = tk.StringVar(value=os.path.join(self.cfg.get("output_dir"), "batch"))
        ttk.Entry(params, textvariable=self.var_b_root).grid(row=3, column=1, columnspan=2,
                                                            sticky="we", pady=3)
        ttk.Button(params, text="浏览...",
                   command=lambda: self._browse_dir(self.var_b_root, "选择批量输出根目录")
                   ).grid(row=3, column=3, sticky="w", pady=3)
        ttk.Checkbutton(params, text="为每个域名自动追加 www 前缀",
                        variable=self.var_b_www).grid(row=4, column=0, columnspan=4, sticky="w", pady=3)
        self.lbl_b_algo_hint = ttk.Label(params, text="", style="Hint.TLabel",
                                         wraplength=900, justify="left")
        self.lbl_b_algo_hint.grid(row=5, column=0, columnspan=4, sticky="w", pady=(0, 3))
        self._on_batch_algo_change()

        result_frame = ttk.LabelFrame(tab, text="批量结果", padding=6)
        result_frame.grid(row=2, column=0, sticky="nsew", pady=(8, 0))
        tab.rowconfigure(2, weight=1)
        columns = ("line", "cn", "status", "detail")
        self.tree_batch = ttk.Treeview(result_frame, columns=columns, show="headings", height=5)
        for col, title, width in (("line", "行号", 60), ("cn", "域名", 220),
                                  ("status", "状态", 90), ("detail", "目录 / 错误信息", 620)):
            self.tree_batch.heading(col, text=title)
            self.tree_batch.column(col, width=width, anchor="w")
        self.tree_batch.pack(fill="both", expand=True)
        self.tree_batch.tag_configure("ok", foreground="#0a7d32")
        self.tree_batch.tag_configure("fail", foreground="#c02020")
        self.tree_batch.bind("<Double-1>", self._on_batch_double_click)

        bar = ttk.Frame(tab)
        bar.grid(row=3, column=0, sticky="we", pady=(8, 0))
        self.btn_batch = ttk.Button(bar, text="开始批量生成", command=self._on_batch)
        self.btn_batch.pack(side="left")
        ttk.Button(bar, text="停止", command=self._on_batch_stop).pack(side="left", padx=6)
        ttk.Button(bar, text="打开根目录",
                   command=lambda: self._open_path(self.var_b_root.get())).pack(side="left")
        ttk.Button(bar, text="清空结果", command=self._clear_batch_rows).pack(side="left", padx=6)

    def _on_batch_algo_change(self):
        if not hasattr(self, "lbl_b_algo_hint"):
            return
        label = self.var_b_algo.get()
        algo, _size, curve = _algo_by_label(label)
        desc = _algo_description(label)
        fixed = ALGO_SPECS.get(algo, ("", "", False))[2]
        recommended = CURVE_DIGEST.get(curve)
        if recommended:
            self.var_b_digest.set(_choice_label(DIGEST_CHOICES, recommended))
            desc = "%s；已按曲线强度自动选 %s" % (desc, DIGEST_DISPLAY.get(recommended, recommended))
        if algo == "SM2":
            self.lbl_b_algo_hint.configure(text=desc + "；摘要固定为 SM3")
            self.cmb_b_digest.configure(state="disabled")
        elif fixed:
            self.lbl_b_algo_hint.configure(text=desc + "；摘要由算法自带")
            self.cmb_b_digest.configure(state="disabled")
        else:
            self.lbl_b_algo_hint.configure(text=desc)
            self.cmb_b_digest.configure(state="readonly")

    def _clear_batch_rows(self):
        for item in self.tree_batch.get_children():
            self.tree_batch.delete(item)

    def _add_batch_row(self, row):
        status = "成功" if row.get("ok") else "失败"
        detail = row.get("out_dir") or row.get("error", "")
        self.tree_batch.insert("", "end", values=(row.get("line", ""), row.get("cn", ""),
                                                  status, detail),
                               tags=("ok" if row.get("ok") else "fail",))

    def _on_batch_double_click(self, _event):
        selection = self.tree_batch.selection()
        if not selection:
            return
        values = self.tree_batch.item(selection[0], "values")
        if len(values) >= 4 and os.path.isdir(values[3]):
            self._open_path(values[3])

    def _on_batch_stop(self):
        self.cancel.set()
        self.logger.warn("已请求停止批量任务，当前证书完成后生效")

    def _on_batch(self):
        jobs = parse_batch_lines(self.txt_batch.get("1.0", "end"))
        if not jobs:
            messagebox.showwarning("没有任务", "请先填写至少一行域名。")
            return
        root = self.var_b_root.get().strip()
        if not root:
            messagebox.showwarning("缺少目录", "请指定批量输出根目录。")
            return

        template = CertSpec()
        template.algorithm, size, curve = _algo_by_label(self.var_b_algo.get())
        if size:
            template.key_size = size
        if curve:
            template.curve = curve
        template.digest = _choice_value(DIGEST_CHOICES, self.var_b_digest.get())
        try:
            template.days = int(self.var_b_days.get())
        except ValueError:
            messagebox.showwarning("参数有误", "有效期必须是整数天数。")
            return
        template.usage = _choice_value(USAGE_LABELS, self.var_b_usage.get())
        template.org = self.var_b_org.get().strip()
        template.pfx_password = self.var_b_pfx_pass.get()
        template.harden_key = bool(self.cfg.get("harden_key", True))
        template.overwrite_policy = POLICY_NEWDIR

        self.cancel.clear()
        self._clear_batch_rows()
        openssl_path = self.var_openssl.get().strip()
        auto_www = bool(self.var_b_www.get())

        def work():
            runner = OpenSSLRunner(openssl_path, self.logger, deep_fallback=True)
            batch = BatchRunner(CertGenerator(runner, self.logger), self.logger, self.history)

            def progress(stage, percent, message):
                self.q.put(("progress", percent, message))

            return batch.run(jobs, template, root, auto_www=auto_www,
                             progress=progress, cancel=self.cancel,
                             on_result=lambda r: self.q.put(("batch_row", r)))

        self._run_bg(work, self._on_batch_done, "批量生成中...")

    def _on_batch_done(self, rows, error):
        if error is not None:
            messagebox.showerror("批量失败", scrub(str(error)))
            return
        self._load_history()
        ok = sum(1 for r in rows if r.get("ok"))
        self._set_status("批量完成：成功 %d / %d" % (ok, len(rows)))
        messagebox.showinfo("批量完成", "共 %d 项，成功 %d 项，失败 %d 项。\n\n"
                                        "可在结果列表中双击打开对应目录。" % (len(rows), ok, len(rows) - ok))

    # ------------------------------------------------------------- 检测页
    def _build_inspect_tab(self):
        tab = self._add_tab("  证书检测  ")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        form = ttk.LabelFrame(tab, text="待检测文件", padding=8)
        form.grid(row=0, column=0, sticky="we")
        form.columnconfigure(1, weight=1)

        self.var_i_cert = tk.StringVar()
        self.var_i_key = tk.StringVar()
        self.var_i_key_pass = tk.StringVar()
        self.var_i_pfx_pass = tk.StringVar()
        self.var_i_domains = tk.StringVar()

        row = 0
        row = self._path_row(form, row, "证书文件", self.var_i_cert,
                             lambda: self._browse_file(self.var_i_cert, "选择证书文件",
                                                       [("证书文件", "*.pem *.crt *.cer *.der *.pfx *.p12"),
                                                        ("所有文件", "*.*")]),
                             required=True, hint="支持 PEM / CRT / DER / PFX 格式")
        row = self._path_row(form, row, "私钥文件（可选）", self.var_i_key,
                             lambda: self._browse_file(self.var_i_key, "选择私钥文件",
                                                       [("私钥文件", "*.key *.pem"), ("所有文件", "*.*")]),
                             hint="选填：填了才能校验「证书与私钥是否匹配」")
        row = self._field(form, row, "私钥密码（可空）",
                          ttk.Entry(form, textvariable=self.var_i_key_pass, show="*", width=24),
                          hint="私钥未加密则留空")
        row = self._field(form, row, "PFX 密码（可空）",
                          ttk.Entry(form, textvariable=self.var_i_pfx_pass, show="*", width=24),
                          hint="只有证书文件是 .pfx / .p12 时才需要")
        row = self._field(form, row, "待匹配域名（可选）",
                          ttk.Entry(form, textvariable=self.var_i_domains),
                          hint="选填：填了会逐个检查证书是否覆盖这些域名，用逗号分隔")

        result = ttk.LabelFrame(tab, text="检测报告", padding=6)
        result.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        self.txt_inspect = scrolledtext.ScrolledText(result, wrap="none")
        self.txt_inspect.pack(fill="both", expand=True)
        self.txt_inspect.configure(state="disabled")
        self._last_report = ""

        bar = ttk.Frame(tab)
        bar.grid(row=2, column=0, sticky="we", pady=(8, 0))
        self.btn_inspect = ttk.Button(bar, text="开始检测", command=self._on_inspect)
        self.btn_inspect.pack(side="left")
        ttk.Button(bar, text="导出报告", command=self._export_report).pack(side="left", padx=6)
        ttk.Button(bar, text="清空", command=lambda: self._set_text(self.txt_inspect, "")).pack(side="left")
        ttk.Label(bar, text="支持 PEM / CRT / DER / PFX；检测有效期、域名匹配、指纹、密钥匹配",
                  foreground="#666666").pack(side="right")

    def _on_inspect(self):
        cert = self.var_i_cert.get().strip()
        if not cert or not os.path.isfile(cert):
            messagebox.showwarning("缺少文件", "请选择要检测的证书文件。")
            return
        key = self.var_i_key.get().strip() or None
        domains = [d.strip() for d in re.split(r"[,;\s，；]+", self.var_i_domains.get()) if d.strip()]
        key_password = self.var_i_key_pass.get()
        pfx_password = self.var_i_pfx_pass.get()
        openssl_path = self.var_openssl.get().strip()

        # 注意：Tk 变量只能在主线程读取，这里先取好值再交给后台线程
        def work():
            inspector = CertInspector(
                OpenSSLRunner(openssl_path, self.logger, deep_fallback=True), self.logger)
            return inspector.inspect(cert, key, key_password, pfx_password, domains)

        self._run_bg(work, self._on_inspect_done, "正在检测证书...")

    def _on_inspect_done(self, info, error):
        if error is not None:
            self._set_text(self.txt_inspect, "检测失败：\n%s" % scrub(str(error)))
            messagebox.showerror("检测失败", scrub(str(error)))
            return
        self._last_report = info.get("report", "")
        self._set_text(self.txt_inspect, self._last_report)

    def _export_report(self):
        if not self._last_report:
            messagebox.showinfo("没有报告", "请先执行一次检测。")
            return
        path = filedialog.asksaveasfilename(
            title="导出检测报告", defaultextension=".txt",
            initialfile="证书检测报告_%s.txt" % time.strftime("%Y%m%d_%H%M%S"),
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            write_text(path, self._last_report, encoding="utf-8-sig")
            messagebox.showinfo("已导出", "报告已保存：\n%s" % path)
        except Exception as exc:
            messagebox.showerror("导出失败", scrub(str(exc)))

    # ------------------------------------------------------------- 历史页
    def _build_history_tab(self):
        tab = self._add_tab("  历史记录  ")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)

        columns = ("time", "cn", "type", "algo", "expire", "dir")
        self.tree_history = ttk.Treeview(tab, columns=columns, show="headings")
        for col, title, width in (("time", "生成时间", 150), ("cn", "通用名称", 190),
                                  ("type", "类型", 80), ("algo", "算法", 110),
                                  ("expire", "到期时间", 160), ("dir", "输出目录", 420)):
            self.tree_history.heading(col, text=title)
            self.tree_history.column(col, width=width, anchor="w")
        self.tree_history.grid(row=0, column=0, sticky="nsew")
        self.tree_history.bind("<<TreeviewSelect>>", self._on_history_select)
        self.tree_history.bind("<Double-1>", lambda _e: self._open_selected_dir())

        detail = ttk.LabelFrame(tab, text="详情", padding=6)
        detail.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tab.rowconfigure(1, weight=1)
        self.txt_history = scrolledtext.ScrolledText(detail, height=6, wrap="none")
        self.txt_history.pack(fill="both", expand=True)
        self.txt_history.configure(state="disabled")

        bar = ttk.Frame(tab)
        bar.grid(row=2, column=0, sticky="we", pady=(8, 0))
        ttk.Button(bar, text="刷新", command=self._load_history).pack(side="left")
        ttk.Button(bar, text="打开目录", command=self._open_selected_dir).pack(side="left", padx=6)
        ttk.Button(bar, text="载入检测", command=self._load_into_inspect).pack(side="left")
        ttk.Button(bar, text="查看宝塔部署说明", command=self._load_into_deploy).pack(side="left", padx=6)
        ttk.Button(bar, text="导出 CSV", command=self._export_history).pack(side="left")
        ttk.Button(bar, text="删除记录", command=self._delete_history).pack(side="left", padx=6)
        ttk.Button(bar, text="清空历史", command=self._clear_history).pack(side="left")

    def _load_history(self):
        self._records = self.history.load()
        for item in self.tree_history.get_children():
            self.tree_history.delete(item)
        for record in self._records:
            self.tree_history.insert("", "end", values=(
                record.get("created_at", ""), record.get("cn", ""),
                "CA签发" if record.get("mode") == MODE_CA else "自签名",
                record.get("key_desc", ""), record.get("not_after", ""),
                record.get("out_dir", "")))
        if hasattr(self, "cmb_deploy"):
            self._refresh_deploy_choices()

    def _selected_record(self):
        selection = self.tree_history.selection()
        if not selection:
            return None
        index = self.tree_history.index(selection[0])
        if 0 <= index < len(self._records):
            return self._records[index]
        return None

    def _on_history_select(self, _event=None):
        record = self._selected_record()
        if not record:
            return
        lines = ["生成时间 : %s" % record.get("created_at", ""),
                 "通用名称 : %s" % record.get("cn", ""),
                 "SAN      : %s" % "、".join(record.get("sans", [])),
                 "主题     : %s" % record.get("subject", ""),
                 "颁发者   : %s" % record.get("issuer", ""),
                 "序列号   : %s" % record.get("serial", ""),
                 "算法     : %s / %s" % (record.get("key_desc", ""), record.get("digest", "")),
                 "有效期   : %s ~ %s" % (record.get("not_before", ""), record.get("not_after", "")),
                 "SHA-256  : %s" % record.get("fingerprint_sha256", ""),
                 "密钥匹配 : %s" % ("是" if record.get("key_match") else "否"),
                 "输出目录 : %s" % record.get("out_dir", ""),
                 "", "自动校验："]
        for check in record.get("checks", []):
            lines.append("  [%s] %s：%s" % ("通过" if check["ok"] else "失败",
                                          check["name"], check["detail"]))
        lines += ["", "文件："]
        for key, path in (record.get("files") or {}).items():
            lines.append("  %-10s %s" % (key.upper(), path))
        self._set_text(self.txt_history, "\n".join(lines))

    def _open_selected_dir(self):
        record = self._selected_record()
        if record:
            self._open_path(record.get("out_dir", ""))

    def _load_into_inspect(self):
        record = self._selected_record()
        if not record:
            messagebox.showinfo("请选择记录", "请先在列表中选择一条记录。")
            return
        files = record.get("files") or {}
        self.var_i_cert.set(files.get("pem", ""))
        self.var_i_key.set(files.get("key", ""))
        self.var_i_domains.set(", ".join(s.split(":", 1)[-1] for s in record.get("sans", [])))
        self.nb.select(2)
        self._set_status("已载入「%s」，点击「开始检测」查看结果" % record.get("cn", ""))

    def _load_into_deploy(self):
        record = self._selected_record()
        if not record:
            messagebox.showinfo("请选择记录", "请先在列表中选择一条记录。")
            return
        self._show_deploy_record(record)
        self.nb.select(4)

    def _export_history(self):
        path = filedialog.asksaveasfilename(
            title="导出历史记录", defaultextension=".csv",
            initialfile="证书历史_%s.csv" % time.strftime("%Y%m%d"),
            filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            self.history.export_csv(path)
            messagebox.showinfo("已导出", "历史记录已导出：\n%s" % path)
        except Exception as exc:
            messagebox.showerror("导出失败", scrub(str(exc)))

    def _delete_history(self):
        record = self._selected_record()
        if not record:
            messagebox.showinfo("请选择记录", "请先在列表中选择一条记录。")
            return
        if not messagebox.askyesno("删除记录", "仅删除历史记录，不会删除磁盘上的证书文件。\n\n确定删除「%s」？"
                                             % record.get("cn", "")):
            return
        self.history.remove(record.get("id"))
        self._load_history()
        self._set_text(self.txt_history, "")

    def _clear_history(self):
        if not messagebox.askyesno("清空历史", "将清空全部历史记录（磁盘上的证书文件不受影响）。\n\n确定继续？"):
            return
        self.history.clear()
        self._load_history()
        self._set_text(self.txt_history, "")

    # ------------------------------------------------------------- 宝塔页
    def _build_deploy_tab(self):
        tab = self._add_tab("  宝塔部署  ")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(2, weight=1)

        pick = ttk.LabelFrame(tab, text="选择证书", padding=8)
        pick.grid(row=0, column=0, sticky="we")
        pick.columnconfigure(1, weight=1)
        ttk.Label(pick, text="历史记录").grid(row=0, column=0, sticky="w", pady=3)
        self.cmb_deploy = ttk.Combobox(pick, state="readonly", width=70)
        self.cmb_deploy.grid(row=0, column=1, sticky="we", pady=3, padx=(8, 6))
        self.cmb_deploy.bind("<<ComboboxSelected>>", self._on_deploy_select)
        ttk.Button(pick, text="从目录读取",
                   command=self._load_deploy_from_dir).grid(row=0, column=2)
        self._refresh_deploy_choices()

        files_frame = ttk.LabelFrame(tab, text="文件清单（宝塔需要 KEY + PEM）", padding=8)
        files_frame.grid(row=1, column=0, sticky="we", pady=(8, 0))
        files_frame.columnconfigure(1, weight=1)
        self.var_d_key = tk.StringVar()
        self.var_d_pem = tk.StringVar()
        self.var_d_full = tk.StringVar()
        self.var_d_pfx = tk.StringVar()
        for row, (label, var) in enumerate((("私钥 KEY", self.var_d_key),
                                            ("证书 PEM", self.var_d_pem),
                                            ("证书链 fullchain", self.var_d_full),
                                            ("PFX 证书包", self.var_d_pfx))):
            ttk.Label(files_frame, text=label).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(files_frame, textvariable=var, state="readonly").grid(
                row=row, column=1, sticky="we", pady=2, padx=(8, 6))
            ttk.Button(files_frame, text="复制内容",
                       command=lambda v=var, k=label: self._copy_file_content(v.get(), "私钥" in k)
                       ).grid(row=row, column=2, pady=2)

        guide = ttk.LabelFrame(tab, text="部署说明", padding=6)
        guide.grid(row=2, column=0, sticky="nsew", pady=(8, 0))
        self.txt_deploy = scrolledtext.ScrolledText(guide, wrap="word")
        self.txt_deploy.pack(fill="both", expand=True)
        self.txt_deploy.configure(state="disabled")

        bar = ttk.Frame(tab)
        bar.grid(row=3, column=0, sticky="we", pady=(8, 0))
        ttk.Button(bar, text="打开证书目录", command=self._open_deploy_dir).pack(side="left")
        ttk.Button(bar, text="导出部署说明", command=self._export_guide).pack(side="left", padx=6)
        ttk.Label(bar, text="复制私钥内容会进入系统剪贴板，请注意使用环境",
                  foreground="#a05000").pack(side="right")

    def _refresh_deploy_choices(self):
        labels = ["%s | %s | %s" % (r.get("created_at", ""), r.get("cn", ""), r.get("out_dir", ""))
                  for r in getattr(self, "_records", [])]
        self.cmb_deploy["values"] = labels
        if labels:
            self.cmb_deploy.current(0)
            self._show_deploy_record(self._records[0])

    def _on_deploy_select(self, _event=None):
        index = self.cmb_deploy.current()
        if 0 <= index < len(self._records):
            self._show_deploy_record(self._records[index])

    def _show_deploy_record(self, record):
        files = record.get("files") or {}
        self.var_d_key.set(files.get("key", ""))
        self.var_d_pem.set(files.get("pem", ""))
        self.var_d_full.set(files.get("fullchain", ""))
        self.var_d_pfx.set(files.get("pfx", ""))
        self._set_text(self.txt_deploy, build_baota_guide(record))

    def _load_deploy_from_dir(self):
        path = filedialog.askdirectory(title="选择证书目录")
        if not path:
            return
        record = read_json(os.path.join(path, INFO_FILENAME), default=None)
        if not record:
            messagebox.showwarning("未找到证书信息",
                                   "该目录缺少 %s，无法读取证书信息。\n请选择由本工具生成的证书目录。" % INFO_FILENAME)
            return
        record["out_dir"] = path
        self._show_deploy_record(record)

    def _copy_file_content(self, path, is_key):
        if not path or not os.path.isfile(path):
            messagebox.showwarning("文件不存在", "请先选择一张证书。")
            return
        if is_key:
            if not messagebox.askyesno("确认复制私钥",
                                       "即将把私钥内容复制到系统剪贴板。\n"
                                       "请确认当前环境安全，用完后及时清空剪贴板。\n\n确定继续？"):
                return
        try:
            content = read_text(path)
            self.clipboard_clear()
            self.clipboard_append(content)
            self.update()
            self.logger.info("已复制%s内容到剪贴板（内容本身不写入日志）" % ("私钥" if is_key else "证书"))
            messagebox.showinfo("已复制", "%s内容已复制到剪贴板。" % ("私钥" if is_key else "证书"))
        except Exception as exc:
            messagebox.showerror("复制失败", scrub(str(exc)))

    def _open_deploy_dir(self):
        path = self.var_d_pem.get() or self.var_d_key.get()
        if path:
            self._open_path(os.path.dirname(path))

    def _export_guide(self):
        content = self.txt_deploy.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("没有内容", "请先选择一张证书。")
            return
        path = filedialog.asksaveasfilename(
            title="导出部署说明", defaultextension=".txt",
            initialfile=GUIDE_FILENAME,
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            write_text(path, content + "\n", encoding="utf-8-sig")
            messagebox.showinfo("已导出", "部署说明已保存：\n%s" % path)
        except Exception as exc:
            messagebox.showerror("导出失败", scrub(str(exc)))

    # ------------------------------------------------------------- 设置页
    def _build_settings_tab(self):
        tab = self._add_tab("  设置  ")
        tab.columnconfigure(0, weight=1)

        box = ttk.LabelFrame(tab, text="基础设置", padding=10)
        box.grid(row=0, column=0, sticky="we")
        box.columnconfigure(1, weight=1)

        self.var_s_openssl = tk.StringVar(value=self.cfg.get("openssl_path"))
        self._path_row(box, 0, "OpenSSL 路径", self.var_s_openssl, self._browse_openssl)
        self.var_s_out = tk.StringVar(value=self.cfg.get("output_dir"))
        self._path_row(box, 1, "默认输出目录", self.var_s_out,
                       lambda: self._browse_dir(self.var_s_out, "选择默认输出目录"))
        self.var_s_days = tk.StringVar(value=str(self.cfg.get("days")))
        self._field(box, 2, "默认有效期（天）", ttk.Entry(box, textvariable=self.var_s_days, width=12))
        self.var_s_harden = tk.BooleanVar(value=bool(self.cfg.get("harden_key", True)))
        self._field(box, 3, "私钥安全",
                    ttk.Checkbutton(box, text="生成后收紧私钥文件权限（仅当前用户可访问）",
                                    variable=self.var_s_harden))

        bar = ttk.Frame(box)
        bar.grid(row=4, column=0, columnspan=3, sticky="w", pady=(10, 0))
        ttk.Button(bar, text="保存设置", command=self._save_settings).pack(side="left")
        ttk.Button(bar, text="检测 OpenSSL", command=self._check_openssl).pack(side="left", padx=6)
        ttk.Button(bar, text="自动查找", command=self._auto_find_openssl).pack(side="left")
        ttk.Button(bar, text="打开日志目录", command=self._open_log_dir).pack(side="left", padx=6)
        self.btn_selftest = ttk.Button(bar, text="运行自检", command=self._run_selftest)
        self.btn_selftest.pack(side="left", padx=6)

        tip = ttk.Label(
            box,
            text="路径留空或填错时，程序会自动在本机查找 OpenSSL：环境变量 → 程序目录 → PATH → "
                 "常见安装位置 → 注册表；「自动查找」会额外做全盘扫描。",
            style="Hint.TLabel", justify="left", wraplength=760)
        tip.grid(row=5, column=0, columnspan=3, sticky="w", pady=(6, 0))

        info = ttk.LabelFrame(tab, text="安全设计", padding=10)
        info.grid(row=1, column=0, sticky="nsew", pady=(10, 0))
        text = (
            "· 默认参数：RSA 2048 + SHA-256 + 365 天，全部可自定义\n"
            "· 生成后自动校验证书与私钥是否匹配、SAN 是否完整、有效期是否正确\n"
            "· 私钥内容永不写入日志、历史记录与检测报告\n"
            "· 密码只通过环境变量传给 OpenSSL，不出现在命令行参数中\n"
            "· 绝不覆盖已有证书：输出目录与文件均为独占创建，已存在即中止\n"
            "· 全程本地运行，不发起任何网络请求\n"
            "· 数据目录：%s" % app_data_dir()
        )
        ttk.Label(info, text=text, justify="left").pack(anchor="w")

    def _save_settings(self):
        try:
            days = int(self.var_s_days.get())
            if not 1 <= days <= MAX_DAYS:
                raise ValueError
        except ValueError:
            messagebox.showwarning("参数有误", "默认有效期需为 1 ~ %d 之间的整数。" % MAX_DAYS)
            return
        self.cfg.set("openssl_path", self.var_s_openssl.get().strip())
        self.cfg.set("output_dir", self.var_s_out.get().strip())
        self.cfg.set("days", days)
        self.cfg.set("harden_key", bool(self.var_s_harden.get()))
        try:
            self.cfg.save()
        except Exception as exc:
            messagebox.showerror("保存失败", scrub(str(exc)))
            return
        self.var_openssl.set(self.cfg.get("openssl_path"))
        self.var_out_dir.set(self.cfg.get("output_dir"))
        self.var_days.set(str(days))
        self.var_b_root.set(os.path.join(self.cfg.get("output_dir"), "batch"))
        self._refresh_openssl_status()
        messagebox.showinfo("已保存", "设置已保存。")

    # ------------------------------------------------------------- 公共动作
    def _refresh_openssl_status(self, deep=False):
        """检测当前路径；不可用时自动在本机查找（deep=True 时含全盘扫描）"""
        path = self.var_openssl.get().strip()
        self.runner.path = path
        self.runner.deep_scan = deep
        try:
            version = self.runner.version(refresh=True)   # ensure() 内部会按需自动查找
        except CertManagerError as exc:
            self.lbl_openssl.configure(text="未找到 OpenSSL", foreground="#c02020")
            self.logger.error(str(exc))
            return False
        # 自动查找可能换了路径，同步回输入框与设置页
        if self.runner.path and self.runner.path != path:
            self.var_openssl.set(self.runner.path)
            self.var_s_openssl.set(self.runner.path)
        label = version
        if self.runner.source and self.runner.source != "手动指定":
            label = "%s（%s）" % (version, self.runner.source)
        self.lbl_openssl.configure(text=label, foreground="#0a7d32")
        return True

    def _check_openssl(self):
        self.var_s_openssl.set(self.var_openssl.get().strip())
        if self._refresh_openssl_status():
            messagebox.showinfo("OpenSSL 可用", "版本：%s\n路径：%s\n来源：%s"
                                % (self.runner.version(), self.runner.path,
                                   self.runner.source or "手动指定"))
            return
        if messagebox.askyesno("OpenSSL 不可用",
                               "当前路径无法使用：\n%s\n\n"
                               "是否做一次全盘扫描查找 openssl.exe？\n（可能需要几十秒）"
                               % self.var_openssl.get().strip()):
            self._auto_find_openssl()

    def _auto_find_openssl(self):
        """后台全盘查找，列出所有可用 OpenSSL 供选择"""

        def work():
            # 不传 preferred：即使当前路径可用，也把本机所有可用版本都列出来
            return find_openssl(deep=True, logger=self.logger, time_budget=40.0)

        self._run_bg(work, self._on_auto_find_done, "正在查找 OpenSSL（全盘扫描）...")

    def _on_auto_find_done(self, result, error):
        if error is not None:
            messagebox.showerror("查找失败", scrub(str(error)))
            return
        results = result or []
        if not results:
            messagebox.showwarning(
                "未找到 OpenSSL",
                "已扫描环境变量、程序目录、PATH、常见安装位置、注册表与各磁盘，"
                "仍未找到可用的 openssl.exe。\n\n请手动指定路径，或安装 OpenSSL 后重试。")
            return
        if len(results) == 1:
            path, version, source = results[0]
            self._apply_openssl(path, version, source)
            return
        self._choose_openssl(results)

    def _choose_openssl(self, results):
        """找到多个时弹出列表让用户挑一个"""
        win = tk.Toplevel(self)
        win.title("选择 OpenSSL")
        win.transient(self)
        win.geometry("820x360")
        ttk.Label(win, text="找到 %d 个可用的 OpenSSL，请选择一个：" % len(results),
                  padding=(10, 8, 10, 4)).pack(anchor="w")
        frame = ttk.Frame(win, padding=(10, 0, 10, 6))
        frame.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(frame, orient="vertical")
        listbox = tk.Listbox(frame, yscrollcommand=scroll.set, activestyle="none")
        scroll.configure(command=listbox.yview)
        listbox.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for path, version, source in results:
            listbox.insert("end", "%s  |  %s  |  %s" % (version, path, source))
        listbox.selection_set(0)

        def use_selected():
            selection = listbox.curselection()
            if not selection:
                return
            path, version, source = results[selection[0]]
            win.destroy()
            self._apply_openssl(path, version, source)

        bar = ttk.Frame(win, padding=(10, 0, 10, 10))
        bar.pack(fill="x")
        ttk.Button(bar, text="使用所选", command=use_selected).pack(side="left")
        ttk.Button(bar, text="取消", command=win.destroy).pack(side="left", padx=6)
        listbox.bind("<Double-Button-1>", lambda _e: use_selected())
        win.grab_set()

    def _apply_openssl(self, path, version="", source=""):
        """采用一个 OpenSSL：同步界面、设置与配置"""
        self.var_openssl.set(path)
        self.var_s_openssl.set(path)
        self.runner.adopt(path, version, source)
        self.cfg.set("openssl_path", path)
        try:
            self.cfg.save()
        except Exception:
            pass
        label = version or "已选择"
        if source:
            label = "%s（%s）" % (label, source)
        self.lbl_openssl.configure(text=label, foreground="#0a7d32")
        self.logger.ok("已选用 OpenSSL：%s（%s，来源：%s）" % (path, version or "未检测", source))

    def _run_selftest(self):
        openssl_path = self.var_openssl.get().strip()

        def work():
            import io as _io
            buffer = _io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = buffer
            try:
                code = _self_test(openssl_path)
            finally:
                sys.stdout = old_stdout
            return buffer.getvalue(), code

        self._run_bg(work, self._on_selftest_done, "自检中...")

    def _on_selftest_done(self, result, error):
        if error is not None:
            messagebox.showerror("自检失败", scrub(str(error)))
            return
        output, code = result
        self._set_text(self.txt_log, "")
        for line in output.splitlines():
            level = "ok" if "[通过]" in line else ("error" if "[失败]" in line else "info")
            self._append_log(level, line)
        summary = ""
        for line in reversed(output.splitlines()):
            if "通过" in line and "失败" in line:
                summary = line.strip()
                break
        if code == 0:
            messagebox.showinfo("自检通过", "%s\n\n详情见运行日志。" % (summary or "全部自检项通过"))
        else:
            messagebox.showwarning("自检未通过", "%s\n\n存在失败项，详情见运行日志。" % (summary or "自检存在失败项"))

    def _browse_openssl(self):
        path = filedialog.askopenfilename(
            title="选择 openssl.exe",
            filetypes=[("OpenSSL", "openssl.exe"), ("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if path:
            self.var_openssl.set(path)
            self.var_s_openssl.set(path)
            self._refresh_openssl_status()

    def _browse_out_dir(self):
        self._browse_dir(self.var_out_dir, "选择输出目录")

    def _browse_dir(self, var, title):
        path = filedialog.askdirectory(title=title)
        if path:
            var.set(path)

    def _browse_file(self, var, title, filetypes=None):
        path = filedialog.askopenfilename(
            title=title,
            filetypes=filetypes or [("所有文件", "*.*")])
        if path:
            var.set(path)

    def _open_output_dir(self):
        self._open_path(self.var_out_dir.get().strip() or self.cfg.get("output_dir"))

    def _open_log_dir(self):
        self._open_path(self.logger.log_dir or app_data_dir())

    @staticmethod
    def _open_path(path):
        if not path:
            messagebox.showinfo("没有路径", "请先选择目录。")
            return
        if not os.path.exists(path):
            messagebox.showwarning("路径不存在", "目录尚未创建：\n%s" % path)
            return
        try:
            if os.name == "nt":
                os.startfile(path)  # noqa
            else:
                import webbrowser
                webbrowser.open("file://" + path)
        except Exception as exc:
            messagebox.showerror("打开失败", scrub(str(exc)))

    def _show_field_help(self):
        messagebox.showinfo("填写说明", (
            "【必填】\n"
            "· 通用名称 CN：证书名称，填主域名（如 baidu.com）。留空会自动取第一个 SAN。\n"
            "· SAN 域名 / IP：决定证书能用在哪些域名，每行一个或逗号分隔。\n"
            "  支持 *.example.com 泛域名和 IP。泛域名只匹配一级：\n"
            "  *.baidu.com 匹配 a.baidu.com，不匹配 baidu.com 和 a.b.baidu.com。\n"
            "  要同时支持裸域和子域名，请写两行：baidu.com 和 *.baidu.com。\n"
            "· 输出目录：每张证书生成到「域名_时间戳」独立目录，不会覆盖已有证书。\n"
            "\n"
            "【可留空】\n"
            "· 组织 / 部门 / 城市 / 省份 / 国家 / 邮箱：身份信息，浏览器不校验，\n"
            "  只在证书详情里显示，可全部留空。\n"
            "· 私钥密码：宝塔、Nginx、Apache 部署时必须留空（它们无法在启动时输入密码）。\n"
            "  只有需要把 .key 拷到不完全可控的地方时才加密。\n"
            "· PFX 密码：导入 Windows IIS / 远程桌面时要输入，建议填写。\n"
            "· 备注：只记录在历史里，方便区分用途。\n"
            "\n"
            "【常见组合】\n"
            "· 宝塔部署网站：CN=baidu.com，SAN=baidu.com + *.baidu.com，私钥密码留空，\n"
            "  PFX 密码填一个（备用导入 IIS）。\n"
            "· 内网 IP 证书：CN=192.168.1.10，SAN=192.168.1.10。\n"
            "· 自建 CA：证书用途选「CA 根证书」，之后用「本地 CA 签发」给服务器证书签名。\n"
            "\n"
            "【密钥算法怎么选】\n"
            "· 追求兼容：RSA 2048 —— 所有浏览器、服务器、老设备都认。\n"
            "· 现代网站：ECC P-256 —— 密钥小、握手快，主流环境都支持。\n"
            "· 更高强度：RSA 4096 / ECC P-384；P-521 客户端支持少。\n"
            "· RSA-PSS：RSA 的现代填充方式，签名更安全，老客户端可能不支持。\n"
            "· Ed25519 / Ed448：签名快密钥小，但老浏览器、老 Windows 不支持。\n"
            "· SM2：仅国密合规环境，普通浏览器不认，摘要固定 SM3。\n"
            "· ML-DSA（后量子）：OpenSSL 4.x 能签发，但浏览器、宝塔、Nginx 基本不支持，\n"
            "  目前只适合做测试。\n"
            "· 未收录：ML-KEM、X25519、X448 只能做密钥协商/封装，不能签发证书；\n"
            "  SLH-DSA 虽可签发，但证书体积是普通证书的近 10 倍，实用价值低。\n"
            "\n"
            "【证书密钥算法 ≠ TLS 密钥协商】\n"
            "· 证书里的密钥算法，决定“这张证书由谁签名、怎么验证”。\n"
            "· TLS 握手用的密钥交换组（如 X25519、ML-KEM、混合组 X25519MLKEM768）\n"
            "  是在 Nginx/服务器配置里单独设置的，两者互不依赖。\n"
            "· 例：证书用 ECC P-256，握手用 X25519MLKEM768 后量子混合组，完全可以。\n"
            "· 本工具只负责生成证书，不改动服务器 TLS 配置。"
        ))

    def _show_help(self):
        messagebox.showinfo("使用说明", (
            "1. 证书生成：填写 CN 与 SAN，选择算法后点击「生成证书」\n"
            "   · SAN 支持多域名、泛域名（*.example.com）与 IP\n"
            "   · 生成后自动校验证书与私钥是否匹配\n\n"
            "2. 批量生成：每行一张证书，逗号分隔多个 SAN\n"
            "   · 每张证书生成到独立目录\n\n"
            "3. 证书检测：支持 PEM / CRT / DER / PFX\n"
            "   · 检测有效期、域名匹配、指纹、密钥匹配\n\n"
            "4. 宝塔部署：复制 KEY 与 PEM 内容到宝塔面板\n\n"
            "5. OpenSSL 路径：不用固定在某个盘。路径留空或填错时，程序会自动查找：\n"
            "   环境变量 OPENSSL_* → 程序所在目录 → 系统 PATH → 常见安装位置 → 注册表。\n"
            "   点「自动查找」会再做一次全盘扫描，并列出本机所有可用版本供选择。\n"
            "   找到的路径会自动填回输入框并保存到配置。\n\n"
            "安全约束：私钥永不写入日志；绝不覆盖已有证书。"
        ))

    def _show_about(self):
        messagebox.showinfo("关于", (
            "%s v%s\n\n"
            "证书生成 · 管理 · 检测\n"
            "Windows 桌面工具 · 本地运行 · 无需联网\n\n"
            "Python %s\n"
            "数据目录：%s"
        ) % (APP_NAME, APP_VERSION, sys.version.split()[0], app_data_dir()))

    def _on_close(self):
        if self._busy:
            if not messagebox.askyesno("任务进行中", "仍有任务在执行，确定退出？"):
                return
        try:
            self.cfg.set("openssl_path", self.var_openssl.get().strip())
            self.cfg.set("output_dir", self.var_out_dir.get().strip())
            self.cfg.save()
        except Exception:
            pass
        self.destroy()


# ============================================================================
# 17. 入口
# ============================================================================

def _enable_dpi_awareness():
    """让界面在高分屏上不发虚（Win7 自动回退）"""
    if os.name != "nt":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _cli_openssl_path(argv):
    """命令行 --openssl 优先，其次读取已保存的 config.json；都拿不到就返回空，交由自动查找"""
    if "--openssl" in argv:
        index = argv.index("--openssl")
        if index + 1 < len(argv):
            return argv[index + 1]
    try:
        return AppConfig().get("openssl_path") or ""
    except Exception:
        return ""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if "--version" in argv:
        print("%s v%s" % (APP_NAME, APP_VERSION))
        return 0

    if "--help" in argv or "-h" in argv:
        print("%s v%s" % (APP_NAME, APP_VERSION))
        print("用法：")
        print("  python ssl_cert_manager_pro.py                 启动图形界面")
        print("  python ssl_cert_manager_pro.py --selftest      无界面全链路自检")
        print("  python ssl_cert_manager_pro.py --check         检测 OpenSSL（找不到时自动查找）")
        print("  python ssl_cert_manager_pro.py --find-openssl  列出本机所有可用的 OpenSSL")
        print("  python ssl_cert_manager_pro.py --openssl PATH  指定 openssl.exe 路径")
        print("  python ssl_cert_manager_pro.py --version       显示版本")
        return 0

    if "--find-openssl" in argv:
        # 列出全部：不带 preferred，避免「指定的能用就提前返回」
        results = find_openssl(deep=True, time_budget=60.0)
        if not results:
            print("未找到任何可用的 OpenSSL。")
            return 1
        print("找到 %d 个可用的 OpenSSL：" % len(results))
        for path, version, source in results:
            print("  %s\n      %s（来源：%s）" % (version, path, source))
        return 0

    if "--check" in argv:
        runner = OpenSSLRunner(_cli_openssl_path(argv), deep_scan=True)
        try:
            print("OpenSSL 可用：%s" % runner.version())
            print("路径：%s" % runner.path)
            print("来源：%s" % (runner.source or "手动指定"))
            return 0
        except CertManagerError as exc:
            print("OpenSSL 不可用：%s" % exc)
            return 1

    if "--selftest" in argv:
        return _self_test(_cli_openssl_path(argv))

    if not TK_AVAILABLE:
        print("当前 Python 未安装 Tkinter，无法启动图形界面。")
        print("可改用命令行自检：python %s --selftest" % os.path.basename(sys.argv[0]))
        return 1

    _enable_dpi_awareness()
    app = SSLCertManagerApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
