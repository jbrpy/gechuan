# -*- coding: utf-8 -*-
"""
隔川：多端口 IPv6 -> IPv4 TCP 转发工具（Qt / PySide6 版）
- 单窗口多页面：主界面、设置页面、IPv6 错误页
- 主界面左上角齿轮进入设置，设置页左上角箭头返回
- 支持窗口置顶、开机自启动，设置持久化保存
- 自动检测本机稳定公网 IPv6，不可用时显示错误页
- 所有控制台子进程均隐藏，不弹出 PowerShell / netsh 黑窗

运行:
    python ipv6_tunnel_qt.py
需要管理员权限（添加 Windows 防火墙入站规则）。
"""
import ctypes
import datetime
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading

from PySide6 import QtCore, QtGui, QtWidgets, QtNetwork

if sys.platform == "win32":
    import winreg

APP_VERSION = "1.5.1"
MIN_WINDOWS_BUILD = 17763  # Windows 10 1809，Qt 6.12 官方支持的最低 Win10 版本
APP_NAME = "隔川 IPv6 转发工具"
LISTEN_HOST = "::"
FIREWALL_PREFIX = "IPv6Tunnel_"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "GeChuan"
LOCAL_SERVER_NAME = "GeChuan-ipc-v1"


def resource_path(rel):
    """兼容源码运行、PyInstaller onedir / onefile 的资源定位。"""
    bases = [getattr(sys, "_MEIPASS", None),
             os.path.dirname(os.path.abspath(__file__))]
    if getattr(sys, "frozen", False):
        bases.insert(0, os.path.dirname(sys.executable))
    for base in bases:
        if not base:
            continue
        for cand in (base, os.path.join(base, "..", "assets"),
                     os.path.join(base, "_internal"),
                     os.path.join(base, "_internal", "assets")):
            p = os.path.join(cand, rel)
            if os.path.exists(p):
                return p
    return os.path.join(bases[0] or ".", rel)


def app_icon():
    """加载应用图标，资源缺失时返回空图标（不影响运行）。"""
    return QtGui.QIcon(resource_path("app.ico"))


def default_rule_name(rules):
    """生成未命名规则的默认名称：IPV6 Port-序号。"""
    used = {rule.name.lower() for rule in rules.values() if getattr(rule, "name", "")}
    index = 1
    while f"IPV6 Port-{index}".lower() in used:
        index += 1
    return f"IPV6 Port-{index}"


def setting_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).lower() in ("1", "true", "yes", "on")


def autostart_command():
    """生成当前程序的开机启动命令；--background 表示开机后台隐藏运行。"""
    if getattr(sys, "frozen", False):
        return subprocess.list2cmdline([sys.executable, "--background"])
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    interpreter = pythonw if os.path.exists(pythonw) else sys.executable
    return subprocess.list2cmdline(
        [interpreter, os.path.abspath(__file__), "--background"])


def is_autostart_enabled():
    if sys.platform != "win32":
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, RUN_VALUE)
            return bool(value)
    except OSError:
        return False


def set_autostart(enabled):
    """写入当前用户启动项，不需要修改系统级启动配置。"""
    if sys.platform != "win32":
        raise OSError("当前系统不支持 Windows 开机启动项")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                        winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ,
                              autostart_command())
        else:
            try:
                winreg.DeleteValue(key, RUN_VALUE)
            except FileNotFoundError:
                pass


def set_window_topmost(hwnd, enabled):
    """显式设置 Win32 置顶标志；不声明 argtypes，避免 64 位 HWND 绑定异常。"""
    if sys.platform != "win32" or not hwnd:
        return
    user32 = ctypes.windll.user32
    user32.SetWindowPos.restype = ctypes.c_bool
    # HWND_TOPMOST=-1 / HWND_NOTOPMOST=-2；NOMOVE|NOSIZE|NOACTIVATE=0x13。
    z_order = ctypes.c_void_p(-1 if enabled else -2)
    user32.SetWindowPos(ctypes.c_void_p(int(hwnd)), z_order,
                         0, 0, 0, 0, 0x0013)


# ---------------- 后端 ----------------
class Rule:
    def __init__(self, ext_port, dst_host, dst_port, name=""):
        self.ext_port = ext_port
        self.name = (name or "").strip()
        self.dst_host = dst_host
        self.dst_port = dst_port
        self.running = False
        self.auto_start = True
        self.sock = None
        self.accept_thread = None
        self.active = 0
        self.rx_bytes = 0
        self.tx_bytes = 0
        self.blocked = 0
        self.lock = threading.Lock()
        self.last_error = ""

    def inc(self):
        with self.lock:
            self.active += 1

    def dec(self):
        with self.lock:
            self.active = max(0, self.active - 1)


class PacketRecord:
    """一条入站/出站流量记录；待处理记录可被 GUI 放行、丢弃或替换。"""
    _next_id = 1

    def __init__(self, port, peer, direction, data, client=None, upstream=None, hold=False):
        self.id = PacketRecord._next_id
        PacketRecord._next_id += 1
        self.timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.port = port
        self.peer = peer
        self.direction = direction
        self.data = data or b""
        self.client = client
        self.upstream = upstream
        self.hold = hold
        self.decision = "pending"
        self.replacement = None
        self.event = threading.Event() if hold else None
        self.status = "待处理" if hold else "已转发"
        self.preview = self._preview()

    def _preview(self):
        try:
            text = self.data.decode("utf-8", errors="replace")
        except Exception:
            text = ""
        text = " ".join(text.split())
        return text[:120]

    def hex_text(self):
        return " ".join(f"{b:02x}" for b in self.data)

    def text(self):
        return self.data.decode("utf-8", errors="replace")


class Bridge(QtCore.QObject):
    """跨线程日志与流量信号：子线程通过它把事件发到 GUI 线程。"""
    log = QtCore.Signal(str)
    packet = QtCore.Signal(object)
    ipv6 = QtCore.Signal(str)


class TunnelManager:
    def __init__(self, log_cb, packet_cb=None, ipv6_cb=None):
        self.rules = {}
        self.lock = threading.Lock()
        self.log_cb = log_cb
        self.packet_cb = packet_cb
        self.ipv6_cb = ipv6_cb
        self.ipv6 = ""
        self._ipv6_watch_stop = threading.Event()
        self._ipv6_missing_streak = 0

        # 监视器与拦截策略
        self.monitor_enabled = True
        self.global_block = False
        self.hold_inbound = False
        self.blocked_ports = set()
        self.blacklist = {}  # IP -> {0 表示全部端口, 否则为具体端口}
        self.packets = []
        self.packet_lock = threading.Lock()

        self.ipv6 = self.detect_ipv6()
        self._ipv6_watcher = threading.Thread(
            target=self._ipv6_watch_loop, daemon=True)
        self._ipv6_watcher.start()

    def log(self, msg):
        try:
            self.log_cb(msg)
        except Exception:
            pass

    @staticmethod
    def _run(cmd):
        """隐藏 Windows 控制台子进程，并容错解码中文系统输出。"""
        startupinfo = None
        creationflags = 0
        if sys.platform == "win32":
            if cmd and cmd[0] == "powershell":
                cmd = [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"] + cmd[1:]
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0  # SW_HIDE
            creationflags = subprocess.CREATE_NO_WINDOW
        p = subprocess.run(cmd, capture_output=True,
                           startupinfo=startupinfo, creationflags=creationflags)
        out = p.stdout.decode("utf-8", errors="replace")
        err = p.stderr.decode("utf-8", errors="replace")
        return p.returncode, out, err

    @staticmethod
    def _global_ipv6(address):
        address = (address or "").strip().split("%")[0]
        try:
            ip = ipaddress.IPv6Address(address)
        except ValueError:
            return False
        return bool(
            ip.is_global and not ip.is_link_local and not ip.is_loopback
            and not ip.is_private and not ip.is_reserved)

    @staticmethod
    def detect_ipv6():
        """返回稳定的公网 IPv6；多候选校验，尽量降低临时接口异常导致的误判。"""
        candidates = []
        ps = (
            '$a = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | '
            'Where-Object {$_.IPAddress -notlike "fe80*" -and $_.IPAddress -notlike "fc*" -and '
            '$_.IPAddress -notlike "fd*" -and $_.IPAddress -ne "::1" -and '
            '($_.AddressState -eq "Preferred" -or $_.AddressState -eq "Valid")}; '
            '$a | Select-Object IPAddress, PrefixOrigin, SuffixOrigin, AddressState, '
            'InterfaceIndex, InterfaceAlias | ConvertTo-Json -Depth 3 -Compress'
        )
        rc, out, _ = TunnelManager._run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
        if rc == 0 and out.strip():
            try:
                data = json.loads(out)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    address = str(item.get("IPAddress") or "").strip()
                    if TunnelManager._global_ipv6(address):
                        candidates.append(item)
            except Exception:
                candidates = []

        def rank(item):
            prefix_link = 0 if item.get("PrefixOrigin") == "Router" and item.get("SuffixOrigin") == "Link" else 1
            preferred = 0 if item.get("AddressState") == "Preferred" else 1
            return (prefix_link, preferred, int(item.get("InterfaceIndex") or 0))

        candidates.sort(key=rank)
        if candidates:
            return str(candidates[0].get("IPAddress") or "").strip()

        # PowerShell 偶发输出异常时，用系统地址解析做兜底。
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
                address = info[4][0].split("%")[0]
                if TunnelManager._global_ipv6(address):
                    return address
        except Exception:
            pass
        return ""

    def refresh_ipv6(self):
        """后台周期刷新；连续两次未检测到地址后才标记不可用，避免单次误判。"""
        address = self.detect_ipv6()
        changed = False
        if address:
            self._ipv6_missing_streak = 0
            if address != self.ipv6:
                self.ipv6 = address
                changed = True
        else:
            self._ipv6_missing_streak += 1
            if self._ipv6_missing_streak >= 2:
                if self.ipv6:
                    self.ipv6 = ""
                    changed = True
        if changed:
            self._notify_ipv6()
        return self.ipv6

    def _notify_ipv6(self):
        if self.ipv6_cb:
            try:
                self.ipv6_cb(self.ipv6)
            except Exception:
                pass

    def _ipv6_watch_loop(self):
        while not self._ipv6_watch_stop.wait(4):
            self.refresh_ipv6()

    def shutdown(self):
        self._ipv6_watch_stop.set()
        self.stop_all()


    # ---- 策略与监视 ----
    def should_block(self, port, peer_ip):
        peer_ip = (peer_ip or "").split("%")[0]
        if self.global_block:
            return True, "全局拦截"
        if port in self.blocked_ports:
            return True, "端口拦截"
        ports = self.blacklist.get(peer_ip)
        if ports and (0 in ports or port in ports):
            return True, "IP 黑名单"
        return False, ""

    def add_blacklist(self, peer_ip, port=None):
        peer_ip = peer_ip.strip().split("%")[0]
        if not peer_ip:
            return False, "IP 不能为空"
        with self.lock:
            self.blacklist.setdefault(peer_ip, set()).add(0 if port is None else int(port))
        return True, ""

    def remove_blacklist(self, peer_ip, port=None):
        with self.lock:
            if peer_ip not in self.blacklist:
                return
            if port is None:
                self.blacklist.pop(peer_ip, None)
            else:
                self.blacklist[peer_ip].discard(int(port))
                if not self.blacklist[peer_ip]:
                    self.blacklist.pop(peer_ip, None)

    def set_port_blocked(self, port, blocked):
        if blocked:
            self.blocked_ports.add(int(port))
        else:
            self.blocked_ports.discard(int(port))

    def record_packet(self, record):
        if not self.monitor_enabled:
            return
        with self.packet_lock:
            self.packets.append(record)
            if len(self.packets) > 500:
                self.packets.pop(0)
        if self.packet_cb:
            try:
                self.packet_cb(record)
            except Exception:
                pass

    def policy_payload(self):
        return {
            "monitor_enabled": self.monitor_enabled,
            "global_block": self.global_block,
            "hold_inbound": self.hold_inbound,
            "blocked_ports": sorted(self.blocked_ports),
            "blacklist": {ip: sorted(ports) for ip, ports in self.blacklist.items()},
        }

    def load_policy(self, payload):
        if not isinstance(payload, dict):
            return
        self.monitor_enabled = bool(payload.get("monitor_enabled", True))
        self.global_block = bool(payload.get("global_block", False))
        self.hold_inbound = bool(payload.get("hold_inbound", False))
        self.blocked_ports = set(int(x) for x in payload.get("blocked_ports", []))
        self.blacklist = {
            str(ip): set(int(p) for p in ports)
            for ip, ports in payload.get("blacklist", {}).items()
        }

    def rule_payload(self):
        with self.lock:
            return [
                {
                    "name": rule.name,
                    "ext_port": rule.ext_port,
                    "dst_host": rule.dst_host,
                    "dst_port": rule.dst_port,
                    "auto_start": bool(rule.auto_start),
                }
                for rule in self.rules.values()
            ]

    def load_rules(self, payload):
        if not isinstance(payload, list):
            return
        for item in payload:
            if not isinstance(item, dict):
                continue
            try:
                ext_port = int(item.get("ext_port") or 0)
                dst_port = int(item.get("dst_port") or 0)
                host = str(item.get("dst_host") or "127.0.0.1").strip()
                name = str(item.get("name") or "").strip() or f"IPV6 Port-{ext_port}"
            except (TypeError, ValueError):
                continue
            if not (1 <= ext_port <= 65535 and 1 <= dst_port <= 65535):
                continue
            with self.lock:
                if ext_port in self.rules:
                    continue
                rule = Rule(ext_port, host, dst_port, name)
                rule.auto_start = bool(item.get("auto_start", True))
                self.rules[ext_port] = rule

    def start_auto_rules(self):
        for ext_port, rule in list(self.rules.items()):
            if rule.auto_start and not rule.running:
                self.start_rule(ext_port)

    def _validate_rule(self, name, host, dst_port, ext_port, exclude_ep=None):
        name = (name or "").strip()
        if not name:
            return False, "规则名称不能为空"
        host = (host or "").strip() or "127.0.0.1"
        if not (1 <= ext_port <= 65535 and 1 <= dst_port <= 65535):
            return False, "端口需为 1-65535 的数字"
        with self.lock:
            for ep, rule in self.rules.items():
                if ep == exclude_ep:
                    continue
                if rule.ext_port == ext_port:
                    return False, f"对外端口 {ext_port} 已被其他规则占用"
                if rule.name.lower() == name.lower():
                    return False, f"规则名称「{name}」已存在"
        return True, (name, host, dst_port, ext_port)

    # ---- 规则增删启停 ----
    def add_rule(self, ext_port, dst_host, dst_port, auto_start=True, name=""):
        rule_name = (name or "").strip() or default_rule_name(self.rules)
        ok, result = self._validate_rule(rule_name, dst_host, dst_port, ext_port)
        if not ok:
            return False, result
        rule_name, host, dst_port, ext_port = result
        with self.lock:
            rule = Rule(ext_port, host, dst_port, rule_name)
            rule.auto_start = bool(auto_start)
            self.rules[ext_port] = rule
        return True, ""

    def update_rule(self, old_ep, name, dst_host, dst_port, ext_port, auto_start):
        rule = self.rules.get(old_ep)
        if not rule:
            return False, "规则不存在"

        fallback_name = rule.name
        ok, result = self._validate_rule(
            name or fallback_name, dst_host, dst_port, ext_port, exclude_ep=old_ep)
        if not ok:
            return False, result
        rule_name, host, dst_port, ext_port = result

        old_name = rule.name
        old_host = rule.dst_host
        old_dst_port = rule.dst_port
        old_ext_port = rule.ext_port
        old_running = rule.running
        old_auto_start = rule.auto_start
        self.stop_rule(old_ep)
        self.remove_firewall(old_ep)

        with self.lock:
            rule.name = rule_name
            rule.dst_host = host
            rule.dst_port = dst_port
            rule.ext_port = ext_port
            rule.auto_start = bool(auto_start)
            self.rules.pop(old_ep, None)
            self.rules[ext_port] = rule

        if old_running or auto_start:
            start_ok, msg = self.start_rule(ext_port)
            if not start_ok:
                with self.lock:
                    self.rules.pop(ext_port, None)
                    self.rules[old_ext_port] = rule
                    rule.ext_port = old_ext_port
                    rule.dst_host = old_host
                    rule.dst_port = old_dst_port
                    rule.name = old_name
                    rule.auto_start = old_auto_start
                self.start_rule(old_ext_port)
                return False, msg
        return True, ""

    def start_rule(self, ext_port):
        rule = self.rules.get(ext_port)
        if not rule:
            return False, "规则不存在"
        if rule.running:
            return True, "已在运行"
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((LISTEN_HOST, ext_port))
            sock.listen(128)
        except OSError as e:
            rule.last_error = str(e)
            return False, f"绑定 [::]:{ext_port} 失败: {e}"
        rule.sock = sock
        rule.running = True
        self.add_firewall(ext_port)
        rule.accept_thread = threading.Thread(
            target=self._accept_loop, args=(rule,), daemon=True)
        rule.accept_thread.start()
        self.log(f"已启动: [{self.ipv6}]:{ext_port} -> {rule.dst_host}:{rule.dst_port}")
        return True, ""

    def stop_rule(self, ext_port):
        rule = self.rules.get(ext_port)
        if not rule:
            return
        rule.running = False
        try:
            if rule.sock is not None:
                rule.sock.close()
        except OSError:
            pass

    def remove_rule(self, ext_port):
        self.stop_rule(ext_port)
        self.remove_firewall(ext_port)
        with self.lock:
            self.rules.pop(ext_port, None)
        self.log(f"已删除规则 :{ext_port}")

    def stop_all(self):
        for p in list(self.rules):
            self.stop_rule(p)

    # ---- 转发逻辑 ----
    def _accept_loop(self, rule):
        while rule.running:
            try:
                client, addr = rule.sock.accept()
            except OSError:
                break
            peer_ip = addr[0].split("%")[0] if addr else ""
            blocked, reason = self.should_block(rule.ext_port, peer_ip)
            if blocked:
                rule.blocked += 1
                self.log(f"已拦截 {peer_ip} -> :{rule.ext_port}（{reason}）")
                record = PacketRecord(rule.ext_port, peer_ip, "入站", b"", hold=False)
                record.status = "已拦截"
                self.record_packet(record)
                try:
                    client.close()
                except OSError:
                    pass
                continue
            rule.inc()
            self.log(f"入站 {peer_ip}:{addr[1]}  ->  :{rule.ext_port}")
            threading.Thread(
                target=self._handle, args=(rule, client, peer_ip), daemon=True).start()
        self.log(f"停止监听 :{rule.ext_port}")

    def _handle(self, rule, client, peer_ip):
        upstream = None
        try:
            upstream = socket.create_connection(
                (rule.dst_host, rule.dst_port), timeout=10)
            t1 = threading.Thread(
                target=self._relay,
                args=(client, upstream, rule, peer_ip, "入站", client, upstream),
                daemon=True)
            t2 = threading.Thread(
                target=self._relay,
                args=(upstream, client, rule, peer_ip, "出站", client, upstream),
                daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError as e:
            self.log(f"上游 {rule.dst_host}:{rule.dst_port} 连接失败: {e}")
        finally:
            for s in (client, upstream):
                if s:
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        s.close()
                    except OSError:
                        pass
            rule.dec()

    def _relay(self, src, dst, rule, peer_ip, direction, client, upstream):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                hold = direction == "入站" and self.hold_inbound
                record = PacketRecord(
                    rule.ext_port, peer_ip, direction, data,
                    client=client, upstream=upstream, hold=hold)
                self.record_packet(record)

                if hold:
                    record.event.wait(30)
                    if record.decision == "drop":
                        self.log(f"已丢弃 :{rule.ext_port} 的待处理包")
                        break
                    if record.replacement is not None:
                        data = record.replacement
                    record.status = "已替换" if record.replacement is not None else "已放行"
                with rule.lock:
                    if direction == "入站":
                        rule.rx_bytes += len(data)
                    else:
                        rule.tx_bytes += len(data)
                dst.sendall(data)
        except OSError:
            pass

    # ---- 防火墙 ----
    def _fw_name(self, port):
        return f"{FIREWALL_PREFIX}{port}"

    def add_firewall(self, port):
        name = self._fw_name(port)
        rc, _, err = self._run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={name}", "dir=in", "action=allow", "protocol=TCP",
             f"localport={port}", "enable=yes"])
        if rc != 0:
            self.log(f"警告: 防火墙规则添加失败（需管理员权限）: {err.strip()}")

    def remove_firewall(self, port):
        name = self._fw_name(port)
        self._run(["netsh", "advfirewall", "firewall", "delete", "rule",
                   f"name={name}"])


def scan_local_listeners():
    """扫描本机正在监听的 TCP 端口，并尽量返回进程名、路径和命令行。"""
    ps = (
        "$conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue; "
        "$conns | ForEach-Object { "
        "  $proc = Get-CimInstance Win32_Process -Filter \"ProcessId=$($_.OwningProcess)\" -ErrorAction SilentlyContinue; "
        "  [PSCustomObject]@{ "
        "    localAddress=$_.LocalAddress; localPort=$_.LocalPort; pid=$_.OwningProcess; "
        "    processName=if($proc){$proc.Name}else{''}; path=if($proc){$proc.ExecutablePath}else{''}; "
        "    commandLine=if($proc){$proc.CommandLine}else{''} "
        "  } "
        "} | ConvertTo-Json -Depth 3 -Compress"
    )
    rc, out, _ = TunnelManager._run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    if rc != 0 or not out.strip():
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    result = []
    for item in data:
        if not isinstance(item, dict):
            continue
        pid = int(item.get("pid") or 0)
        name = str(item.get("processName") or "").strip()
        if pid == os.getpid() or name.lower() in ("gechuan.exe", "gechuan"):
            continue
        result.append({
            "address": str(item.get("localAddress") or "").strip(),
            "port": int(item.get("localPort") or 0),
            "pid": int(item.get("pid") or 0),
            "process": name,
            "path": str(item.get("path") or "").strip(),
            "command": str(item.get("commandLine") or "").strip(),
        })
    result.sort(key=lambda x: (x["port"], x["address"]))
    return result


def find_listener_process(host, port):
    """查找本机目标地址/端口对应的监听进程；匹配通配监听地址。"""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return []
    host = (host or "127.0.0.1").strip()
    matches = []
    for item in scan_local_listeners():
        if int(item["port"]) != port:
            continue
        address = item["address"]
        if address in ("0.0.0.0", "::", "*", "") or address == host:
            matches.append(item)
    return matches


# ---------------- 添加规则对话框 ----------------
class AddDialog(QtWidgets.QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("添加转发规则")
        self.setModal(True)
        self.resize(780, 560)
        self.records = []

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 16)
        root.setSpacing(12)

        toolbar = QtWidgets.QHBoxLayout()
        self.search_edit = QtWidgets.QLineEdit()
        self.search_edit.setPlaceholderText("按端口、程序名、路径或命令行筛选")
        self.search_edit.textChanged.connect(self.apply_filter)
        self.refresh_btn = QtWidgets.QPushButton("扫描本机端口")
        self.refresh_btn.setObjectName("primary")
        self.fill_btn = QtWidgets.QPushButton("填入选中端口")
        self.fill_btn.setObjectName("ghost")
        toolbar.addWidget(self.search_edit, 1)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addWidget(self.fill_btn)
        root.addLayout(toolbar)

        self.port_table = QtWidgets.QTableWidget(0, 6)
        self.port_table.setHorizontalHeaderLabels(
            ["监听地址", "端口", "PID", "程序名", "程序路径", "命令行"])
        self.port_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.port_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.port_table.verticalHeader().setVisible(False)
        self.port_table.setAlternatingRowColors(True)
        self.port_table.currentCellChanged.connect(self._select_row)
        self.port_table.itemDoubleClicked.connect(lambda _: self.fill_selected())
        header = self.port_table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QtWidgets.QHeaderView.Stretch)
        header.setSectionResizeMode(5, QtWidgets.QHeaderView.Stretch)
        root.addWidget(self.port_table, 5)

        form = QtWidgets.QFormLayout()
        form.setLabelAlignment(QtCore.Qt.AlignRight)
        form.setSpacing(10)
        self.name_edit = QtWidgets.QLineEdit()
        self.name_edit.setPlaceholderText("留空则使用 IPV6 Port-序号")
        self.dst_host_edit = QtWidgets.QLineEdit("127.0.0.1")
        self.dst_port_edit = QtWidgets.QLineEdit()
        self.dst_port_edit.setPlaceholderText("例如 8765，也可从上方扫描结果选择")
        self.ext_port_edit = QtWidgets.QLineEdit()
        self.ext_port_edit.setPlaceholderText("留空则与本机端口相同")
        self.auto_start_check = QtWidgets.QCheckBox("随软件自动启动这条规则")
        self.auto_start_check.setChecked(True)
        form.addRow("规则名称:", self.name_edit)
        form.addRow("本机地址:", self.dst_host_edit)
        form.addRow("本机端口:", self.dst_port_edit)
        form.addRow("对外 IPv6 端口:", self.ext_port_edit)
        form.addRow("", self.auto_start_check)
        root.addLayout(form)

        btns = QtWidgets.QDialogButtonBox(
            QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
        btns.button(QtWidgets.QDialogButtonBox.Ok).setText("添加并启动")
        btns.button(QtWidgets.QDialogButtonBox.Ok).setObjectName("primary")
        btns.button(QtWidgets.QDialogButtonBox.Cancel).setText("取消")
        btns.accepted.connect(self.validate_and_accept)
        btns.rejected.connect(self.reject)
        root.addWidget(btns)

        self.refresh_scan()

    @staticmethod
    def _parse_port(s):
        try:
            p = int(str(s).strip())
            return p if 1 <= p <= 65535 else None
        except (TypeError, ValueError):
            return None

    def refresh_scan(self):
        QtWidgets.QApplication.setOverrideCursor(QtCore.Qt.WaitCursor)
        try:
            self.records = scan_local_listeners()
        finally:
            QtWidgets.QApplication.restoreOverrideCursor()
        self.apply_filter()

    def apply_filter(self):
        keyword = self.search_edit.text().strip().lower()
        filtered = []
        for item in self.records:
            text = " ".join(str(v) for v in item.values()).lower()
            if not keyword or keyword in text:
                filtered.append(item)
        self.port_table.setRowCount(len(filtered))
        for row, item in enumerate(filtered):
            values = [
                item["address"], str(item["port"]), str(item["pid"]),
                item["process"], item["path"], item["command"],
            ]
            for col, value in enumerate(values):
                cell = QtWidgets.QTableWidgetItem(value)
                cell.setToolTip(value)
                self.port_table.setItem(row, col, cell)
        self.filtered = filtered
        self.port_table.setCurrentCell(0, 0) if filtered else self.port_table.setCurrentCell(-1, -1)

    def _select_row(self, row, *_):
        if row >= 0:
            self.fill_selected()

    def fill_selected(self):
        row = self.port_table.currentRow()
        if row < 0 or row >= len(self.filtered):
            return
        item = self.filtered[row]
        self.dst_host_edit.setText("127.0.0.1")
        self.dst_port_edit.setText(str(item["port"]))
        if not self.ext_port_edit.text().strip():
            self.ext_port_edit.setText(str(item["port"]))

    def validate_and_accept(self):
        dp = self._parse_port(self.dst_port_edit.text())
        if not dp:
            QtWidgets.QMessageBox.warning(self, "提示", "本机端口需为 1-65535 的数字")
            return
        host = self.dst_host_edit.text().strip() or "127.0.0.1"
        ep_s = self.ext_port_edit.text().strip()
        ep = self._parse_port(ep_s) if ep_s else dp
        if not ep:
            QtWidgets.QMessageBox.warning(self, "提示", "对外端口需为 1-65535 的数字")
            return
        self._result = (self.name_edit.text().strip(), host, dp, ep, self.auto_start_check.isChecked())
        self.accept()

    def values(self):
        return getattr(self, "_result", None)


class PropertyDialog(QtWidgets.QDialog):
    """规则属性弹窗：可修改名称、目标地址/端口、对外 IPv6 端口和自动启动。"""

    def __init__(self, parent, manager, rule):
        super().__init__(parent)
        self.manager = manager
        self.rule = rule
        self.setWindowTitle("规则属性")
        self.setModal(True)
        self.resize(560, 560)

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 16)
        root.setSpacing(12)

        form = QtWidgets.QFormLayout()
        form.setLabelAlignment(QtCore.Qt.AlignRight)
        form.setSpacing(10)

        self.name_edit = QtWidgets.QLineEdit(rule.name)
        self.name_edit.setPlaceholderText("留空则保留当前名称")
        self.dst_host_edit = QtWidgets.QLineEdit(rule.dst_host)
        self.dst_port_edit = QtWidgets.QLineEdit(str(rule.dst_port))
        self.ext_port_edit = QtWidgets.QLineEdit(str(rule.ext_port))
        self.auto_start_check = QtWidgets.QCheckBox("随软件自动启动这条规则")
        self.auto_start_check.setChecked(bool(rule.auto_start))

        form.addRow("规则名称:", self.name_edit)
        form.addRow("本机地址:", self.dst_host_edit)
        form.addRow("本机端口:", self.dst_port_edit)
        form.addRow("对外 IPv6 端口:", self.ext_port_edit)
        form.addRow("", self.auto_start_check)
        root.addLayout(form)

        self.status_label = QtWidgets.QLabel(
            "当前状态：运行中" if rule.running else "当前状态：已停止")
        self.status_label.setStyleSheet("color: #475569;")
        root.addWidget(self.status_label)

        process_group = QtWidgets.QGroupBox("本机端口对应进程")
        process_layout = QtWidgets.QVBoxLayout(process_group)
        process_toolbar = QtWidgets.QHBoxLayout()
        self.process_hint = QtWidgets.QLabel("扫描目标地址/端口对应的监听进程。")
        self.process_hint.setObjectName("hint")
        self.process_hint.setWordWrap(True)
        self.process_refresh = QtWidgets.QPushButton("重新扫描")
        self.process_refresh.setObjectName("ghost")
        self.process_refresh.clicked.connect(self.refresh_process_info)
        process_toolbar.addWidget(self.process_hint, 1)
        process_toolbar.addWidget(self.process_refresh)
        process_layout.addLayout(process_toolbar)

        self.process_table = QtWidgets.QTableWidget(0, 5)
        self.process_table.setHorizontalHeaderLabels(
            ["监听地址", "PID", "程序名", "程序路径", "命令行"])
        self.process_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.process_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.process_table.verticalHeader().setVisible(False)
        self.process_table.setAlternatingRowColors(True)
        self.process_table.setMaximumHeight(150)
        process_header = self.process_table.horizontalHeader()
        process_header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeToContents)
        process_header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        process_header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeToContents)
        process_header.setSectionResizeMode(3, QtWidgets.QHeaderView.Stretch)
        process_header.setSectionResizeMode(4, QtWidgets.QHeaderView.Stretch)
        process_layout.addWidget(self.process_table)
        root.addWidget(process_group, 1)

        self.dst_host_edit.editingFinished.connect(self.refresh_process_info)
        self.dst_port_edit.editingFinished.connect(self.refresh_process_info)
        self.refresh_process_info()

        btns = QtWidgets.QDialogButtonBox(
            QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
        btns.button(QtWidgets.QDialogButtonBox.Ok).setText("保存")
        btns.button(QtWidgets.QDialogButtonBox.Ok).setObjectName("primary")
        btns.button(QtWidgets.QDialogButtonBox.Cancel).setText("取消")
        btns.accepted.connect(self.validate_and_accept)
        btns.rejected.connect(self.reject)
        root.addWidget(btns)

    def refresh_process_info(self):
        host = self.dst_host_edit.text().strip() or "127.0.0.1"
        port = self._parse_port(self.dst_port_edit.text())
        self.process_table.setRowCount(0)
        if not port:
            self.process_hint.setText("请先填写有效的本机端口，再扫描对应进程。")
            return

        QtWidgets.QApplication.setOverrideCursor(QtCore.Qt.WaitCursor)
        try:
            items = find_listener_process(host, port)
        finally:
            QtWidgets.QApplication.restoreOverrideCursor()

        if not items:
            self.process_hint.setText("未发现监听该端口的进程；本机服务可能未启动，或监听在其他地址。")
            return

        self.process_hint.setText(f"找到 {len(items)} 个监听该端口的进程。")
        for item in items:
            row = self.process_table.rowCount()
            self.process_table.insertRow(row)
            values = [
                item["address"], str(item["pid"]), item["process"],
                item["path"], item["command"],
            ]
            for col, value in enumerate(values):
                cell = QtWidgets.QTableWidgetItem(value)
                cell.setToolTip(value)
                self.process_table.setItem(row, col, cell)

    @staticmethod
    def _parse_port(s):
        try:
            p = int(str(s).strip())
            return p if 1 <= p <= 65535 else None
        except (TypeError, ValueError):
            return None

    def validate_and_accept(self):
        dp = self._parse_port(self.dst_port_edit.text())
        if not dp:
            QtWidgets.QMessageBox.warning(self, "提示", "本机端口需为 1-65535 的数字")
            return
        ep = self._parse_port(self.ext_port_edit.text())
        if not ep:
            QtWidgets.QMessageBox.warning(self, "提示", "对外端口需为 1-65535 的数字")
            return
        host = self.dst_host_edit.text().strip() or "127.0.0.1"
        self._result = (
            self.name_edit.text().strip(), host, dp, ep,
            self.auto_start_check.isChecked())
        self.accept()

    def values(self):
        return getattr(self, "_result", None)


# ---------------- 端口监视器 ----------------
class MonitorPanel(QtWidgets.QWidget):
    detachRequested = QtCore.Signal()
    fullscreenRequested = QtCore.Signal()

    def __init__(self, manager, bridge, parent=None):
        super().__init__(parent)
        self.manager = manager
        self.bridge = bridge
        self.records = []
        self._building = False

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        header = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("端口监视器")
        title.setObjectName("pageTitle")
        header.addWidget(title)
        header.addStretch(1)
        self.fullscreen_btn = QtWidgets.QPushButton("全屏")
        self.detach_btn = QtWidgets.QPushButton("弹出窗口")
        self.clear_btn = QtWidgets.QPushButton("清空记录")
        self.options_btn = QtWidgets.QPushButton("其他选项")
        for btn in (self.fullscreen_btn, self.detach_btn, self.clear_btn, self.options_btn):
            btn.setObjectName("ghost")
        self.fullscreen_btn.clicked.connect(self.fullscreenRequested.emit)
        self.detach_btn.clicked.connect(self.detachRequested.emit)
        self.clear_btn.clicked.connect(self.clear_packets)
        self.options_btn.clicked.connect(self.open_options_dialog)
        header.addWidget(self.fullscreen_btn)
        header.addWidget(self.detach_btn)
        header.addWidget(self.clear_btn)
        header.addWidget(self.options_btn)
        root.addLayout(header)

        self.packet_table = QtWidgets.QTableWidget(0, 7)
        self.packet_table.setHorizontalHeaderLabels(
            ["时间", "端口", "来源 IP", "方向", "大小", "状态", "预览"])
        self.packet_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.packet_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.setAlternatingRowColors(True)
        self.packet_table.currentCellChanged.connect(
            lambda row, _col, _r, _c: self.select_packet(row))
        packet_header = self.packet_table.horizontalHeader()
        packet_header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeToContents)
        packet_header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        packet_header.setSectionResizeMode(2, QtWidgets.QHeaderView.Stretch)
        packet_header.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeToContents)
        packet_header.setSectionResizeMode(4, QtWidgets.QHeaderView.ResizeToContents)
        packet_header.setSectionResizeMode(5, QtWidgets.QHeaderView.ResizeToContents)
        packet_header.setSectionResizeMode(6, QtWidgets.QHeaderView.Stretch)
        root.addWidget(self.packet_table, 5)

        detail = QtWidgets.QGroupBox("包详情 / 编辑")
        detail_layout = QtWidgets.QVBoxLayout(detail)
        self.detail_text = QtWidgets.QPlainTextEdit()
        self.detail_text.setPlaceholderText("选择一条待处理入站包后，可在这里编辑文本内容并替换放行。")
        self.hex_view = QtWidgets.QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setMaximumHeight(90)
        detail_layout.addWidget(QtWidgets.QLabel("文本内容："))
        detail_layout.addWidget(self.detail_text, 1)
        detail_layout.addWidget(QtWidgets.QLabel("HEX："))
        detail_layout.addWidget(self.hex_view)
        action_row = QtWidgets.QHBoxLayout()
        self.allow_btn = QtWidgets.QPushButton("放行")
        self.drop_btn = QtWidgets.QPushButton("丢弃")
        self.replace_btn = QtWidgets.QPushButton("替换并放行")
        self.allow_btn.setObjectName("success")
        self.drop_btn.setObjectName("danger")
        self.replace_btn.setObjectName("primary")
        self.allow_btn.clicked.connect(lambda: self.resolve_packet("allow"))
        self.drop_btn.clicked.connect(lambda: self.resolve_packet("drop"))
        self.replace_btn.clicked.connect(self.replace_packet)
        action_row.addStretch(1)
        action_row.addWidget(self.allow_btn)
        action_row.addWidget(self.drop_btn)
        action_row.addWidget(self.replace_btn)
        detail_layout.addLayout(action_row)
        root.addWidget(detail, 1)

        self.options_dlg = None
        self._build_options_dialog()
        self.refresh_policy_ui()
        self.refresh_ports()

    def _build_options_dialog(self):
        self.options_dlg = QtWidgets.QDialog(self)
        self.options_dlg.setWindowTitle("监视器其他选项")
        self.options_dlg.resize(580, 640)
        layout = QtWidgets.QVBoxLayout(self.options_dlg)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        policy = QtWidgets.QGroupBox("拦截策略")
        policy_layout = QtWidgets.QVBoxLayout(policy)
        self.monitor_check = QtWidgets.QCheckBox("启用流量监视")
        self.global_block_check = QtWidgets.QCheckBox("全局拦截所有入站连接")
        self.hold_check = QtWidgets.QCheckBox("手动拦截入站数据包（等待放行/丢弃/替换）")
        self.monitor_check.toggled.connect(self._on_monitor_toggled)
        self.global_block_check.toggled.connect(self._on_global_block)
        self.hold_check.toggled.connect(self._on_hold_toggled)
        policy_layout.addWidget(self.monitor_check)
        policy_layout.addWidget(self.global_block_check)
        policy_layout.addWidget(self.hold_check)

        port_row = QtWidgets.QHBoxLayout()
        self.port_combo = QtWidgets.QComboBox()
        self.port_combo.currentTextChanged.connect(self._refresh_port_block)
        self.port_block_check = QtWidgets.QCheckBox("拦截选中端口")
        self.port_block_check.toggled.connect(self._on_port_block)
        port_row.addWidget(QtWidgets.QLabel("端口："))
        port_row.addWidget(self.port_combo, 1)
        port_row.addWidget(self.port_block_check)
        policy_layout.addLayout(port_row)
        layout.addWidget(policy)

        blacklist = QtWidgets.QGroupBox("IP 黑名单")
        blacklist_layout = QtWidgets.QVBoxLayout(blacklist)
        black_row = QtWidgets.QHBoxLayout()
        self.ip_edit = QtWidgets.QLineEdit()
        self.ip_edit.setPlaceholderText("输入要拉黑的 IPv6 / IPv4，例如 240e:xxxx::1")
        self.blacklist_port_combo = QtWidgets.QComboBox()
        self.add_blacklist_btn = QtWidgets.QPushButton("加入黑名单")
        self.add_blacklist_btn.setObjectName("danger")
        self.add_blacklist_btn.clicked.connect(self.add_blacklist)
        black_row.addWidget(self.ip_edit, 1)
        black_row.addWidget(self.blacklist_port_combo)
        black_row.addWidget(self.add_blacklist_btn)
        blacklist_layout.addLayout(black_row)

        self.blacklist_table = QtWidgets.QTableWidget(0, 3)
        self.blacklist_table.setHorizontalHeaderLabels(["IP", "拦截端口", "规则"])
        self.blacklist_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.blacklist_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.blacklist_table.verticalHeader().setVisible(False)
        self.blacklist_table.setAlternatingRowColors(True)
        remove_black_btn = QtWidgets.QPushButton("删除选中黑名单")
        remove_black_btn.setObjectName("danger")
        remove_black_btn.clicked.connect(self.remove_blacklist)
        blacklist_layout.addWidget(self.blacklist_table, 1)
        blacklist_layout.addWidget(remove_black_btn)
        layout.addWidget(blacklist, 1)

    def open_options_dialog(self):
        if self.options_dlg is None:
            self._build_options_dialog()
        self.options_dlg.show()
        self.options_dlg.raise_()
        self.options_dlg.activateWindow()

    def refresh_ports(self):
        current = self.port_combo.currentText()
        self._building = True
        self.port_combo.clear()
        self.blacklist_port_combo.clear()
        self.port_combo.addItem("全部端口")
        self.blacklist_port_combo.addItem("全部端口")
        for port in sorted(self.manager.rules):
            self.port_combo.addItem(str(port))
            self.blacklist_port_combo.addItem(str(port))
        if current:
            self.port_combo.setCurrentText(current)
        self._building = False
        self._refresh_port_block()

    def refresh_policy_ui(self):
        self._building = True
        self.monitor_check.setChecked(self.manager.monitor_enabled)
        self.global_block_check.setChecked(self.manager.global_block)
        self.hold_check.setChecked(self.manager.hold_inbound)
        self._building = False
        self._refresh_port_block()
        self.refresh_blacklist()

    def _selected_port(self, combo):
        text = combo.currentText()
        if not text or text == "全部端口":
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def _refresh_port_block(self):
        if self._building:
            return
        port = self._selected_port(self.port_combo)
        self.port_block_check.blockSignals(True)
        self.port_block_check.setChecked(port is not None and port in self.manager.blocked_ports)
        self.port_block_check.blockSignals(False)

    def _on_monitor_toggled(self, enabled):
        self.manager.monitor_enabled = enabled

    def _on_global_block(self, enabled):
        self.manager.global_block = enabled

    def _on_hold_toggled(self, enabled):
        self.manager.hold_inbound = enabled

    def _on_port_block(self, enabled):
        port = self._selected_port(self.port_combo)
        if port is not None:
            self.manager.set_port_blocked(port, enabled)

    def add_blacklist(self):
        ip = self.ip_edit.text().strip()
        port = self._selected_port(self.blacklist_port_combo)
        ok, msg = self.manager.add_blacklist(ip, port)
        if not ok:
            QtWidgets.QMessageBox.warning(self, "提示", msg)
            return
        self.ip_edit.clear()
        self.refresh_blacklist()

    def remove_blacklist(self):
        row = self.blacklist_table.currentRow()
        if row < 0:
            return
        ip = self.blacklist_table.item(row, 0).data(QtCore.Qt.UserRole)
        port = self.blacklist_table.item(row, 1).data(QtCore.Qt.UserRole)
        self.manager.remove_blacklist(ip, port)
        self.refresh_blacklist()

    def refresh_blacklist(self):
        self.blacklist_table.setRowCount(0)
        for ip, ports in sorted(self.manager.blacklist.items()):
            for port in sorted(ports):
                row = self.blacklist_table.rowCount()
                self.blacklist_table.insertRow(row)
                port_text = "全部端口" if port == 0 else str(port)
                cells = [
                    QtWidgets.QTableWidgetItem(ip),
                    QtWidgets.QTableWidgetItem(port_text),
                    QtWidgets.QTableWidgetItem("IP 黑名单"),
                ]
                cells[0].setData(QtCore.Qt.UserRole, ip)
                cells[1].setData(QtCore.Qt.UserRole, port)
                self.blacklist_table.setItem(row, 0, cells[0])
                self.blacklist_table.setItem(row, 1, cells[1])
                self.blacklist_table.setItem(row, 2, cells[2])
        self.blacklist_table.resizeColumnsToContents()

    def add_packet(self, record):
        self.records.append(record)
        if len(self.records) > 500:
            self.records.pop(0)
        row = self.packet_table.rowCount()
        self.packet_table.insertRow(row)
        cells = [
            QtWidgets.QTableWidgetItem(record.timestamp),
            QtWidgets.QTableWidgetItem(str(record.port)),
            QtWidgets.QTableWidgetItem(record.peer),
            QtWidgets.QTableWidgetItem(record.direction),
            QtWidgets.QTableWidgetItem(str(len(record.data))),
            QtWidgets.QTableWidgetItem(record.status),
            QtWidgets.QTableWidgetItem(record.preview),
        ]
        cells[0].setData(QtCore.Qt.UserRole, record.id)
        for col, cell in enumerate(cells):
            self.packet_table.setItem(row, col, cell)
        self.packet_table.resizeColumnsToContents()

    def select_packet(self, row):
        if row < 0 or row >= len(self.records):
            return
        record = self.records[row]
        self.detail_text.setPlainText(record.text())
        self.hex_view.setPlainText(record.hex_text())
        pending = record.event is not None and record.decision == "pending"
        self.allow_btn.setEnabled(pending)
        self.drop_btn.setEnabled(pending)
        self.replace_btn.setEnabled(pending)

    def _selected_record(self):
        row = self.packet_table.currentRow()
        if row < 0 or row >= len(self.records):
            return None
        return self.records[row]

    def resolve_packet(self, decision):
        record = self._selected_record()
        if not record or record.event is None:
            QtWidgets.QMessageBox.information(self, "提示", "该包已经转发或不属于待处理队列。")
            return
        record.decision = decision
        record.status = "已丢弃" if decision == "drop" else "已放行"
        if decision == "drop":
            for sock in (record.client, record.upstream):
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
        record.event.set()
        self._update_record_row(record)

    def replace_packet(self):
        record = self._selected_record()
        if not record or record.event is None:
            QtWidgets.QMessageBox.information(self, "提示", "该包已经转发或不属于待处理队列。")
            return
        record.replacement = self.detail_text.toPlainText().encode("utf-8", errors="replace")
        record.decision = "allow"
        record.status = "已替换"
        record.event.set()
        self._update_record_row(record)

    def _update_record_row(self, record):
        for row, item in enumerate(self.records):
            if item.id == record.id:
                self.packet_table.item(row, 5).setText(record.status)
                break

    def clear_packets(self):
        self.records.clear()
        self.packet_table.setRowCount(0)
        self.detail_text.clear()
        self.hex_view.clear()


# ---------------- 主窗口 ----------------
class MainWindow(QtWidgets.QMainWindow):
    def __init__(self, background=False):
        super().__init__()
        self.background = bool(background)
        self._quitting = False
        self.bridge = Bridge()
        self.bridge.log.connect(self.append_log)
        self.bridge.ipv6.connect(self.on_ipv6_changed)
        self.manager = TunnelManager(
            self.bridge.log.emit, self.bridge.packet.emit, self.bridge.ipv6.emit)
        self.settings = QtCore.QSettings("GeChuan", "GeChuan")
        self.manager.load_policy(self._load_policy())
        self.manager.load_rules(self._load_rules())
        self.monitor_detached = None
        self.windows_supported = self._is_windows_supported()

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(app_icon())
        self.resize(960, 680)
        self._setup_tray()

        self.stack = QtWidgets.QStackedWidget()
        self.setCentralWidget(self.stack)
        self.main_page = QtWidgets.QWidget()
        self.settings_page = QtWidgets.QWidget()
        self.error_page = QtWidgets.QWidget()
        self.stack.addWidget(self.main_page)
        self.stack.addWidget(self.settings_page)
        self.stack.addWidget(self.error_page)

        self._build_main_ui()
        self._build_settings_ui()
        self._build_error_ui()
        self._refresh_table()
        self._update_network_settings()

        always_on_top = setting_bool(self.settings.value("always_on_top"), False)
        self.always_on_top = always_on_top
        self.top_check.setChecked(always_on_top)
        self.autostart_check.setChecked(is_autostart_enabled())
        if is_autostart_enabled():
            try:
                set_autostart(True)
            except OSError:
                pass

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._refresh_table)
        self.timer.start(1500)
        if not self.windows_supported:
            self.error_title_label.setText("当前系统版本不受支持")
            self.error_detail.setText(
                "隔川 Win10 兼容版需要 Windows 10 1809（内部版本 17763）及以上 64 位系统。\n"
                "请升级 Windows 后再启动本工具。")
            self.stack.setCurrentWidget(self.error_page)
        else:
            self.stack.setCurrentWidget(self.main_page if self.manager.ipv6 else self.error_page)
            if self.manager.ipv6:
                self.manager.start_auto_rules()

    def _setup_tray(self):
        self.tray = QtWidgets.QSystemTrayIcon(self)
        self.tray.setIcon(app_icon())
        self.tray.setToolTip(f"{APP_NAME}：转发规则在后台运行")
        menu = QtWidgets.QMenu()
        show_action = menu.addAction("显示主窗口")
        quit_action = menu.addAction("退出隔川")
        show_action.triggered.connect(self.show_window)
        quit_action.triggered.connect(self.quit_app)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._tray_activated)
        self.tray.show()

    def _tray_activated(self, reason):
        if reason in (QtWidgets.QSystemTrayIcon.DoubleClick,
                      QtWidgets.QSystemTrayIcon.Trigger):
            self.show_window()

    def show_window(self):
        self.manager.refresh_ipv6()
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.setFocus()

    def on_ipv6_changed(self, address):
        self.ipv6_edit.setText(address or "未检测到公网 IPv6")
        self._update_network_settings()
        if address:
            if self.stack.currentWidget() is self.error_page:
                self.stack.setCurrentWidget(self.main_page)
                self.manager.start_auto_rules()
        elif self.stack.currentWidget() is self.main_page:
            self.stack.setCurrentWidget(self.error_page)
            self.manager.stop_all()
        self._refresh_table()

    def quit_app(self):
        self._quitting = True
        self.close()

    # ---- 页面构建 ----
    def _page_header(self, title, back=False):
        layout = QtWidgets.QHBoxLayout()
        if back:
            back_btn = QtWidgets.QToolButton()
            back_btn.setText("←")
            back_btn.setObjectName("navButton")
            back_btn.setToolTip("返回主界面")
            back_btn.setCursor(QtCore.Qt.PointingHandCursor)
            back_btn.clicked.connect(self.show_main)
            layout.addWidget(back_btn)
        else:
            settings_btn = QtWidgets.QToolButton()
            settings_btn.setText("⚙")
            settings_btn.setObjectName("navButton")
            settings_btn.setToolTip("设置")
            settings_btn.setCursor(QtCore.Qt.PointingHandCursor)
            settings_btn.clicked.connect(self.show_settings)
            layout.addWidget(settings_btn)
        label = QtWidgets.QLabel(title)
        label.setObjectName("pageTitle")
        layout.addWidget(label)
        layout.addStretch(1)
        return layout

    def _build_main_ui(self):
        root = QtWidgets.QVBoxLayout(self.main_page)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        left = QtWidgets.QWidget()
        left_layout = QtWidgets.QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(12)

        self.monitor_panel = MonitorPanel(self.manager, self.bridge)
        self.monitor_panel.detachRequested.connect(self.detach_monitor)
        self.monitor_panel.fullscreenRequested.connect(self.toggle_monitor_fullscreen)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        self.main_splitter = splitter
        splitter.addWidget(left)
        splitter.addWidget(self.monitor_panel)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        self.monitor_panel.hide()
        root.addWidget(splitter)

        # 顶部：设置齿轮、标题、IPv6 地址栏
        top = self._page_header("隔川")
        top.addSpacing(8)
        top.addWidget(QtWidgets.QLabel("本机公网 IPv6："))
        self.ipv6_edit = QtWidgets.QLineEdit(self.manager.ipv6 or "未检测到公网 IPv6")
        self.ipv6_edit.setReadOnly(True)
        top.addWidget(self.ipv6_edit, 1)
        copy_btn = QtWidgets.QPushButton("复制")
        copy_btn.setObjectName("ghost")
        copy_btn.clicked.connect(self.copy_ipv6)
        refresh_btn = QtWidgets.QPushButton("刷新检测")
        refresh_btn.setObjectName("ghost")
        refresh_btn.clicked.connect(self.refresh_ipv6)
        top.addWidget(copy_btn)
        top.addWidget(refresh_btn)
        left_layout.addLayout(top)

        # 按钮工具栏
        bar = QtWidgets.QHBoxLayout()
        bar.setSpacing(8)
        self.add_btn = QtWidgets.QPushButton("＋ 添加转发规则")
        self.add_btn.setObjectName("primary")
        self.add_btn.clicked.connect(self.on_add)
        self.monitor_btn = QtWidgets.QPushButton("端口监视器")
        self.monitor_btn.setCheckable(True)
        self.monitor_btn.setObjectName("checkable")
        self.monitor_btn.clicked.connect(self.toggle_monitor)
        bar.addWidget(self.add_btn)
        bar.addWidget(self.monitor_btn)
        bar.addSpacing(12)

        start_btn = QtWidgets.QPushButton("启动选中")
        stop_btn = QtWidgets.QPushButton("停止选中")
        del_btn = QtWidgets.QPushButton("删除选中")
        start_all_btn = QtWidgets.QPushButton("全部启动")
        stop_all_btn = QtWidgets.QPushButton("全部停止")
        copy_addr_btn = QtWidgets.QPushButton("复制公网地址")
        start_btn.setObjectName("success")
        start_all_btn.setObjectName("success")
        stop_btn.setObjectName("warning")
        stop_all_btn.setObjectName("warning")
        del_btn.setObjectName("danger")
        copy_addr_btn.setObjectName("ghost")
        start_btn.clicked.connect(lambda: self.on_toggle(True))
        stop_btn.clicked.connect(lambda: self.on_toggle(False))
        del_btn.clicked.connect(self.on_remove)
        start_all_btn.clicked.connect(self.on_start_all)
        stop_all_btn.clicked.connect(self.on_stop_all)
        copy_addr_btn.clicked.connect(self.copy_selected)
        for b in (start_btn, stop_btn, del_btn, start_all_btn,
                  stop_all_btn, copy_addr_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        left_layout.addLayout(bar)

        # 规则表格
        self.table = QtWidgets.QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["名称", "公网访问地址 (IPv6)", "转发到本机", "状态", "连接数"])
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_rule_context_menu)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QtWidgets.QHeaderView.Stretch)
        for i in (2, 3, 4):
            header.setSectionResizeMode(i, QtWidgets.QHeaderView.ResizeToContents)
        left_layout.addWidget(self.table, 1)

        # 日志
        log_frame = QtWidgets.QGroupBox("日志")
        log_layout = QtWidgets.QVBoxLayout(log_frame)
        self.logbox = QtWidgets.QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumBlockCount(2000)
        log_layout.addWidget(self.logbox)
        left_layout.addWidget(log_frame, 1)

    def _build_settings_ui(self):
        root = QtWidgets.QVBoxLayout(self.settings_page)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(14)
        root.addLayout(self._page_header("设置", back=True))

        body = QtWidgets.QHBoxLayout()
        body.setSpacing(16)
        self.settings_nav = QtWidgets.QListWidget()
        self.settings_nav.setObjectName("settingsNav")
        self.settings_nav.setFixedWidth(150)
        self.settings_nav.addItems(["常规设置", "网络设置", "关于软件"])
        self.settings_nav.setCurrentRow(0)
        body.addWidget(self.settings_nav)

        self.settings_stack = QtWidgets.QStackedWidget()
        self.settings_nav.currentRowChanged.connect(self.settings_stack.setCurrentIndex)
        self.settings_stack.addWidget(self._general_settings_page())
        self.settings_stack.addWidget(self._network_settings_page())
        self.settings_stack.addWidget(self._about_settings_page())
        body.addWidget(self.settings_stack, 1)
        root.addLayout(body, 1)

    def _general_settings_page(self):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(14)

        startup_group = QtWidgets.QGroupBox("启动")
        startup_layout = QtWidgets.QVBoxLayout(startup_group)
        self.autostart_check = QtWidgets.QCheckBox("开机自动启动隔川")
        self.autostart_check.toggled.connect(self.on_autostart_changed)
        startup_layout.addWidget(self.autostart_check)
        startup_hint = QtWidgets.QLabel("登录 Windows 后后台隐藏运行，并自动恢复已保存规则；启动项仅对当前用户生效。")
        startup_hint.setObjectName("hint")
        startup_hint.setWordWrap(True)
        startup_layout.addWidget(startup_hint)
        layout.addWidget(startup_group)

        window_group = QtWidgets.QGroupBox("窗口")
        window_layout = QtWidgets.QVBoxLayout(window_group)
        self.top_check = QtWidgets.QCheckBox("窗口始终显示在其他应用窗口之上")
        self.top_check.toggled.connect(self.on_always_on_top_changed)
        window_layout.addWidget(self.top_check)
        top_hint = QtWidgets.QLabel("开启后，切换到浏览器、游戏或其他软件时，隔川仍保持在最前端。")
        top_hint.setObjectName("hint")
        top_hint.setWordWrap(True)
        window_layout.addWidget(top_hint)
        layout.addWidget(window_group)
        layout.addStretch(1)
        return page

    def _network_settings_page(self):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(14)
        group = QtWidgets.QGroupBox("IPv6 状态")
        form = QtWidgets.QFormLayout(group)
        self.network_status_label = QtWidgets.QLabel()
        form.addRow("检测结果：", self.network_status_label)
        self.network_address_edit = QtWidgets.QLineEdit()
        self.network_address_edit.setReadOnly(True)
        form.addRow("公网地址：", self.network_address_edit)
        detect_btn = QtWidgets.QPushButton("重新检测 IPv6")
        detect_btn.setObjectName("primary")
        detect_btn.clicked.connect(self.refresh_ipv6)
        form.addRow("", detect_btn)
        layout.addWidget(group)
        hint = QtWidgets.QLabel(
            "启动时会自动检测稳定的公网 IPv6。没有可用地址时，软件会显示错误页；"
            "检测成功后才会进入转发主界面。对外访问还需光猫或路由器放行 IPv6 入站端口。")
        hint.setObjectName("hint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        layout.addStretch(1)
        return page

    def _about_settings_page(self):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 4, 4)
        group = QtWidgets.QGroupBox("软件信息")
        form = QtWidgets.QFormLayout(group)
        form.addRow("名称：", QtWidgets.QLabel(APP_NAME))
        form.addRow("版本：", QtWidgets.QLabel(APP_VERSION))
        form.addRow("技术：", QtWidgets.QLabel("Python · PySide6 · IPv6 TCP 转发"))
        form.addRow("兼容：", QtWidgets.QLabel("Windows 10 1809（17763）及以上 64 位"))
        repo = QtWidgets.QLabel('<a href="https://github.com/jbrpy/gechuan">github.com/jbrpy/gechuan</a>')
        repo.setOpenExternalLinks(True)
        form.addRow("项目：", repo)
        layout.addWidget(group)
        license_label = QtWidgets.QLabel("开源许可：MIT License")
        license_label.setObjectName("hint")
        layout.addWidget(license_label)
        layout.addStretch(1)
        return page

    def _build_error_ui(self):
        outer = QtWidgets.QVBoxLayout(self.error_page)
        outer.setContentsMargins(40, 40, 40, 40)
        outer.addStretch(1)
        center = QtWidgets.QVBoxLayout()
        center.setSpacing(16)

        icon = QtWidgets.QLabel("!")
        icon.setObjectName("errorIcon")
        icon.setAlignment(QtCore.Qt.AlignCenter)
        center.addWidget(icon)
        self.error_title_label = QtWidgets.QLabel("当前无法使用公网 IPv6")
        self.error_title_label.setObjectName("errorTitle")
        self.error_title_label.setAlignment(QtCore.Qt.AlignCenter)
        center.addWidget(self.error_title_label)
        self.error_detail = QtWidgets.QLabel(
            "没有检测到可用的公网 IPv6 地址，因此无法启动端口转发。\n"
            "请检查网卡是否启用 IPv6、宽带是否下发公网 IPv6，然后重新检测。")
        self.error_detail.setObjectName("hint")
        self.error_detail.setAlignment(QtCore.Qt.AlignCenter)
        self.error_detail.setWordWrap(True)
        center.addWidget(self.error_detail)

        buttons = QtWidgets.QHBoxLayout()
        buttons.addStretch(1)
        retry_btn = QtWidgets.QPushButton("重新检测")
        retry_btn.setObjectName("primary")
        retry_btn.clicked.connect(self.retry_ipv6)
        quit_btn = QtWidgets.QPushButton("退出软件")
        quit_btn.clicked.connect(self.close)
        buttons.addWidget(retry_btn)
        buttons.addWidget(quit_btn)
        buttons.addStretch(1)
        center.addLayout(buttons)
        outer.addLayout(center)
        outer.addStretch(1)

    @staticmethod
    def _is_windows_supported():
        if sys.platform != "win32":
            return True
        version = sys.getwindowsversion()
        return version.major >= 10 and version.build >= MIN_WINDOWS_BUILD

    # ---- 页面导航 ----
    def show_settings(self):
        self._update_network_settings()
        self.stack.setCurrentWidget(self.settings_page)

    def show_main(self):
        self.stack.setCurrentWidget(self.main_page if self.manager.ipv6 else self.error_page)

    def retry_ipv6(self):
        if not self.windows_supported:
            return
        self.manager.refresh_ipv6()
        self.on_ipv6_changed(self.manager.ipv6)
        if not self.manager.ipv6:
            self.error_detail.setText(
                "重新检测后仍未找到可用的公网 IPv6 地址。\n"
                "请确认网卡已启用 IPv6，并联系宽带运营商确认是否提供公网 IPv6。")

    # ---- 设置处理 ----
    def on_always_on_top_changed(self, enabled):
        self.settings.setValue("always_on_top", enabled)
        self.apply_always_on_top(enabled)

    def apply_always_on_top(self, enabled):
        """同步 Qt 原生置顶标志，再用 Win32 兜底保证实际置顶位生效。"""
        self.always_on_top = enabled
        self.setWindowFlag(QtCore.Qt.WindowStaysOnTopHint, enabled)
        if self.isVisible():
            self.show()
        set_window_topmost(self.winId(), enabled)

    def on_autostart_changed(self, enabled):
        try:
            set_autostart(enabled)
            self.settings.setValue("autostart", enabled)
        except OSError as e:
            self.autostart_check.blockSignals(True)
            self.autostart_check.setChecked(not enabled)
            self.autostart_check.blockSignals(False)
            QtWidgets.QMessageBox.warning(self, "设置失败", f"无法修改开机启动项：{e}")

    def _load_policy(self):
        raw = self.settings.value("policy", "")
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except Exception:
            return {}

    def _save_policy(self):
        self.settings.setValue("policy", json.dumps(
            self.manager.policy_payload(), ensure_ascii=False))

    def _load_rules(self):
        raw = self.settings.value("rules", "")
        if not raw:
            return []
        try:
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_rules(self):
        self.settings.setValue("rules", json.dumps(
            self.manager.rule_payload(), ensure_ascii=False))

    def toggle_monitor(self):
        visible = self.monitor_btn.isChecked()
        self.monitor_panel.setVisible(visible)
        if visible:
            self.monitor_panel.refresh_ports()

    def detach_monitor(self):
        if self.monitor_detached is not None:
            self.monitor_detached.raise_()
            self.monitor_detached.activateWindow()
            return
        self.monitor_parent = self.monitor_panel.parentWidget()
        dlg = QtWidgets.QDialog(self)
        dlg.setWindowTitle("隔川端口监视器")
        dlg.resize(760, 780)
        layout = QtWidgets.QVBoxLayout(dlg)
        layout.setContentsMargins(0, 0, 0, 0)
        self.monitor_panel.setParent(dlg)
        layout.addWidget(self.monitor_panel)
        self.monitor_detached = dlg
        dlg.finished.connect(self.attach_monitor)
        dlg.show()

    def attach_monitor(self):
        if self.monitor_detached is None:
            return
        self.monitor_panel.setParent(self.monitor_parent)
        self.monitor_panel.show()
        self.monitor_detached = None

    def toggle_monitor_fullscreen(self):
        target = self.monitor_detached or self
        if target.isFullScreen():
            target.showNormal()
        else:
            target.showFullScreen()

    def _update_network_settings(self):
        available = bool(self.manager.ipv6)
        self.network_status_label.setText("可用" if available else "不可用")
        self.network_status_label.setStyleSheet(
            "color: #15803d; font-weight: 600;" if available
            else "color: #dc2626; font-weight: 600;")
        self.network_address_edit.setText(self.manager.ipv6 or "未检测到公网 IPv6")

    # ---- 转发辅助 ----
    def _selected_ep(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 1)
        return item.data(QtCore.Qt.UserRole) if item is not None else None

    def append_log(self, msg):
        self.logbox.appendPlainText(msg)

    # ---- 转发事件 ----
    def show_rule_context_menu(self, pos):
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        self.table.selectRow(index.row())
        ep = self._selected_ep()
        if ep is None:
            return
        rule = self.manager.rules.get(ep)
        running = bool(rule and rule.running)

        menu = QtWidgets.QMenu(self)
        start_action = menu.addAction("停止选中" if running else "启动选中")
        property_action = menu.addAction("属性")
        copy_action = menu.addAction("复制公网地址")
        menu.addSeparator()
        delete_action = menu.addAction("删除选中")

        start_action.triggered.connect(lambda: self.on_toggle(not running))
        property_action.triggered.connect(self.on_properties)
        copy_action.triggered.connect(self.copy_selected)
        delete_action.triggered.connect(self.on_remove)

        row_rect = self.table.visualRect(index)
        menu_pos = self.table.viewport().mapToGlobal(row_rect.bottomLeft())
        menu.exec(menu_pos)

    def on_properties(self):
        ep = self._selected_ep()
        if ep is None:
            return
        rule = self.manager.rules.get(ep)
        if not rule:
            return
        dlg = PropertyDialog(self, self.manager, rule)
        if dlg.exec() != QtWidgets.QDialog.Accepted:
            return
        name, host, dp, new_ep, auto_start = dlg.values()
        ok, msg = self.manager.update_rule(ep, name, host, dp, new_ep, auto_start)
        if not ok:
            QtWidgets.QMessageBox.critical(self, "保存失败", msg)
            return
        self._save_rules()
        self._refresh_table()

    def on_add(self):
        dlg = AddDialog(self)
        if dlg.exec() != QtWidgets.QDialog.Accepted:
            return
        name, host, dp, ep, auto_start = dlg.values()
        final_name = name.strip() or default_rule_name(self.manager.rules)
        ok, msg = self.manager.add_rule(ep, host, dp, auto_start, final_name)
        if not ok:
            QtWidgets.QMessageBox.critical(self, "添加失败", msg)
            return
        if not name.strip():
            QtWidgets.QMessageBox.information(
                self, "提示", f"未填写规则名称，已使用默认名称：{final_name}")
        ok, msg = self.manager.start_rule(ep)
        if not ok:
            self.manager.remove_rule(ep)
            QtWidgets.QMessageBox.critical(self, "启动失败", msg)
        self._save_rules()
        self._refresh_table()

    def on_toggle(self, start):
        ep = self._selected_ep()
        if ep is None:
            QtWidgets.QMessageBox.information(self, "提示", "请先在列表中选中一条规则")
            return
        if start:
            ok, msg = self.manager.start_rule(ep)
            if not ok:
                QtWidgets.QMessageBox.critical(self, "启动失败", msg)
        else:
            self.manager.stop_rule(ep)
        self._save_rules()
        self._refresh_table()

    def on_remove(self):
        ep = self._selected_ep()
        if ep is None:
            QtWidgets.QMessageBox.information(self, "提示", "请先在列表中选中一条规则")
            return
        ret = QtWidgets.QMessageBox.question(
            self, "确认", f"删除对外端口 {ep} 的转发规则？")
        if ret == QtWidgets.QMessageBox.Yes:
            self.manager.remove_rule(ep)
            self._save_rules()
            self._refresh_table()

    def on_start_all(self):
        for ep in list(self.manager.rules):
            self.manager.start_rule(ep)
        self._save_rules()
        self._refresh_table()

    def on_stop_all(self):
        for ep in list(self.manager.rules):
            self.manager.stop_rule(ep)
        self._save_rules()
        self._refresh_table()

    def copy_ipv6(self):
        QtGui.QGuiApplication.clipboard().setText(self.ipv6_edit.text())

    def copy_selected(self):
        row = self.table.currentRow()
        if row >= 0:
            QtGui.QGuiApplication.clipboard().setText(self.table.item(row, 1).text())

    def refresh_ipv6(self):
        self.manager.refresh_ipv6()
        self.on_ipv6_changed(self.manager.ipv6)

    # ---- 表格刷新（保留选中） ----
    def _refresh_table(self):
        selected = self._selected_ep()
        self.monitor_panel.refresh_ports()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for ep, rule in sorted(self.manager.rules.items()):
            row = self.table.rowCount()
            self.table.insertRow(row)
            pub = f"[{self.manager.ipv6}]:{ep}" if self.manager.ipv6 else f"[无IPv6]:{ep}"
            cells = [
                QtWidgets.QTableWidgetItem(rule.name),
                QtWidgets.QTableWidgetItem(pub),
                QtWidgets.QTableWidgetItem(f"{rule.dst_host}:{rule.dst_port}"),
                QtWidgets.QTableWidgetItem("运行中" if rule.running else "已停止"),
                QtWidgets.QTableWidgetItem(str(rule.active)),
            ]
            cells[1].setData(QtCore.Qt.UserRole, ep)
            cells[0].setToolTip(rule.name)
            for c in cells[1:]:
                c.setTextAlignment(QtCore.Qt.AlignVCenter | QtCore.Qt.AlignHCenter)
            for col, cell in enumerate(cells):
                self.table.setItem(row, col, cell)
            if ep == selected:
                self.table.selectRow(row)
        self.table.setSortingEnabled(True)

    def closeEvent(self, event):
        self._save_rules()
        self._save_policy()
        if not self._quitting and self.tray.isVisible() and QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
            return
        self.manager.shutdown()
        event.accept()


def _apply_style(app):
    app.setStyle("Fusion")
    app.setFont(QtGui.QFont("Microsoft YaHei UI", 10))
    checkmark = QtCore.QDir.fromNativeSeparators(resource_path("checkmark.png"))
    app.setStyleSheet("""
        * { font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif; }
        QMainWindow, QDialog, QStackedWidget, QWidget { background: #f3f6fb; color: #0f172a; }
        QLabel { color: #1e293b; font-size: 13px; }
        QLabel#pageTitle { font-size: 21px; font-weight: 700; color: #0f172a; letter-spacing: 0.2px; }
        QLabel#hint { color: #64748b; font-size: 12px; }
        QLabel#errorIcon {
            background: #fee2e2; color: #dc2626; border-radius: 32px;
            font-size: 36px; font-weight: 700; min-width: 64px; max-width: 64px;
            min-height: 64px; max-height: 64px;
        }
        QLabel#errorTitle { font-size: 24px; font-weight: 700; color: #b91c1c; }

        QToolButton#navButton {
            border: none; border-radius: 12px; background: #eaf1ff; color: #1d4ed8;
            font-family: "Segoe UI Symbol"; font-size: 21px; font-weight: 600;
            min-width: 40px; max-width: 40px; min-height: 40px; max-height: 40px;
        }
        QToolButton#navButton:hover { background: #dbeafe; color: #1e40af; }
        QToolButton#navButton:pressed { background: #bfdbfe; }

        QPushButton {
            font-size: 13px; font-weight: 600; min-height: 24px; padding: 8px 14px;
            border: none; border-radius: 10px; background: #64748b; color: #ffffff;
        }
        QPushButton:hover { background: #475569; }
        QPushButton:pressed { background: #334155; }
        QPushButton:disabled { background: #e2e8f0; color: #94a3b8; }
        QPushButton#primary { background: #2563eb; color: #ffffff; }
        QPushButton#primary:hover { background: #1d4ed8; }
        QPushButton#primary:pressed { background: #1e3a8a; }
        QPushButton#success { background: #16a34a; color: #ffffff; }
        QPushButton#success:hover { background: #15803d; }
        QPushButton#success:pressed { background: #14532d; }
        QPushButton#warning { background: #f59e0b; color: #ffffff; }
        QPushButton#warning:hover { background: #d97706; }
        QPushButton#warning:pressed { background: #b45309; }
        QPushButton#danger { background: #ef4444; color: #ffffff; }
        QPushButton#danger:hover { background: #dc2626; }
        QPushButton#danger:pressed { background: #b91c1c; }
        QPushButton#ghost { background: #64748b; color: #ffffff; }
        QPushButton#ghost:hover { background: #475569; }
        QPushButton#ghost:pressed { background: #334155; }
        QPushButton#checkable { background: #64748b; color: #ffffff; }
        QPushButton#checkable:checked, QPushButton#checkable:on {
            background: #2563eb; color: #ffffff; font-weight: 700;
        }

        QLineEdit {
            padding: 8px 11px; border: 1px solid #cbd5e1; border-radius: 9px;
            background: #ffffff; font-size: 13px; selection-background-color: #dbeafe;
        }
        QLineEdit:focus { border: 1.5px solid #2563eb; }
        QLineEdit:read-only { background: #f8fafc; color: #475569; }
        QPlainTextEdit {
            border: 1px solid #e2e8f0; border-radius: 9px; background: #ffffff; font-size: 13px;
            selection-background-color: #dbeafe;
        }
        QPlainTextEdit:focus { border-color: #2563eb; }

        QComboBox {
            padding: 8px 34px 8px 11px; border: 1px solid #cbd5e1; border-radius: 9px;
            background: #ffffff; font-size: 13px; min-height: 22px;
        }
        QComboBox:hover { border-color: #cbd5e1; }
        QComboBox:focus { border-color: #2563eb; }
        QComboBox::drop-down {
            subcontrol-origin: padding; subcontrol-position: right center; width: 28px; border: none;
            border-top-right-radius: 9px; border-bottom-right-radius: 9px;
        }
        QComboBox::down-arrow {
            width: 0; height: 0; border-left: 5px solid transparent; border-right: 5px solid transparent;
            border-top: 6px solid #64748b;
        }
        QComboBox QAbstractItemView {
            background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 4px;
            selection-background-color: #dbeafe; selection-color: #0f172a;
        }

        QTableWidget {
            border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;
            alternate-background-color: #f8fafc; gridline-color: #edf1f7; font-size: 13px;
        }
        QTableWidget::item { padding: 8px 10px; }
        QTableWidget::item:hover { background: #f1f5f9; }
        QTableWidget::item:selected { background: #dbeafe; color: #0f172a; }
        QHeaderView::section {
            background: #f1f5f9; padding: 9px 10px; border: none; border-bottom: 1px solid #e2e8f0;
            border-right: 1px solid #edf1f7; font-weight: 600; color: #334155;
        }

        QListWidget#settingsNav {
            background: transparent; border: none; padding: 4px; outline: none; font-size: 14px;
        }
        QListWidget#settingsNav::item {
            background: #eef2f7; color: #334155; border-radius: 10px;
            padding: 12px 14px; margin: 5px 2px;
        }
        QListWidget#settingsNav::item:hover { background: #e0e7ff; color: #1d4ed8; }
        QListWidget#settingsNav::item:selected { background: #2563eb; color: #ffffff; font-weight: 700; }

        QCheckBox { font-size: 13px; spacing: 10px; padding: 5px 2px; }
        QCheckBox::indicator {
            width: 20px; height: 20px; border: 1.5px solid #cbd5e1; border-radius: 6px; background: #ffffff;
        }
        QCheckBox::indicator:hover { border-color: #2563eb; background: #f8fafc; }
        QCheckBox::indicator:checked {
            background: #2563eb; border: none; image: url("__CHECKMARK__");
        }
        QCheckBox::indicator:disabled { background: #e2e8f0; border-color: #cbd5e1; }

        QGroupBox {
            font-weight: 600; border: 1px solid #e2e8f0; border-radius: 12px;
            margin-top: 12px; padding-top: 14px; background: #ffffff; color: #334155;
        }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }

        QSplitter::handle { background: #e2e8f0; border-radius: 3px; margin: 4px 2px; }
        QSplitter::handle:horizontal { width: 6px; }
        QSplitter::handle:vertical { height: 6px; }

        QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
        QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 5px; min-height: 28px; }
        QScrollBar::handle:vertical:hover { background: #94a3b8; }
        QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
        QScrollBar::handle:horizontal { background: #cbd5e1; border-radius: 5px; min-width: 28px; }
        QScrollBar::handle:horizontal:hover { background: #94a3b8; }
        QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; border: none; background: transparent; }
        QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

        QToolTip { background: #0f172a; color: #ffffff; border: none; border-radius: 6px; padding: 6px 8px; }
        QMenuBar { background: #ffffff; color: #1e293b; }
        QMenu { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 6px; }
        QMenu::item { padding: 8px 18px; border-radius: 6px; }
        QMenu::item:selected { background: #dbeafe; color: #1d4ed8; }
        QFormLayout { font-size: 13px; }
        QScrollArea { border: none; }
    """.replace("__CHECKMARK__", checkmark))


def main():
    background = "--background" in sys.argv
    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName("GeChuan")
    app.setWindowIcon(app_icon())
    _apply_style(app)

    # 单实例：已有隔川在运行时，只向后台实例发送“显示主窗口”信号。
    socket = QtNetwork.QLocalSocket()
    socket.connectToServer(LOCAL_SERVER_NAME)
    if socket.waitForConnected(200):
        socket.write(b"show")
        socket.flush()
        socket.waitForBytesWritten(500)
        socket.disconnectFromServer()
        return

    QtNetwork.QLocalServer.removeServer(LOCAL_SERVER_NAME)
    local_server = QtNetwork.QLocalServer()
    local_server.listen(LOCAL_SERVER_NAME)

    win = MainWindow(background=background)

    def activate_existing():
        conn = local_server.nextPendingConnection()
        if conn is not None:
            conn.waitForReadyRead(100)
            conn.disconnectFromServer()
        win.show_window()

    local_server.newConnection.connect(activate_existing)
    win.apply_always_on_top(win.always_on_top)
    if background:
        win.hide()
    else:
        win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
