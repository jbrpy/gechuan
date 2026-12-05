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
import os
import socket
import subprocess
import sys
import threading

from PySide6 import QtCore, QtGui, QtWidgets

if sys.platform == "win32":
    import winreg

APP_VERSION = "1.1.0"
APP_NAME = "隔川 IPv6 转发工具"
LISTEN_HOST = "::"
FIREWALL_PREFIX = "IPv6Tunnel_"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "GeChuan"


def resource_path(rel):
    """兼容源码运行、PyInstaller onedir / onefile 的资源定位。"""
    bases = [getattr(sys, "_MEIPASS", None),
             os.path.dirname(os.path.abspath(__file__))]
    if getattr(sys, "frozen", False):
        bases.insert(0, os.path.dirname(sys.executable))
    for base in bases:
        if not base:
            continue
        for cand in (base, os.path.join(base, "_internal")):
            p = os.path.join(cand, rel)
            if os.path.exists(p):
                return p
    return os.path.join(bases[0] or ".", rel)


def app_icon():
    """加载应用图标，资源缺失时返回空图标（不影响运行）。"""
    return QtGui.QIcon(resource_path("app.ico"))


def setting_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).lower() in ("1", "true", "yes", "on")


def autostart_command():
    """生成当前程序的开机启动命令，兼容源码与打包程序。"""
    if getattr(sys, "frozen", False):
        return subprocess.list2cmdline([sys.executable])
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    interpreter = pythonw if os.path.exists(pythonw) else sys.executable
    return subprocess.list2cmdline([interpreter, os.path.abspath(__file__)])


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
    def __init__(self, ext_port, dst_host, dst_port):
        self.ext_port = ext_port
        self.dst_host = dst_host
        self.dst_port = dst_port
        self.running = False
        self.sock = None
        self.accept_thread = None
        self.active = 0
        self.lock = threading.Lock()
        self.last_error = ""

    def inc(self):
        with self.lock:
            self.active += 1

    def dec(self):
        with self.lock:
            self.active = max(0, self.active - 1)


class Bridge(QtCore.QObject):
    """跨线程日志信号：子线程通过它把日志发到 GUI 线程。"""
    log = QtCore.Signal(str)


class TunnelManager:
    def __init__(self, log_cb):
        self.rules = {}
        self.lock = threading.Lock()
        self.log_cb = log_cb
        self.ipv6 = self.detect_ipv6()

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
    def detect_ipv6():
        """返回稳定的公网 IPv6；没有可用公网地址时返回空字符串。"""
        try:
            ps = (
                '$a = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | '
                'Where-Object {$_.IPAddress -notlike "fe80*" -and '
                '$_.IPAddress -notlike "fc*" -and $_.IPAddress -notlike "fd*" -and '
                '$_.IPAddress -ne "::1" -and $_.AddressState -eq "Preferred"}; '
                '$l = $a | Where-Object {$_.SuffixOrigin -eq "Link" -and '
                '$_.PrefixOrigin -ne "WellKnown"}; '
                'if ($l) { ($l | Sort-Object InterfaceIndex | Select-Object -First 1).IPAddress } '
                'else { ($a | Sort-Object InterfaceIndex | Select-Object -First 1).IPAddress }'
            )
            rc, out, _ = TunnelManager._run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
            address = out.strip().splitlines()[0].strip() if out.strip() else ""
            if rc != 0 or not address:
                return ""
            ip = socket.inet_pton(socket.AF_INET6, address)
            # 仅接受全局单播地址，排除链路本地、ULA、回环等。
            return address if ip[0] & 0xE0 == 0x20 else ""
        except Exception:
            return ""

    # ---- 规则增删启停 ----
    def add_rule(self, ext_port, dst_host, dst_port):
        with self.lock:
            if ext_port in self.rules:
                return False, f"对外端口 {ext_port} 已存在"
            self.rules[ext_port] = Rule(ext_port, dst_host, dst_port)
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
            rule.inc()
            self.log(f"入站 {addr[0]}:{addr[1]}  ->  :{rule.ext_port}")
            threading.Thread(target=self._handle, args=(rule, client), daemon=True).start()
        self.log(f"停止监听 :{rule.ext_port}")

    def _handle(self, rule, client):
        upstream = None
        try:
            upstream = socket.create_connection(
                (rule.dst_host, rule.dst_port), timeout=10)
            t1 = threading.Thread(
                target=self._relay, args=(client, upstream), daemon=True)
            t2 = threading.Thread(
                target=self._relay, args=(upstream, client), daemon=True)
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

    @staticmethod
    def _relay(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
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


# ---------------- 添加规则对话框 ----------------
class AddDialog(QtWidgets.QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("添加转发规则")
        self.setModal(True)
        self.resize(360, 220)

        form = QtWidgets.QFormLayout(self)
        form.setLabelAlignment(QtCore.Qt.AlignRight)
        form.setSpacing(12)
        form.setContentsMargins(24, 24, 24, 16)

        self.dst_host_edit = QtWidgets.QLineEdit("127.0.0.1")
        self.dst_port_edit = QtWidgets.QLineEdit()
        self.dst_port_edit.setPlaceholderText("例如 8765")
        self.ext_port_edit = QtWidgets.QLineEdit()
        self.ext_port_edit.setPlaceholderText("留空则与本机端口相同")

        form.addRow("本机地址:", self.dst_host_edit)
        form.addRow("本机端口:", self.dst_port_edit)
        form.addRow("对外 IPv6 端口:", self.ext_port_edit)

        btns = QtWidgets.QDialogButtonBox(
            QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
        btns.button(QtWidgets.QDialogButtonBox.Ok).setText("添加并启动")
        btns.button(QtWidgets.QDialogButtonBox.Cancel).setText("取消")
        btns.accepted.connect(self.validate_and_accept)
        btns.rejected.connect(self.reject)
        form.addRow(btns)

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
        host = self.dst_host_edit.text().strip() or "127.0.0.1"
        ep_s = self.ext_port_edit.text().strip()
        ep = self._parse_port(ep_s) if ep_s else dp
        if not ep:
            QtWidgets.QMessageBox.warning(self, "提示", "对外端口需为 1-65535 的数字")
            return
        self._result = (host, dp, ep)
        self.accept()

    def values(self):
        return getattr(self, "_result", None)


# ---------------- 主窗口 ----------------
class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.bridge = Bridge()
        self.bridge.log.connect(self.append_log)
        self.manager = TunnelManager(self.bridge.log.emit)
        self.settings = QtCore.QSettings("GeChuan", "GeChuan")

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(app_icon())
        self.resize(960, 680)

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

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._refresh_table)
        self.timer.start(1500)
        self.stack.setCurrentWidget(self.main_page if self.manager.ipv6 else self.error_page)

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

        # 顶部：设置齿轮、标题、IPv6 地址栏
        top = self._page_header("隔川")
        top.addSpacing(8)
        top.addWidget(QtWidgets.QLabel("本机公网 IPv6："))
        self.ipv6_edit = QtWidgets.QLineEdit(self.manager.ipv6 or "未检测到公网 IPv6")
        self.ipv6_edit.setReadOnly(True)
        top.addWidget(self.ipv6_edit, 1)
        copy_btn = QtWidgets.QPushButton("复制")
        copy_btn.clicked.connect(self.copy_ipv6)
        refresh_btn = QtWidgets.QPushButton("刷新检测")
        refresh_btn.clicked.connect(self.refresh_ipv6)
        top.addWidget(copy_btn)
        top.addWidget(refresh_btn)
        root.addLayout(top)

        # 按钮工具栏
        bar = QtWidgets.QHBoxLayout()
        self.add_btn = QtWidgets.QPushButton("＋ 添加转发规则")
        self.add_btn.setObjectName("primary")
        self.add_btn.clicked.connect(self.on_add)
        bar.addWidget(self.add_btn)
        bar.addSpacing(12)

        start_btn = QtWidgets.QPushButton("启动选中")
        stop_btn = QtWidgets.QPushButton("停止选中")
        del_btn = QtWidgets.QPushButton("删除选中")
        start_all_btn = QtWidgets.QPushButton("全部启动")
        stop_all_btn = QtWidgets.QPushButton("全部停止")
        copy_addr_btn = QtWidgets.QPushButton("复制公网地址")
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
        root.addLayout(bar)

        # 规则表格
        self.table = QtWidgets.QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(
            ["公网访问地址 (IPv6)", "转发到本机", "状态", "连接数"])
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.Stretch)
        for i in (1, 2, 3):
            header.setSectionResizeMode(i, QtWidgets.QHeaderView.ResizeToContents)
        root.addWidget(self.table, 1)

        # 日志
        log_frame = QtWidgets.QGroupBox("日志")
        log_layout = QtWidgets.QVBoxLayout(log_frame)
        self.logbox = QtWidgets.QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumBlockCount(2000)
        log_layout.addWidget(self.logbox)
        root.addWidget(log_frame, 1)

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
        startup_hint = QtWidgets.QLabel("登录 Windows 后自动运行本工具，启动项仅对当前用户生效。")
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
        title = QtWidgets.QLabel("当前无法使用公网 IPv6")
        title.setObjectName("errorTitle")
        title.setAlignment(QtCore.Qt.AlignCenter)
        center.addWidget(title)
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

    # ---- 页面导航 ----
    def show_settings(self):
        self._update_network_settings()
        self.stack.setCurrentWidget(self.settings_page)

    def show_main(self):
        self.stack.setCurrentWidget(self.main_page if self.manager.ipv6 else self.error_page)

    def retry_ipv6(self):
        self.manager.ipv6 = self.manager.detect_ipv6()
        self.ipv6_edit.setText(self.manager.ipv6 or "未检测到公网 IPv6")
        self._update_network_settings()
        if self.manager.ipv6:
            self.stack.setCurrentWidget(self.main_page)
        else:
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
        item = self.table.item(row, 0)
        return item.data(QtCore.Qt.UserRole) if item is not None else None

    def append_log(self, msg):
        self.logbox.appendPlainText(msg)

    # ---- 转发事件 ----
    def on_add(self):
        dlg = AddDialog(self)
        if dlg.exec() != QtWidgets.QDialog.Accepted:
            return
        host, dp, ep = dlg.values()
        ok, msg = self.manager.add_rule(ep, host, dp)
        if not ok:
            QtWidgets.QMessageBox.critical(self, "添加失败", msg)
            return
        ok, msg = self.manager.start_rule(ep)
        if not ok:
            self.manager.remove_rule(ep)
            QtWidgets.QMessageBox.critical(self, "启动失败", msg)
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
            self._refresh_table()

    def on_start_all(self):
        for ep in list(self.manager.rules):
            self.manager.start_rule(ep)
        self._refresh_table()

    def on_stop_all(self):
        for ep in list(self.manager.rules):
            self.manager.stop_rule(ep)
        self._refresh_table()

    def copy_ipv6(self):
        QtGui.QGuiApplication.clipboard().setText(self.ipv6_edit.text())

    def copy_selected(self):
        row = self.table.currentRow()
        if row >= 0:
            QtGui.QGuiApplication.clipboard().setText(self.table.item(row, 0).text())

    def refresh_ipv6(self):
        self.manager.ipv6 = self.manager.detect_ipv6()
        self.ipv6_edit.setText(self.manager.ipv6 or "未检测到公网 IPv6")
        self._update_network_settings()
        if not self.manager.ipv6:
            self.stack.setCurrentWidget(self.error_page)
        self._refresh_table()

    # ---- 表格刷新（保留选中） ----
    def _refresh_table(self):
        selected = self._selected_ep()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for ep, rule in sorted(self.manager.rules.items()):
            row = self.table.rowCount()
            self.table.insertRow(row)
            pub = f"[{self.manager.ipv6}]:{ep}" if self.manager.ipv6 else f"[无IPv6]:{ep}"
            cells = [
                QtWidgets.QTableWidgetItem(pub),
                QtWidgets.QTableWidgetItem(f"{rule.dst_host}:{rule.dst_port}"),
                QtWidgets.QTableWidgetItem("运行中" if rule.running else "已停止"),
                QtWidgets.QTableWidgetItem(str(rule.active)),
            ]
            cells[0].setData(QtCore.Qt.UserRole, ep)
            for c in cells[1:]:
                c.setTextAlignment(QtCore.Qt.AlignVCenter | QtCore.Qt.AlignHCenter)
            for col, cell in enumerate(cells):
                self.table.setItem(row, col, cell)
            if ep == selected:
                self.table.selectRow(row)
        self.table.setSortingEnabled(True)

    def closeEvent(self, event):
        self.manager.stop_all()
        event.accept()


def _apply_style(app):
    app.setStyle("Fusion")
    app.setStyleSheet("""
        QMainWindow, QDialog, QStackedWidget, QWidget { background: #f5f6f8; }
        QLabel { color: #1f2430; }
        QLabel#pageTitle { font-size: 20px; font-weight: 700; }
        QLabel#hint { color: #64748b; font-size: 12px; }
        QLabel#errorIcon {
            background: #fee2e2; color: #dc2626; border-radius: 30px;
            font-size: 36px; font-weight: 700; min-width: 60px; max-width: 60px;
            min-height: 60px; max-height: 60px;
        }
        QLabel#errorTitle { font-size: 24px; font-weight: 700; color: #b91c1c; }
        QToolButton#navButton {
            border: 1px solid #d0d4dc; border-radius: 9px; background: #ffffff;
            color: #334155; font-family: "Segoe UI Symbol"; font-size: 22px;
            min-width: 36px; max-width: 36px; min-height: 36px; max-height: 36px;
        }
        QToolButton#navButton:hover { background: #eaf1ff; border-color: #2563eb; }
        QPushButton {
            padding: 8px 14px; border-radius: 8px;
            border: 1px solid #d0d4dc; background: #ffffff; color: #1f2430;
            font-size: 13px;
        }
        QPushButton:hover { background: #eef2f8; }
        QPushButton#primary {
            background: #2563eb; color: #ffffff; border: none; font-weight: 600;
        }
        QPushButton#primary:hover { background: #1d4ed8; }
        QLineEdit {
            padding: 8px 10px; border: 1px solid #c8cdd6; border-radius: 8px;
            background: #ffffff; font-size: 13px;
        }
        QLineEdit:focus { border: 1px solid #2563eb; }
        QTableWidget {
            border: 1px solid #e0e3ea; border-radius: 10px; background: #ffffff;
            gridline-color: #eceff3; font-size: 13px;
        }
        QHeaderView::section {
            background: #eef1f5; padding: 8px; border: none;
            border-right: 1px solid #e0e3ea; font-weight: 600;
        }
        QTableWidget::item:selected { background: #dbeafe; color: #1f2430; }
        QListWidget#settingsNav {
            border: 1px solid #e0e3ea; border-radius: 10px; background: #ffffff;
            padding: 8px; outline: none; font-size: 14px;
        }
        QListWidget#settingsNav::item { padding: 12px; border-radius: 7px; }
        QListWidget#settingsNav::item:selected { background: #2563eb; color: #ffffff; }
        QCheckBox { font-size: 14px; spacing: 8px; padding: 4px; }
        QCheckBox::indicator { width: 18px; height: 18px; }
        QGroupBox {
            font-weight: 600; border: 1px solid #e0e3ea; border-radius: 10px;
            margin-top: 10px; padding-top: 12px; background: #ffffff;
        }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        QPlainTextEdit { border: 1px solid #e0e3ea; border-radius: 8px; background: #ffffff; }
        QFormLayout { font-size: 13px; }
        QScrollArea { border: none; }
    """)


def main():
    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName("GeChuan")
    app.setWindowIcon(app_icon())
    _apply_style(app)
    win = MainWindow()
    win.show()
    win.apply_always_on_top(win.always_on_top)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
