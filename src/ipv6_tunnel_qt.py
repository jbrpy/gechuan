# -*- coding: utf-8 -*-
"""
多端口 IPv6 -> IPv4 TCP 转发工具（Qt / PySide6 版）
- 主界面只放「添加转发规则」按钮，点击弹出添加对话框
- 列表点击任意一行即可选中，「启动选中 / 停止选中」单独作用于该行
- 自动检测本机稳定公网 IPv6，纯 IP 暴露到公网，不使用域名

运行:
    python ipv6_tunnel_qt.py
需要管理员权限（添加 Windows 防火墙入站规则）。
"""
import os
import socket
import subprocess
import sys
import threading

from PySide6 import QtCore, QtGui, QtWidgets

LISTEN_HOST = "::"
FIREWALL_PREFIX = "IPv6Tunnel_"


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
    icon = QtGui.QIcon(resource_path("app.ico"))
    return icon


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
        """执行命令，字节输出按 replace 解码，避免中文系统 GBK 字节触发 UnicodeDecodeError。
        Windows 下隐藏控制台子进程窗口，避免弹出 PowerShell / netsh 黑窗。"""
        startupinfo = None
        creationflags = 0
        if sys.platform == "win32":
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0  # SW_HIDE
            creationflags = 0x08000000   # CREATE_NO_WINDOW
        p = subprocess.run(cmd, capture_output=True,
                           startupinfo=startupinfo, creationflags=creationflags)
        out = p.stdout.decode("utf-8", errors="replace")
        err = p.stderr.decode("utf-8", errors="replace")
        return p.returncode, out, err

    @staticmethod
    def detect_ipv6():
        try:
            ps = (
                '$a = Get-NetIPAddress -AddressFamily IPv6 | '
                'Where-Object {$_.IPAddress -notlike "fe80*" -and $_.IPAddress -ne "::1"}; '
                '$l = $a | Where-Object {$_.SuffixOrigin -eq "Link"}; '
                'if ($l) { ($l | Select-Object -First 1).IPAddress } '
                'else { ($a | Select-Object -First 1).IPAddress }'
            )
            rc, out, _ = TunnelManager._run(
                ["powershell", "-NoProfile", "-Command", ps])
            return out.strip() if rc == 0 else ""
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

        self.setWindowTitle("IPv6 多端口公网转发工具")
        self.setWindowIcon(app_icon())
        self.resize(960, 640)
        self._build_ui()
        self._refresh_table()

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._refresh_table)
        self.timer.start(1500)

    def _build_ui(self):
        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        root = QtWidgets.QVBoxLayout(central)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        # 顶部：IPv6 地址栏
        top = QtWidgets.QHBoxLayout()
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
        header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeToContents)
        root.addWidget(self.table, 1)

        # 日志
        log_frame = QtWidgets.QGroupBox("日志")
        log_layout = QtWidgets.QVBoxLayout(log_frame)
        self.logbox = QtWidgets.QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumBlockCount(2000)
        log_layout.addWidget(self.logbox)
        root.addWidget(log_frame, 1)

    # ---- 辅助 ----
    def _selected_ep(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        if item is None:
            return None
        return item.data(QtCore.Qt.UserRole)

    def append_log(self, msg):
        self.logbox.appendPlainText(msg)

    # ---- 事件 ----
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
        rule = self.manager.rules.get(ep)
        if not rule:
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
        if row < 0:
            return
        text = self.table.item(row, 0).text()
        QtGui.QGuiApplication.clipboard().setText(text)

    def refresh_ipv6(self):
        self.manager.ipv6 = self.manager.detect_ipv6()
        self.ipv6_edit.setText(self.manager.ipv6 or "未检测到公网 IPv6")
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
            target = f"{rule.dst_host}:{rule.dst_port}"
            status = "运行中" if rule.running else "已停止"
            cells = [
                QtWidgets.QTableWidgetItem(pub),
                QtWidgets.QTableWidgetItem(target),
                QtWidgets.QTableWidgetItem(status),
                QtWidgets.QTableWidgetItem(str(rule.active)),
            ]
            cells[0].setData(QtCore.Qt.UserRole, ep)
            for c in cells:
                c.setTextAlignment(QtCore.Qt.AlignVCenter | QtCore.Qt.AlignHCenter) \
                    if c is not cells[0] else None
            self.table.setItem(row, 0, cells[0])
            self.table.setItem(row, 1, cells[1])
            self.table.setItem(row, 2, cells[2])
            self.table.setItem(row, 3, cells[3])
            if ep == selected:
                self.table.selectRow(row)
        self.table.setSortingEnabled(True)

    def closeEvent(self, event):
        self.manager.stop_all()
        event.accept()


def _apply_style(app):
    app.setStyle("Fusion")
    app.setStyleSheet("""
        QMainWindow, QDialog { background: #f5f6f8; }
        QLabel { color: #1f2430; }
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
        QGroupBox { font-weight: 600; border: 1px solid #e0e3ea; border-radius: 10px; margin-top: 8px; }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        QPlainTextEdit { border: 1px solid #e0e3ea; border-radius: 8px; background: #ffffff; }
        QFormLayout { font-size: 13px; }
    """)


def main():
    app = QtWidgets.QApplication(sys.argv)
    app.setWindowIcon(app_icon())
    _apply_style(app)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
