# 隔川 · GeChuan

**多端口 IPv6 → IPv4 TCP 端口转发工具（Qt 桌面端）**

把本机多个 IPv4 本地服务，通过公网 IPv6 地址暴露到公网，纯 IP 访问，不使用域名。

## 功能

- **多端口管理**：添加、启动、停止、删除多条转发规则，互不影响；可单独启停某一条。
- **IPv6 自动检测**：自动识别本机稳定的公网 IPv6（Link 后缀公开地址，避开会定期变化的临时隐私地址）。
- **端口映射**：对外 IPv6 端口可与本机端口相同，也可自定义；默认转发到 `127.0.0.1`。
- **状态可视**：列表展示公网访问地址、转发目标、运行状态、当前连接数；底部日志记录连接与异常。
- **防火墙联动**：启动规则时自动添加 Windows 入站规则，删除规则时清理。
- **无控制台窗口**：主程序与后台调用的 `powershell` / `netsh` 子进程均隐藏，不弹出黑窗；带自定义应用图标。

## 界面说明

- 主界面点击 **「＋ 添加转发规则」** 按钮，在弹窗中填写：
  - 本机地址（默认 `127.0.0.1`）
  - 本机端口（要暴露的本地服务端口）
  - 对外 IPv6 端口（留空则与本机端口相同）
- 在列表中单击任意一行即可选中，使用 **启动选中 / 停止选中** 单独控制；也可全部启动 / 全部停止。

## 环境要求

- Windows 10 / 11（64 位）
- 本机宽带已下发公网 IPv6
- 运行需要管理员权限（用于添加防火墙入站规则）

## 从源码运行

依赖：Python 3.13、PySide6

```bash
pip install PySide6
python src/ipv6_tunnel_qt.py
```

## 打包

打包额外依赖 Pillow（仅用于生成应用图标）。先生成图标，再打包：

### 0. 生成应用图标

```bash
python assets/make_icon.py
```

### 1. 生成无控制台 exe（PyInstaller）

```bash
python -m PyInstaller --noconfirm --clean --windowed --onedir --name GeChuan ^
  --icon assets\app.ico --add-data "assets\app.ico;." ^
  --distpath dist --workpath build src/ipv6_tunnel_qt.py
```

### 2. 生成安装包（Inno Setup）

编译 `installer/gechuan.iss`，产物输出到 `installer_output/`：

```bash
iscc installer\gechuan.iss
```

## 公网可达性说明

本工具只负责在本机监听 IPv6 并转发到本地 IPv4 服务。**外部能否访问到，还取决于上游光猫 / 路由器的 IPv6 入站防火墙是否放行对应端口**：

- 用另一台支持 IPv6 的设备（如关闭 WiFi 走移动数据的手机）连接 `[公网IPv6]:对外端口` 自测；
- 若不通，需在光猫后台关闭 IPv6 SPI 防火墙或放行对应入站端口。

## 安全提醒

被暴露的本地服务如果本身没有鉴权，任何拿到地址的人都可以访问。调试完毕请及时在工具中停止或删除对应规则。

## 许可

MIT License
