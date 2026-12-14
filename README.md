# PyMonitor IndexJS 版

PyMonitor 的 Node.js 版，单文件入口 `index.js`，功能与 Workers 版一致，另外支持 **MySQL 备份与恢复** 和 **MySQL 类型监控真检测**（直连 3306 端口）。

## 功能

- 军蓝界面、独立登录页、运行总览 2x2 统计卡、整体在线率环
- 监控类型：HTTP / HTTPS / TCP / PING / **MYSQL / MARIADB**（net socket 直连 host:3306）
- 有效状态码（默认 200-399，支持列表/范围/2xx）
- 搜索（实时过滤）、监控分组（先建分组再下拉选择）、故障事件详情
- 设置：字体大小滑杆、皮肤颜色滑杆、电报故障推送
- 支持 Web 网络功能（登录后通过本服务器访问网页）
- **MySQL 备份与恢复**：设置里一键备份到 MySQL、一键从 MySQL 恢复；每天自动备份一次；本地无数据启动时自动从 MySQL 恢复；未配置 MySQL 时用本地 `backup.json` 兜底
- JSON 备份导出 / 本地文件恢复 / 粘贴恢复
- 公开状态页 `/public`：只显示名称、在线状态、延迟和历史条，不外露网址等信息
- 删除二次确认；每分钟自动检测；故障/恢复电报推送

## 部署

需要 Node.js 18+。

```bash
npm install
ADMIN_PASSWORD=你的密码 npm start
```

打开 `http://localhost:3000`，用管理员密码登录。

### 环境变量

| 变量 | 说明 |
|---|---|
| `ADMIN_PASSWORD` | 管理员密码（必填） |
| `PORT` | 端口，默认 3000 |
| `MYSQL_URL` | MySQL 连接串，如 `mysql://user:pass@host:3306/db` |
| `MYSQL_HOST` / `MYSQL_PORT` / `MYSQL_USER` / `MYSQL_PASSWORD` / `MYSQL_DATABASE` | 不用连接串时分开填 |
| `TG_TOKEN` / `TG_CHAT` | 电报推送（可选，也可在设置里填） |

参考 `.env.example`。

### MySQL 备份说明

- 备份表 `pymonitor_backup` 会自动创建，每次备份插入一条完整数据（监控、分组、电报设置、故障事件）。
- 恢复取最新一条，覆盖当前数据。
- 本地数据存 `data.json`；没配 MySQL 时备份/恢复走本地 `backup.json`。

### MySQL 监控说明

添加监控时类型选 `MYSQL`，地址填 `host:3306`（整串 `mysql://账号:密码@host:3306` 粘进来也会自动只留主机:端口，账号密码不保存、不显示）。
