# MsgDistill · 群聊消息脱水器

> 剥离低质量群聊的官腔、感叹号与情绪施压，定时输出冷淡客观的单行指令与高风险留证。

把班级群、工作群里刷屏的“收到”和满屏红点外包给自动化与大模型——平时彻底静音折叠原群，只在固定窗口收一份脱水日报和滴答清单待办。

**脱水前后对比：**

- **原群消息**：`辅导员：@所有人 请各班同学务必高度重视！！明天下午17:00前把附件表格填好发给班长，过期不候，后果自负！！！[文件] 信息统计.xlsx` + 后面 40 条 `收到`
- **脱水结果**：
  - 40 条“收到” → **静默丢弃**
  - 日报 & 滴答清单 → `[明天 17:00 前] 填写信息统计表并发给班长 | [文件] 信息统计.xlsx（请核对原群）`
  - 原始文本、发送人与时间戳 → **自动追加落盘至 `data/evidence/YYYY-MM.jsonl`**

---

## 安全边界与使用前提

- **严格只读，绝不自动回复**：代码库中不包含任何发消息接口，也不会向聊天客户端写入任何状态，避免模型幻觉或措辞不当留下把柄。
- **本仓代码无注入、不碰非官方协议**：**本仓库自身代码**仅将本地数据库快照复制到临时目录只读读取（用完自动销毁），不包含任何 DLL 注入、内存读取或第三方协议端逻辑；数据库只读密钥需用户自行使用外部工具导出并评估风险。
- **如实说明局限**：本机采集端依赖 Windows 桌面端登录同步，电脑关机期间不会实时拉取消息；建议在手机端将目标群设为“消息免打扰 + 折叠”（保留原生 `@我` 提醒兜底白昼急事），每天开机时由采集端自动补齐增量。

---

## 核心特性

1. **三档分级 + 代码层硬底线防漏**
   - **一级（水群/刷屏/无关转发）**：静默丢弃。
   - **二级（填表/签到/常规收集）**：去情绪压缩为 `[截止时间] + [具体动作] + [文件/链接]`。
   - **三级（高风险/越界/强制要求/单独 `@我`）**：日报标红高亮；仅当命中硬时效（当天/数小时内截止）时才破例即时邮件提醒。
   - **硬兜底机制**：白名单关键人、非纯文本消息（图片/文件/合并转发/小程序）及单独 `@我` 均在代码层标记 `never_drop=1`，即使模型漏判也会被强制捞回；同时区分“单独 `@我`”与高频滥用的“`@所有人`”，避免被群发废话刷屏。
2. **自动本地留证**：命中白名单、单独 `@我` 或高风险关键词时，原始记录立即以 JSONL 格式只追加落盘至 `data/evidence/YYYY-MM.jsonl`。
3. **极低资源与成本控制**
   - 单文件服务端 `firewall.py` 将 LLM 调用隔离在短生命周期子进程中执行，主进程常驻内存 `< 50 MiB`，1–2 GiB 低配云服务器可直接常驻。
   - 默认接入 DeepSeek（国内直连免代理，支持通过 `.env` 切换 Gemini 或任意 OpenAI 兼容接口），内置 `OFF_PEAK_ONLY=true` 错峰门禁，避开工作日高峰 `09:00-12:00` 与 `14:00-18:00`，默认在每晚 `22:00` 非高峰窗口批量汇总（各模型服务商具体分时计费以官方当前政策为准，汇总与避让时段均可在 `/admin` 热修改）；白昼急事核验则全天候放行，并采用两段式上下文补全（先取近 30 分钟前 3 条，信息不足时自动扩查至前 10 条）。
4. **零对接成本的日程闭环 & 移动端热配置**
   - 一套 SMTP 同时推送 HTML 日报邮件与**滴答清单邮件创建任务**（标题自动带截止时间供滴答清单识别）。
   - 内置移动端自适应 `/admin?token=...` 热配置页，随时增删监控群、改白名单、调汇总时间，无需 SSH 或重启；`start_collector.ps1` 支持自动拉起加密 SSH 隧道，服务端无需暴露公网端口。

---

## 目录说明

- `firewall.py`：云端单文件防火墙（FastAPI + SQLite + APScheduler + SMTP + `/admin` 热配置页）
- `collector.py`：Windows 本地只读增量采集端（支持临时目录 WAL 合并与 zstd 解压）
- `start_collector.ps1`：Windows 一键启动脚本（自动维护加密 SSH 隧道 + 60 秒增量轮询）
- `tests/test_firewall.py`：离线单元测试（使用临时目录与 Mock，不触网）

---

## 快速部署

> **前置条件**：Python 3.10+（Windows 与 Linux 服务端均需）；若启用本地到云端的免公网端口同步模式，本机需安装 OpenSSH 客户端。

### 1. 云端服务端（Linux VPS）

```bash
sudo mkdir -p /opt/msg_distill && sudo chown $USER:$USER /opt/msg_distill
git clone https://github.com/NSQX13579/msg-distill.git /opt/msg_distill
cd /opt/msg_distill

python3 -m venv venv
./venv/bin/pip install --no-cache-dir -r requirements.txt

cp .env.example .env
# 编辑 .env，填写 LLM_API_KEY、SMTP_*、USER_EMAIL、DIDA_EMAIL 以及 32 位随机 INGEST_TOKEN
chmod 600 .env

# 后台试运行（若配合 SSH 隧道，建议绑定 127.0.0.1；替换 <PORT> 为实际端口）
# 注：screen 适合快速试用；长期生产常驻建议改用 systemd 托管以防 VPS 重启后失联
screen -dmS msg_distill bash -c "cd /opt/msg_distill && ./venv/bin/uvicorn firewall:app --host 127.0.0.1 --port <PORT>"
```

端到端验收：

```bash
TOKEN="<你的32位INGEST_TOKEN>"
PORT="<你的服务端口>"
NOW_TS=$(date +%s)

# 模拟摄入 1 条水群 + 1 条白名单带文件施压通知
curl -sS -X POST "http://127.0.0.1:${PORT}/ingest" \
  -H "Content-Type: application/json" \
  -H "x-token: $TOKEN" \
  -d "[
    {\"group_name\":\"示例班级群\",\"sender\":\"普通同学\",\"msg_type\":\"text\",\"content\":\"收到\",\"ts\":${NOW_TS},\"at_me\":false},
    {\"group_name\":\"示例班级群\",\"sender\":\"辅导员\",\"msg_type\":\"file\",\"content\":\"[文件] 诚信承诺书.pdf 请所有人务必周五17:00前签字交齐，后果自负！！！\",\"ts\":$((NOW_TS + 1)),\"at_me\":false}
  ]"

# 立即触发一次脱水汇总（调试跳过高峰门禁加 ?force=true）
curl -sS -X POST "http://127.0.0.1:${PORT}/digest/run?force=true" -H "x-token: $TOKEN"
```

验收完成后，热配置页访问方式如下：
- **电脑端（绑定 `127.0.0.1` + SSH 隧道）**：通过 `start_collector.ps1` 或手动本地端口转发后，浏览器访问 `http://127.0.0.1:<LOCAL_PORT>/admin?token=<你的INGEST_TOKEN>`。
- **手机端访问**：服务端仅监听 `127.0.0.1` 时手机无法直连；如需从手机浏览器访问 `/admin`，请通过 HTTPS 反向代理（如 Nginx / Caddy）或内网组网（Tailscale / WireGuard）暴露。**严禁在公网使用明文 HTTP 暴露带 `?token=` 的地址**（该 Token 同时用于 `/ingest` 与 `/digest/run`，明文或反代访问日志均有泄露风险）。

### 2. Windows 本地只读采集端

1. **安装采集端依赖**：
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r collector-requirements.txt
   ```
2. **准备本地数据库只读密钥文件（`all_keys.json`）**：
   本项目自身不包含密钥提取或内存读取代码。请自行使用并评估外部开源工具（如 [TANGandXUE/wcdb-key-tool](https://github.com/TANGandXUE/wcdb-key-tool)），在本地导出个人账号的 `all_keys.json` 放到项目目录（或通过 `.env` 的 `WX_KEYS_FILE` 指定路径）。
3. **配置 `.env` 并试跑**：
   在 `.env` 中填入 `INGEST_TOKEN`、`WX_SSH_HOST`、`WX_FW_PORT`（以及可选 `WX_SSH_LOCAL_PORT`），先本地 `--dry-run` 验证解码结果，再通过 `start_collector.ps1` 启动后台隧道与增量同步：
   ```powershell
   # 仅本地预览采集结果，不推送云端
   .\.venv\Scripts\python.exe .\collector.py --dry-run --no-wait

   # 正式启动（自动拉起 SSH 隧道 + 等待回填稳定 + 60 秒轮询）
   .\start_collector.ps1
   ```

---

## 本地单元测试

```powershell
pip install -r requirements.txt
python -m unittest discover -s tests -v
```

---

## 免责声明与开源协议

本项目仅用于个人设备上的自有聊天记录备份、降噪筛选与日程管理，请勿用于任何违反平台协议或侵犯他人隐私的用途。

基于 [MIT License](./LICENSE) 开源。
