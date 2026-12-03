# msg-distill（群聊消息脱水器）

极简、低内存（目标 `< 50 MiB`）、严格只读的群聊消息情绪脱水与分级防火墙。通过代码层硬底线规则 + 大模型情绪脱水，将充满情绪施压、官腔和废话的群聊信息压缩为客观可执行的分级日报与滴答清单任务。

> **安全边界**：本项目严格只读，代码库中**不包含任何发送微信消息的功能**，也不会向微信写入任何操作。

---

## 核心特性

1. **单文件轻量服务 (`firewall.py`)**：仅依赖 `fastapi`、`uvicorn`、`openai`、`httpx`、`apscheduler`、`pydantic`（`OpenAI` 客户端按需在短生命周期子进程执行，保证主进程常驻内存 `< 50 MiB`）。
2. **默认接入 DeepSeek + 错峰策略**：
   - 默认走 DeepSeek OpenAI 兼容接口（`https://api.deepseek.com`，模型默认 `deepseek-flash`，也可通过 `.env` 设 `LLM_MODEL=deepseek-chat` 或切回 Gemini），国内云服务器直连无需代理。
   - **批量日报错峰低价**：默认开启 `off_peak_only=true`，避开北京时间工作日高峰 `09:00-12:00` 与 `14:00-18:00`，在每晚 `22:00` **5 折优惠时段** 批量脱水汇总（手动调试可加 `?force=true`）。
   - **白昼急事全天候核验**：命中 `(单独@我 / 白名单 / @所有人) + urgent_kw` 时支持全天候即时单条核验，且采用两段式上下文补全（默认带近 30 分钟前 3 条，若信息仍不全最多自动扩查至前 10 条），确认当天/数小时内硬截止才立刻邮件提醒。
3. **精准区分“单独 `@我`”与“群发 `@所有人`”**：
   - 仅单独 `@我`、白名单 `vip_senders` 与非纯文本（`[图片]`/`[文件]` 等）触发 `never_drop=1` 硬兜底防漏与自动留证（`./data/evidence/YYYY-MM.jsonl`）；
   - 高频滥用 `@所有人` 发的废话/寒暄不会被硬兜底捞回，照常在日报中由模型过滤丢弃。
4. **配套只读本地归档适配器 (`collector.py` / `start_collector.ps1`)**：
   - 仅提供只读本地归档适配，拷贝 `.db` + `-wal` 快照至临时目录配合用户自行导出的密钥读取历史归档，支持自动拉起加密 SSH 隧道（无需在公网暴露服务端口）并每 60 秒热拉取 `/api/groups` 增量同步。
5. **每日脱水汇总 & 滴答清单联动 & 移动端热配置**：
   - 剥离感叹号、官腔与施压语气输出分级 HTML 日报；若配置 `dida_email`，将 `tier_3` 与 `tier_2` 逐条发往滴答清单专属邮箱（标题格式 `截止时间 具体动作 #群名`）。
   - 通过 `/admin?token=...` 实时热修改监控群名、白名单、关键词、汇总时间、避让时段与邮箱。

---

## 本地测试与推送 GitHub

```powershell
# 1. 创建并激活本地虚拟环境
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. 安装最小依赖
pip install -r requirements.txt

# 3. 运行单元测试（使用临时目录与 Mock，不触网）
python -m unittest discover -s tests -v

# 4. 关联你的 GitHub 仓库并推送
git remote add origin https://github.com/<你的用户名>/<你的仓库名>.git
git push -u origin main
```

---

## Linux 云服务器独立部署（`/opt/wx_firewall/`）

```bash
# 1. 准备独立目录与虚拟环境
sudo mkdir -p /opt/wx_firewall && sudo chown $USER:$USER /opt/wx_firewall
cd /opt/wx_firewall
# 拉取代码或上传 firewall.py 与 requirements.txt

python3 -m venv venv
./venv/bin/pip install --no-cache-dir -r requirements.txt

# 2. 生成 32 位随机 INGEST_TOKEN 并配置 .env（权限 600）
cp .env.example .env
# 编辑 .env 填入 LLM_API_KEY(DeepSeek)、SMTP_*、USER_EMAIL、DIDA_EMAIL、INGEST_TOKEN 等
chmod 600 .env

# 3. 独立 screen 会话启动（将 <PORT> 替换为你的监听端口）
screen -dmS wx_fw bash -c "cd /opt/wx_firewall && ./venv/bin/uvicorn firewall:app --host 0.0.0.0 --port <PORT>"
```

### 端到端验收示例

```bash
TOKEN="<你的32位INGEST_TOKEN>"
PORT="<你的服务端口>"

# 1. 模拟摄入 2 条消息（普通同学水群 + 辅导员带截止时间的文件通知）
curl -sS -X POST "http://127.0.0.1:${PORT}/ingest" \
  -H "Content-Type: application/json" \
  -H "x-token: $TOKEN" \
  -d '[
    {"group_name":"示例班级群","sender":"普通同学","msg_type":"text","content":"收到","ts":1700000001,"at_me":false},
    {"group_name":"示例班级群","sender":"辅导员","msg_type":"file","content":"[文件] 期末诚信承诺书.pdf 请所有人务必周五17:00前签字交齐，后果自负！！！","ts":1700000002,"at_me":false}
  ]'

# 2. 手动触发一次脱水汇总（若在工作日高峰时段调试可加 ?force=true）
curl -sS -X POST "http://127.0.0.1:${PORT}/digest/run?force=true" -H "x-token: $TOKEN"
```

---

## 本地只读消息采集配置

云端服务本身不直接登录即时通讯账号，可通过以下任一方式将群消息只读送入 `POST /ingest`：

### 方式一：使用自带只读归档适配器（`collector.py`）

适用于已有本地 SQLite 归档目录与用户自行导出密钥映射文件（`all_keys.json`）的场景：

```powershell
# 1. 安装采集端依赖（本地运行，无需装到云端 VPS）
pip install -r collector-requirements.txt

# 2. 在本地 .env 填写对应配置
# - INGEST_TOKEN=<与服务端一致的密钥>
# - WX_FW_URL=http://127.0.0.1:<PORT>   # 或填写服务端公网地址
# - WX_KEYS_FILE=<你的 all_keys.json 路径>
# - WX_DB_DIR=<可选：本地归档 db_storage 路径，留空自动探测>
# 若走加密 SSH 隧道（无需公网开放服务端口），额外填写：
# - WX_SSH_HOST=<你的 ~/.ssh/config 主机别名>
# - WX_FW_PORT=<服务端监听端口>
# - WX_SSH_LOCAL_PORT=<本地隧道端口>

# 3. 本地试跑校验（不推送云端，可加 --stats-only 仅输出条数）
python collector.py --dry-run --no-wait --stats-only

# 4. 启动持续增量同步（每 60 秒热拉取 /api/groups 监控名单并同步新消息）
powershell -ExecutionPolicy Bypass -File .\start_collector.ps1
# 若已配置公网 WX_FW_URL 无需 SSH 隧道，也可直接运行：
# python collector.py --interval 60
```

### 方式二：接入自定义采集端 / 移动端通知转发

任意客户端（桌面自动化、安卓通知监听或 Webhook）只需定期向以下接口提交 JSON 数组即可接入全部脱水、留证与日报流程：

- **拉取监控群名单**：`GET <服务地址>/api/groups`（Header: `x-token: <INGEST_TOKEN>`）
- **上报群消息**：`POST <服务地址>/ingest`（Header: `x-token: <INGEST_TOKEN>`）
  - 字段：`group_name`、`sender`、`msg_type`（`text` / `image` / `file` / `forward` / `link` / `voice` / `video` / `miniprogram`）、`content`、`ts`、`at_me`（`bool`）、`at_all`（可选 `bool`）。
