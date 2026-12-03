import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime
from email.header import decode_header
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import firewall

OFF_PEAK_DT = datetime(2026, 12, 2, 22, 0, tzinfo=firewall.SHANGHAI_TZ)  # Wed 22:00
PEAK_DT = datetime(2026, 12, 2, 10, 30, tzinfo=firewall.SHANGHAI_TZ)     # Wed 10:30


def _decode_subject(msg) -> str:
    parts = decode_header(msg["Subject"])
    chunks = []
    for raw, enc in parts:
        if isinstance(raw, bytes):
            chunks.append(raw.decode(enc or "utf-8"))
        else:
            chunks.append(raw)
    return "".join(chunks)


class FakeSMTPSSL:
    sent_messages = []

    def __init__(self, host, port, timeout=30):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.logged_in = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        FakeSMTPSSL.sent_messages.append(msg)


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmpdir.name)
        FakeSMTPSSL.sent_messages = []
        self.env_patch = patch.dict(
            os.environ,
            {
                "WX_FW_DATA_DIR": str(self.data_dir),
                "INGEST_TOKEN": "test_token_32_chars_0123456789abcd",
                "LLM_PROVIDER": "deepseek",
                "LLM_API_KEY": "fake-deepseek-key",
                "LLM_MODEL": "deepseek-flash",
                "SMTP_HOST": "smtp.example.com",
                "SMTP_PORT": "465",
                "SMTP_USER": "bot@example.com",
                "SMTP_PASS": "smtp-secret",
                "USER_EMAIL": "me@example.com",
                "DIDA_EMAIL": "todo@mail.dida365.com",
                "WATCHED_GROUPS": "示例班级群,学院通知群",
                "VIP_SENDERS": "辅导员,张老师,班长",
            },
            clear=False,
        )
        self.env_patch.start()
        self.now_patch = patch("firewall.now_shanghai", return_value=OFF_PEAK_DT)
        self.now_patch.start()
        self.token = os.environ["INGEST_TOKEN"]
        self.client_cm = TestClient(firewall.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.now_patch.stop()
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def test_extract_json_object_variants(self):
        raw = '{"tier_3": [], "tier_2": [], "dropped_ids": [1]}'
        self.assertEqual(firewall.extract_json_object(raw)["dropped_ids"], [1])

        fenced = '这是结果：\n```json\n{"tier_3": [], "dropped_ids": [2]}\n```'
        self.assertEqual(firewall.extract_json_object(fenced)["dropped_ids"], [2])

        wrapped = '分析如下：{"is_urgent_tier3": true, "deadline": "今晚20:00"} 请查收'
        self.assertTrue(firewall.extract_json_object(wrapped)["is_urgent_tier3"])

    def test_resolve_llm_settings_deepseek_default_and_gemini_switch(self):
        with patch.dict(
            os.environ,
            {
                "LLM_PROVIDER": "",
                "LLM_API_KEY": "",
                "LLM_BASE_URL": "",
                "LLM_MODEL": "",
                "LLM_PROXY": "",
                "DEEPSEEK_API_KEY": "ds-key",
                "GEMINI_API_KEY": "",
            },
            clear=False,
        ):
            ds = firewall.resolve_llm_settings()
            self.assertEqual(ds["provider"], "deepseek")
            self.assertEqual(ds["api_key"], "ds-key")
            self.assertEqual(ds["base_url"], "https://api.deepseek.com")
            self.assertEqual(ds["model"], "deepseek-flash")
            self.assertEqual(ds["proxy"], "")

        with patch.dict(
            os.environ,
            {
                "LLM_PROVIDER": "",
                "LLM_API_KEY": "",
                "LLM_BASE_URL": "",
                "LLM_MODEL": "",
                "LLM_PROXY": "",
                "DEEPSEEK_API_KEY": "",
                "GEMINI_API_KEY": "gm-key",
                "GEMINI_PROXY": "http://proxy.example.invalid:8080",
            },
            clear=False,
        ):
            gm = firewall.resolve_llm_settings()
            self.assertEqual(gm["provider"], "gemini")
            self.assertEqual(gm["api_key"], "gm-key")
            self.assertEqual(
                gm["base_url"],
                "https://generativelanguage.googleapis.com/v1beta/openai/",
            )
            self.assertEqual(gm["model"], "gemini-2.5-flash")
            self.assertEqual(gm["proxy"], "http://proxy.example.invalid:8080")

    def test_is_off_peak_time_windows(self):
        cfg = firewall.load_config()
        # Weekday peak windows: 09:00-12:00, 14:00-18:00
        self.assertFalse(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 10, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertFalse(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 15, 0, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        # Weekday off-peak windows
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 8, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 12, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 22, 0, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        # Weekend (Saturday 10:30) is off-peak all day
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 5, 10, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )

    def test_auth_rejection(self):
        self.assertEqual(self.client.get("/api/groups").status_code, 401)
        self.assertEqual(
            self.client.get("/api/groups", headers={"x-token": "wrong"}).status_code,
            401,
        )
        self.assertEqual(self.client.post("/ingest", json=[]).status_code, 401)
        self.assertEqual(self.client.post("/digest/run").status_code, 401)
        self.assertEqual(self.client.get("/admin?token=wrong").status_code, 401)

    def test_ingest_dedup_hard_rules_and_evidence(self):
        payload = [
            {
                "group_name": "示例班级群",
                "sender": "普通同学A",
                "msg_type": "text",
                "content": "收到",
                "ts": 1700000001,
                "at_me": False,
            },
            {
                "group_name": "示例班级群",
                "sender": "辅导员-李老师",
                "msg_type": "text",
                "content": "[文件] 奖学金评定.pdf 请同学周三前完成签字确认",
                "ts": 1700000002,
                "at_me": False,
            },
            {
                "group_name": "学院通知群",
                "sender": "普通同学B",
                "msg_type": "image",
                "content": "看下群公告",
                "ts": 1700000003,
                "at_me": False,
            },
        ]

        res = self.client.post("/ingest", json=payload, headers={"x-token": self.token})
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["inserted"], 3)
        self.assertEqual(body["duplicates"], 0)
        self.assertEqual(body["evidence_saved"], 1)

        # Duplicate ingest should be ignored
        res_dup = self.client.post("/ingest", json=payload, headers={"x-token": self.token})
        self.assertEqual(res_dup.status_code, 200)
        self.assertEqual(res_dup.json()["inserted"], 0)
        self.assertEqual(res_dup.json()["duplicates"], 3)

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM messages ORDER BY id ASC").fetchall()
        conn.close()
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[0]["is_vip"], rows[0]["is_non_text"], rows[0]["never_drop"]), (0, 0, 0))
        self.assertEqual((rows[1]["is_vip"], rows[1]["is_non_text"], rows[1]["never_drop"]), (1, 1, 1))
        self.assertEqual((rows[2]["is_vip"], rows[2]["is_non_text"], rows[2]["never_drop"]), (0, 1, 1))

        evidence_files = list(firewall.get_evidence_dir().glob("*.jsonl"))
        self.assertEqual(len(evidence_files), 1)
        lines = evidence_files[0].read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        ev = json.loads(lines[0])
        self.assertEqual(ev["sender"], "辅导员-李老师")
        self.assertIn("签字", ev["matched_high_risk_kw"])

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_instant_tier3_alert_only_when_confirmed(self, mock_llm):
        # Case 1: urgent_kw + vip, but model says NOT same-day Tier-3 -> silent
        mock_llm.return_value = {
            "is_urgent_tier3": False,
            "deadline": "下周五",
            "action": "提交表",
            "reason": "非当天硬截止",
        }
        r1 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "学院通知群",
                    "sender": "张老师",
                    "msg_type": "text",
                    "content": "大家务必下周五前填一下表格",
                    "ts": 1700000100,
                    "at_me": False,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()["urgent_alerts_sent"], 0)
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 0)

        # Case 2: @me + urgent_kw and model confirms True -> emails user + dida
        mock_llm.return_value = {
            "is_urgent_tier3": True,
            "deadline": "今天18:00前",
            "action": "补交答辩PPT",
            "reason": "当天硬截止",
        }
        r2 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "助教",
                    "msg_type": "text",
                    "content": "@我 今天18点前务必补交答辩PPT，逾期取消资格",
                    "ts": 1700000101,
                    "at_me": True,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["urgent_alerts_sent"], 2)
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 2)
        subjects = [_decode_subject(m) for m in FakeSMTPSSL.sent_messages]
        self.assertIn("[三级紧急] 今天18:00前 补交答辩PPT #示例班级群", subjects)
        self.assertIn("今天18:00前 补交答辩PPT #示例班级群", subjects)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_peak_window_blocks_digest_but_allows_instant_urgent_check(self, mock_llm):
        mock_llm.side_effect = [
            {
                "is_urgent_tier3": False,
                "needs_more_context": False,
                "deadline": "今天17:00前",
                "action": "提交表格",
                "reason": "mock",
            },
            {
                "tier_3": [],
                "tier_2": [
                    {
                        "id": 1,
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "deadline": "今天17:00前",
                        "action": "提交表格",
                        "attachment": "无",
                        "line": "[今天17:00前] + [提交表格] + [无]",
                    }
                ],
                "dropped_ids": [],
            },
        ]

        with patch("firewall.now_shanghai", return_value=PEAK_DT):
            ingest_res = self.client.post(
                "/ingest",
                json=[
                    {
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "msg_type": "text",
                        "content": "紧急！今天17点前务必提交表格，违纪自负",
                        "ts": 1700000150,
                        "at_me": False,
                    }
                ],
                headers={"x-token": self.token},
            )
            self.assertEqual(ingest_res.status_code, 200)
            self.assertEqual(ingest_res.json()["inserted"], 1)
            self.assertEqual(ingest_res.json()["evidence_saved"], 1)
            self.assertEqual(ingest_res.json()["deferred_urgent_peak"], 0)
            # Instant check IS allowed during peak hours
            self.assertEqual(mock_llm.call_count, 1)

            # Batch daily digest is STILL blocked during peak hours unless ?force=true
            digest_blocked = self.client.post(
                "/digest/run", headers={"x-token": self.token}
            )
            self.assertEqual(digest_blocked.status_code, 200)
            self.assertEqual(digest_blocked.json()["status"], "deferred")
            self.assertEqual(digest_blocked.json()["reason"], "peak_pricing_window")
            self.assertEqual(mock_llm.call_count, 1)

            digest_forced = self.client.post(
                "/digest/run?force=true", headers={"x-token": self.token}
            )
            self.assertEqual(digest_forced.status_code, 200)
            self.assertEqual(digest_forced.json()["status"], "ok")
            self.assertEqual(digest_forced.json()["processed_count"], 1)
            self.assertEqual(mock_llm.call_count, 2)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_daily_digest_dehydration_fallback_and_processed_flag(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "收到",
                    "ts": 1700000201,
                    "at_me": False,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "file",
                    "content": "[文件] 综合测评确认表.xlsx 所有人必须周五17:00前提交，后果自负！！！",
                    "ts": 1700000202,
                    "at_me": False,
                },
                {
                    "group_name": "学院通知群",
                    "sender": "普通同学C",
                    "msg_type": "image",
                    "content": "[图片]",
                    "ts": 1700000203,
                    "at_me": False,
                },
            ],
            headers={"x-token": self.token},
        )

        mock_llm.return_value = {
            "tier_3": [],
            "tier_2": [
                {
                    "id": 2,
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "deadline": "周五17:00前",
                    "action": "提交综合测评确认表",
                    "attachment": "综合测评确认表.xlsx",
                    "line": "[周五17:00前] + [提交综合测评确认表] + [综合测评确认表.xlsx]",
                }
            ],
            "dropped_ids": [1, 3],
        }

        res = self.client.post("/digest/run", headers={"x-token": self.token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["processed_count"], 3)
        self.assertEqual(data["dropped_ids"], [1])
        self.assertEqual(len(data["fallback_items"]), 1)
        self.assertEqual(data["fallback_items"][0]["id"], 3)
        self.assertEqual(data["emails_sent"], 2)

        digest_mail = FakeSMTPSSL.sent_messages[0]
        dida_mail = FakeSMTPSSL.sent_messages[1]
        html_body = digest_mail.get_content()
        self.assertIn("【硬底线兜底 · 关键人/非纯文本防漏】", html_body)
        self.assertIn("[周五17:00前] + [提交综合测评确认表] + [综合测评确认表.xlsx]", html_body)
        self.assertEqual(
            _decode_subject(dida_mail),
            "周五17:00前 提交综合测评确认表 #示例班级群",
        )

        res_again = self.client.post("/digest/run", headers={"x-token": self.token})
        self.assertEqual(res_again.status_code, 200)
        self.assertEqual(res_again.json()["status"], "skipped")
        self.assertEqual(res_again.json()["reason"], "no_unprocessed_messages")

    def test_hot_config_reschedule_and_admin_html(self):
        groups_res = self.client.get("/api/groups", headers={"x-token": self.token})
        self.assertEqual(groups_res.status_code, 200)
        self.assertEqual(groups_res.json()["watched_groups"], ["示例班级群", "学院通知群"])

        bad_res = self.client.post(
            "/api/config",
            headers={"x-token": self.token},
            json={"peak_windows": ["9am-12pm"]},
        )
        self.assertEqual(bad_res.status_code, 422)

        update_res = self.client.post(
            "/api/config",
            headers={"x-token": self.token},
            json={
                "watched_groups": ["新监控群A", "新监控群B"],
                "vip_senders": ["班主任", "学院办"],
                "digest_time": "21:30",
                "off_peak_only": False,
                "peak_windows": ["09:00-12:00", "14:00-18:00"],
                "peak_weekdays_only": True,
            },
        )
        self.assertEqual(update_res.status_code, 200)
        self.assertEqual(update_res.json()["config"]["digest_time"], "21:30")
        self.assertFalse(update_res.json()["config"]["off_peak_only"])
        self.assertTrue(update_res.json()["is_off_peak_now"])

        groups_after = self.client.get("/api/groups", headers={"x-token": self.token})
        self.assertEqual(groups_after.json()["watched_groups"], ["新监控群A", "新监控群B"])

        job = firewall.scheduler.get_job(firewall.DAILY_DIGEST_JOB_ID)
        self.assertIsNotNone(job)
        self.assertIn("21:30", update_res.json()["next_run_time"])

        admin_res = self.client.get(f"/admin?token={self.token}")
        self.assertEqual(admin_res.status_code, 200)
        self.assertIn("保存并生效", admin_res.text)
        self.assertIn("立即测试汇总", admin_res.text)
        self.assertIn("新监控群A", admin_res.text)
        self.assertIn("deepseek / deepseek-flash", admin_res.text)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_at_all_does_not_force_never_drop_or_instant_alert(self, mock_llm):
        import collector

        # 1. Collector distinguishes @all vs personal @me
        _, _, _, at_me_1, at_all_1 = collector.parse_message(
            1, "wxid_other:\n@所有人 祝大家开心", "<msgsource><atuserlist>notify@all</atuserlist></msgsource>", "wxid_me"
        )
        self.assertFalse(at_me_1)
        self.assertTrue(at_all_1)

        _, _, _, at_me_2, at_all_2 = collector.parse_message(
            1, "wxid_other:\n@我 过来签字", "<msgsource><atuserlist>wxid_me</atuserlist></msgsource>", "wxid_me"
        )
        self.assertTrue(at_me_2)
        self.assertFalse(at_all_2)

        # 2. Firewall does NOT mark at_all noise as never_drop; urgent_kw+at_all checks silently
        mock_llm.return_value = {
            "is_urgent_tier3": False,
            "needs_more_context": False,
            "deadline": "无",
            "action": "无",
            "reason": "寒暄废话",
        }
        r_in = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "@所有人 祝大家周四开心",
                    "ts": 1700000900,
                    "at_me": False,
                    "at_all": True,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "@所有人 今天天气真好",
                    "ts": 1700000901,
                    "at_me": False,
                    "at_all": True,
                },
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r_in.status_code, 200)
        self.assertEqual(r_in.json()["evidence_saved"], 0)
        self.assertEqual(r_in.json()["urgent_alerts_sent"], 0)
        self.assertEqual(mock_llm.call_count, 1)  # only the msg matching urgent_kw ("今天")

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT at_me, at_all, never_drop FROM messages ORDER BY id ASC").fetchall()
        conn.close()
        self.assertEqual([(r["at_me"], r["at_all"], r["never_drop"]) for r in rows], [(0, 1, 0), (0, 1, 0)])

        # 3. Digest allows LLM to drop @all fluff without fallback rescue
        mock_llm.return_value = {"tier_3": [], "tier_2": [], "dropped_ids": [1, 2]}
        r_dig = self.client.post("/digest/run", headers={"x-token": self.token})
        self.assertEqual(r_dig.status_code, 200)
        self.assertEqual(r_dig.json()["dropped_ids"], [1, 2])
        self.assertEqual(r_dig.json()["fallback_items"], [])

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_instant_tier3_two_stage_context_expansion(self, mock_llm):
        base_ts = 1700001000
        # 5 preceding messages in same group (1st has real file/deadline, 2-5 are chatter)
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通助教",
                    "msg_type": "file",
                    "content": "[文件] 答辩顺序.pdf 请于今天16:00前确认",
                    "ts": base_ts,
                    "at_me": False,
                },
                {"group_name": "示例班级群", "sender": "同学A", "msg_type": "text", "content": "收到", "ts": base_ts + 10, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学B", "msg_type": "text", "content": "好的", "ts": base_ts + 20, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学C", "msg_type": "text", "content": "谢谢", "ts": base_ts + 30, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学D", "msg_type": "text", "content": "明白", "ts": base_ts + 40, "at_me": False},
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(mock_llm.call_count, 0)

        mock_llm.side_effect = [
            {
                "is_urgent_tier3": False,
                "needs_more_context": True,
                "deadline": "无",
                "action": "未知",
                "reason": "引用上方文件但前3条未见",
            },
            {
                "is_urgent_tier3": True,
                "needs_more_context": False,
                "deadline": "今天16:00前",
                "action": "确认答辩顺序",
                "reason": "结合扩展上下文确认硬截止",
            },
        ]

        r = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通班委",
                    "msg_type": "text",
                    "content": "@所有人 抓紧按上面文件确认，逾期后果自负",
                    "ts": base_ts + 60,
                    "at_me": False,
                    "at_all": True,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["urgent_alerts_sent"], 2)
        self.assertEqual(mock_llm.call_count, 2)

        first_user_prompt = mock_llm.call_args_list[0][0][1]
        second_user_prompt = mock_llm.call_args_list[1][0][1]
        self.assertNotIn("答辩顺序.pdf", first_user_prompt)
        self.assertIn("答辩顺序.pdf", second_user_prompt)

    def test_collector_pat_ignored_and_chatroom_protobuf_parsed(self):
        import collector

        # 1. Pat message (appmsg type=62) must be ignored
        pat_xml = '<msg><appmsg><type>62</type><title>"同学A" 拍了拍 "老师"</title></appmsg></msg>'
        _, mtype, content, at_me, at_all = collector.parse_message(49, pat_xml, "", "wxid_me")
        self.assertEqual(mtype, "ignore")
        self.assertEqual(content, "")
        self.assertFalse(at_me)
        self.assertFalse(at_all)

        # 2. Protobuf chat_room.ext_buffer parses wxid -> group card display name
        def _ld(fn: int, data: bytes) -> bytes:
            return bytes([(fn << 3) | 2, len(data)]) + data

        entry1 = _ld(1, b"wxid_teacher1") + _ld(2, "邓老师".encode("utf-8"))
        entry2 = _ld(1, b"wxid_stu2") + _ld(2, "张三".encode("utf-8"))
        ext_buf = _ld(1, entry1) + _ld(1, entry2)
        parsed = collector.parse_chatroom_ext_buffer(ext_buf)
        self.assertEqual(parsed, {"wxid_teacher1": "邓老师", "wxid_stu2": "张三"})

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_merged_ids_cover_never_drop_without_fallback(self, mock_llm):
        # Two consecutive VIP messages merged into one tier_2 item via merged_ids
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "text",
                    "content": "下周一之前把报告PDF传雨课堂",
                    "ts": 1700002000,
                    "at_me": False,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "text",
                    "content": "截止日期已经修改了 大家可以上传了",
                    "ts": 1700002060,
                    "at_me": False,
                },
            ],
            headers={"x-token": self.token},
        )

        mock_llm.return_value = {
            "tier_3": [],
            "tier_2": [
                {
                    "id": 1,
                    "merged_ids": [1, 2],
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "deadline": "已调整开放上传",
                    "action": "将报告转PDF上传雨课堂",
                    "attachment": "雨课堂",
                    "line": "[已调整开放上传] + [将报告转PDF上传雨课堂] + [雨课堂]",
                }
            ],
            "dropped_ids": [],
        }

        r = self.client.post("/digest/run", headers={"x-token": self.token})
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(len(data["tier_2"]), 1)
        self.assertEqual(data["fallback_items"], [])


if __name__ == "__main__":
    unittest.main()
