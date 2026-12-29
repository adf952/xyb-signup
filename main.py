# -*- coding: utf-8 -*-
"""
校友邦（xybsyw）实习计划项目报名脚本 —— 纯 Python 标准库实现，零第三方依赖。

功能模式：
  python main.py --list [--plan-id 计划ID]   查询可报计划与项目列表（含名额、批次日期ID）
  python main.py --check                     只读预检登录态与接口签名是否有效（不真实报名）
  python main.py --run                       按 config.json 定时倒计时并发冲刺报名 + 官方名单复核
  python main.py --verify                    调用官方“我的实习”接口查询名下真实报名记录（signUpId）

直接运行 python main.py（不带参数）会进入交互菜单，方便双击使用。
"""
import argparse
import hashlib
import hmac
import http.client
import json
import os
import queue
import random
import re
import sys
import threading
import time
import urllib.parse
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = "xcx.xybsyw.com"
APP_ID = "wx9f1c2e0bbc10673c"
MY_PRACTICE_API = "/student/progress/loadMyPractice.action"
CONSENT_API = "/student/practiceplan/centralized/StudentConsent.action"
CHECK_API = "/student/practiceplan/checkSignUpBefore.action"
PLAN_LIST_API = "/student/practiceplan/loadStudentPlan.action"
PROJECT_LIST_API = "/student/practiceplan/loadPlanProject.action"
TOKEN_API = "/common/GetToken.action"

EXCLUDED_KEYS = {
    "content", "deviceName", "keyWord", "blogBody", "blogTitle", "getType",
    "responsibilities", "street", "text", "reason", "searchvalue", "key",
    "answers", "leaveReason", "personRemark", "selfAppraisal", "imgUrl",
    "wxname", "deviceId", "avatarTempPath", "file", "model", "brand", "system",
    "platform", "code", "openId", "unionid", "clockDeviceToken", "clockDevice",
    "address", "name", "enterpriseEmail", "practiceTarget", "guardianName",
    "guardianPhone", "practiceDays", "linkman", "enterpriseName",
    "companyIntroduction", "accommodationStreet", "accommodationLongitude",
    "accommodationLatitude", "internshipDestination", "specialStatement",
    "enterpriseStreet", "insuranceName", "insuranceFinancing", "policyNumber",
    "overtimeRemark", "riskStatement",
}
SPECIAL_RE = re.compile(r"[`~!@#$%^&*()+=|{}':;',\[\].<>/?~]")
ALREADY_SIGNED_HINTS = ("您已报名", "已报名该项目", "已报名此项目", "请勿重复", "重复报名", "已申请过")

PRINT_LOCK = threading.Lock()


def log(msg):
    line = f"[{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {msg}"
    with PRINT_LOCK:
        print(line, flush=True)
        try:
            with open(os.path.join(BASE_DIR, "报名运行.log"), "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def djb2(value):
    r = 5381
    for ch in str(value):
        r = ((r * 33) + ord(ch)) & 0xFFFFFFFF
    return r


def data_sign(data):
    raw = ""
    for k in sorted(k for k in data if k not in ("h5st", "_stk", "_ste")):
        vt = str(data[k])
        if k not in EXCLUDED_KEYS and not SPECIAL_RE.search(vt):
            raw += f"{k}{vt}"
    for ch in (" ", "\n", "\r", "<", ">", "&", "-"):
        raw = raw.replace(ch, "")
    return urllib.parse.quote(raw.replace("[]", ""), safe="")


class ConnPool:
    """可复用 TCP+TLS 长连接池；断流/超时自动丢弃并补建新连接。"""

    def __init__(self, headers, size=12, timeout=4.0):
        self.headers = dict(headers)
        self.timeout = timeout
        self.size = size
        self.lock = threading.Lock()
        self.q = queue.Queue()
        self._fill(size)

    def _new_conn(self):
        c = http.client.HTTPSConnection(HOST, 443, timeout=self.timeout)
        c.connect()
        return c

    def _fill(self, n):
        for _ in range(n):
            try:
                self.q.put_nowait(self._new_conn())
            except Exception:
                break

    def reset(self):
        """开抢前调用：清空可能已被网关闲置关闭的旧连接，重建全新热连接池。"""
        old = []
        while True:
            try:
                old.append(self.q.get_nowait())
            except queue.Empty:
                break
        for c in old:
            try:
                c.close()
            except Exception:
                pass
        self._fill(self.size)

    def post(self, path, body_bytes, timeout=None):
        try:
            c = self.q.get_nowait()
        except queue.Empty:
            try:
                c = self._new_conn()
            except Exception:
                return {"code": "conn_err", "msg": "connect_failed"}, 0.0
        hdrs = dict(self.headers)
        hdrs["Content-Length"] = str(len(body_bytes))
        hdrs["Connection"] = "keep-alive"
        t0 = time.perf_counter()
        orig_timeout = c.timeout
        if timeout is not None:
            c.timeout = timeout
        try:
            c.request("POST", path, body=body_bytes, headers=hdrs)
            resp = c.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            ms = (time.perf_counter() - t0) * 1000
            if resp.status != 200:
                self._recycle(c, broken=True)
                return {"code": str(resp.status), "msg": f"HTTP {resp.status}"}, ms
            try:
                j = json.loads(raw)
            except Exception:
                self._recycle(c, broken=True)
                return {"code": "parse_err", "msg": raw[:150]}, ms
            self._recycle(c, broken=False)
            return j, ms
        except Exception as e:
            ms = (time.perf_counter() - t0) * 1000
            self._recycle(c, broken=True)
            return {"code": "net_err", "msg": type(e).__name__}, ms
        finally:
            c.timeout = orig_timeout

    def _recycle(self, c, broken):
        if broken:
            try:
                c.close()
            except Exception:
                pass
            try:
                self.q.put_nowait(self._new_conn())
            except Exception:
                pass
        else:
            self.q.put(c)


class XYBClient:
    def __init__(self, cred_path, pool_size=12, timeout=4.0):
        with open(cred_path, "r", encoding="utf-8-sig") as f:
            self.cred = json.load(f)
        for req_key in ("jsessionid", "encryptvalue", "n"):
            if not self.cred.get(req_key):
                raise ValueError(f"凭据文件缺少字段：{req_key}，请重新运行 har_extract.py 提取")
        self.fp = self.cred.get("fp") or hashlib.md5(f"{time.time()}_{random.random()}".encode()).hexdigest()
        headers = {
            "Host": HOST,
            "v": self.cred.get("v", "1.7.10"),
            "xweb_xhr": "1",
            "wechat": "1",
            "encryptvalue": self.cred["encryptvalue"],
            "n": self.cred["n"],
            "user-agent": self.cred["user_agent"],
            "content-type": "application/x-www-form-urlencoded",
            "referer": self.cred.get("referer", "https://servicewechat.com/wx9f1c2e0bbc10673c/622/page-frame.html"),
            "Cookie": f"JSESSIONID={self.cred['jsessionid']}",
        }
        self.pool = ConnPool(headers, size=pool_size, timeout=timeout)
        self._tok_lock = threading.Lock()
        self._token = None
        self._last_refresh_ts = 0.0

    def get_token(self):
        with self._tok_lock:
            return self._token

    def refresh_token(self):
        with self._tok_lock:
            body = f"fp={self.fp}".encode()
            r, ms = self.pool.post(TOKEN_API, body, timeout=20.0)
            if str(r.get("code")) == "200" and r.get("data"):
                self._token = str(r["data"])
                self._last_refresh_ts = time.time()
                log(f"风控 token 获取成功（{ms:.0f}ms）")
                return self._token
            log(f"风控 token 获取失败：code={r.get('code')} msg={r.get('msg')}（{ms:.0f}ms）")
            return None

    def on_604(self, failed_token):
        """仅在当前 token 仍为被拒 token 时刷新（3秒冷却防并发刷新踩踏）。"""
        with self._tok_lock:
            if self._token and self._token != failed_token:
                return True
            now = time.time()
            if now - self._last_refresh_ts < 3.0:
                return False
        self.refresh_token()
        return True

    def signed_post(self, api_path, params, timeout=None, token=None):
        tok = token or self.get_token()
        if not tok:
            tok = self.refresh_token()
            if not tok:
                return {"code": "no_token", "msg": "获取风控token失败"}, 0.0
        ts = str(int(time.time() * 1000))
        url_tok = str(djb2(tok))
        app_sign = hashlib.md5(f"{url_tok}{self.fp}{ts}{APP_ID}".encode()).hexdigest()
        clean_params = {k: str(v) for k, v in params.items()}
        ds = data_sign(clean_params)
        if tok[:1] == "0":
            st = hashlib.md5(f"{ds}{app_sign}".encode()).hexdigest()
        elif tok[:1] == "1":
            st = hashlib.sha256(f"{ds}{app_sign}".encode()).hexdigest()
        else:
            st = hmac.new(app_sign.encode(), ds.encode(), hashlib.sha256).hexdigest()
        form = "&".join(f"{k}={v}" for k, v in params.items())
        body = f"{form}&st={st}&ts={ts}&fp={self.fp}".encode("utf-8")
        return self.pool.post(f"{api_path}?t={url_tok}", body, timeout=timeout)

    def call_readonly(self, api_path, params, retries=4, timeout=20.0):
        """只读业务请求：带 604 换 token 重试与网络抖动重试。"""
        last = ({"code": "unknown", "msg": ""}, 0.0)
        for i in range(retries):
            r, ms = self.signed_post(api_path, params, timeout=timeout)
            code = str(r.get("code"))
            if code != "604" and code != "net_err" and code != "conn_err" and code != "no_token":
                return r, ms
            last = (r, ms)
            if code == "604":
                self.on_604(self.get_token())
            time.sleep(1.0 + i)
        return last


def resolve_targets(client, cfg):
    """解析配置里的目标志愿，自动补全缺失的批次日期ID和项目名称（从服务器拉取）。"""
    raw_targets = cfg.get("targets") or []
    if not raw_targets:
        raise ValueError("config.json 中 targets 为空，请先运行 python main.py --list 查看可选项目")
    norm = []
    for item in raw_targets:
        if isinstance(item, int) or str(item).isdigit():
            norm.append({"id": int(item), "projectDateId": None, "name": ""})
        elif isinstance(item, dict) and item.get("id"):
            norm.append({
                "id": int(item["id"]),
                "projectDateId": item.get("projectDateId"),
                "name": item.get("name", ""),
            })
        else:
            raise ValueError(f"无法识别的 target 配置项：{item}")

    need_lookup = any(t["projectDateId"] is None or not t["name"] for t in norm)
    plan_map = {}
    plan_id = cfg.get("plan_id")
    if need_lookup:
        if not plan_id:
            raise ValueError("有目标缺少 projectDateId 且未配置 plan_id，无法自动补全，请运行 --list 获取批次ID后手动填入")
        client.refresh_token()
        page = 1
        while True:
            r, _ = client.call_readonly(PROJECT_LIST_API, {
                "page": page, "pageSize": 20, "newVersion": 1, "planId": plan_id,
            })
            if str(r.get("code")) != "200" or not isinstance(r.get("data"), dict):
                raise RuntimeError(f"拉取项目列表失败（planId={plan_id}）：{r.get('msg')}")
            data = r["data"]
            for p in data.get("list") or []:
                plan_map[p["id"]] = p
            if page >= int(data.get("maxPage") or 1):
                break
            page += 1

    for t in norm:
        p = plan_map.get(t["id"])
        if p:
            if not t["name"]:
                t["name"] = p.get("name") or str(t["id"])
            if not t["projectDateId"]:
                dates = p.get("dates") or []
                if len(dates) == 1:
                    t["projectDateId"] = dates[0]["id"]
                elif not dates:
                    raise ValueError(f"项目 {t['id']} 没有可报的批次日期（dates 为空）")
                else:
                    raise ValueError(
                        f"项目《{t['name']}》有多个批次日期，请在 config.json 中指定 projectDateId，可选值："
                        + ", ".join(str(d["id"]) for d in dates)
                    )
        if not t["projectDateId"]:
            raise ValueError(f"项目 {t['id']} 未能补全 projectDateId，请手动在 config.json 填写")
        t["projectDateId"] = int(t["projectDateId"])
        if not t["name"]:
            t["name"] = str(t["id"])
    return norm


def find_in_my_practice(my_data, plan_id=None):
    """从官方“我的实习”返回里整理出项目及批次报名记录。"""
    results = []
    for plan in my_data or []:
        if plan_id and int(plan.get("planId") or 0) != int(plan_id):
            continue
        for p in plan.get("projectList") or []:
            for d in p.get("dates") or []:
                results.append({
                    "planId": plan.get("planId"),
                    "planName": plan.get("planName"),
                    "projectId": p.get("projectId"),
                    "projectName": p.get("projectName"),
                    "projectDateId": d.get("id"),
                    "signUpId": d.get("signUpId"),
                    "joinStatus": d.get("joinStatus"),
                    "statusDesc": d.get("statusDesc"),
                    "applyDesc": d.get("applyDesc"),
                })
    return results


def mode_verify(client, cfg):
    """官方“我的实习”接口核验。查询失败时明确提示查询失败，绝不误报为未报名。"""
    print("\n正在调用校友邦官方【我的实习】接口查询真实报名记录（只读）...\n")
    r, ms = client.call_readonly(MY_PRACTICE_API, {}, retries=4, timeout=25.0)
    code = str(r.get("code"))
    out = {
        "query_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "api": MY_PRACTICE_API,
        "query_success": False,
        "code": code,
        "msg": r.get("msg"),
        "records": [],
    }
    if code != "200" or not isinstance(r.get("data"), list):
        print(f"[查询失败] 官方接口未返回成功数据（code={code}, msg={r.get('msg')}，耗时 {ms:.0f}ms）。")
        print("注意：这代表本次查询失败，不代表你没有报上！请稍后重试 --verify，或直接在官方小程序查看。")
        with open(os.path.join(BASE_DIR, "官方核验结果.json"), "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
        return False

    out["query_success"] = True
    records = find_in_my_practice(r["data"], None)
    with_signup = [x for x in records if x.get("signUpId") is not None]
    out["records"] = records
    out["signed_count"] = len(with_signup)
    plan_id = cfg.get("plan_id") if cfg else None
    current_plan_records = [x for x in with_signup if plan_id and int(x.get("planId") or 0) == int(plan_id)]
    other_records = [x for x in with_signup if not (plan_id and int(x.get("planId") or 0) == int(plan_id))]

    def icon_for(x):
        st = str(x.get("joinStatus") or x.get("statusDesc") or "")
        if any(k in st for k in ("退回", "拒绝", "未通过", "取消", "中断")):
            return "⚠️"
        return "✅"

    if current_plan_records:
        print(f"[查询成功] 官方接口返回成功（耗时 {ms:.0f}ms）。当前计划（plan_id={plan_id}）下共有 {len(current_plan_records)} 条报名记录：\n")
        for x in current_plan_records:
            st = x.get("joinStatus") or x.get("statusDesc") or "-"
            print(f"  {icon_for(x)} {x['projectName']}（项目ID={x['projectId']}） | 报名记录ID={x['signUpId']} | 状态={st}")
        print(f"\n（此外，你名下其它历史计划还有 {len(other_records)} 条已报名/参与记录，完整列表已写入 官方核验结果.json）")
    else:
        print(f"[查询成功] 官方接口返回成功（耗时 {ms:.0f}ms）。你名下全部计划中共有 {len(with_signup)} 条报名记录：\n")
        for x in with_signup[:50]:
            st = x.get("joinStatus") or x.get("statusDesc") or "-"
            print(f"  {icon_for(x)} {x['projectName']}（项目ID={x['projectId']}） | 报名记录ID={x['signUpId']} | 状态={st} | 计划={x['planName']}")

    # 若配置了 targets，额外对照每个志愿是否在其中
    t_ids = []
    if cfg and cfg.get("targets"):
        t_ids = [int(t if isinstance(t, (int, str)) else t.get("id")) for t in cfg["targets"] if (isinstance(t, (int, str)) or t.get("id"))]
    if t_ids:
        print("\n按当前 config.json 中的志愿对照：")
        for pid in t_ids:
            found = [x for x in with_signup if int(x["projectId"]) == pid and x.get("signUpId") is not None]
            if found:
                f0 = found[0]
                print(f"  ✅ 项目 {pid}：已在官方名单中（signUpId={f0['signUpId']}，{f0['joinStatus'] or '-'}）")
            else:
                print(f"  ❌ 项目 {pid}：官方接口本次成功返回（code=200），但未查到其报名记录")

    with open(os.path.join(BASE_DIR, "官方核验结果.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"\n核验详情已保存至：{os.path.join(BASE_DIR, '官方核验结果.json')}")
    return True


def mode_list(client, plan_id=None):
    client.refresh_token()
    print("\n正在拉取实习计划列表...\n")
    plans = []
    page = 1
    while True:
        r, _ = client.call_readonly(PLAN_LIST_API, {
            "page": page, "pageSize": 20, "history": "false", "newRequest": 1,
            "planNameOrProjectName": "", "schoolTermId": 0,
        })
        if str(r.get("code")) != "200" or not isinstance(r.get("data"), dict):
            print(f"计划列表查询失败：code={r.get('code')} msg={r.get('msg')}（若 205 代表 Cookie 失效，请重新抓包）")
            return
        d = r["data"]
        plans.extend(d.get("list") or [])
        if page >= int(d.get("maxPage") or 1):
            break
        page += 1

    print(f"共查到 {len(plans)} 个计划（建议挑选当前学期且报名时间未结束的集中实习/实训计划）：")
    for p in plans:
        print(f"  planId={p.get('id')} | {p.get('name')} | 起止：{p.get('startDate')} ~ {p.get('endDate')}")

    snapshot = {"plans": plans, "projects": {}}
    if plan_id:
        print(f"\n正在拉取计划 {plan_id} 下的项目与批次...\n")
        projects = []
        page = 1
        while True:
            r, _ = client.call_readonly(PROJECT_LIST_API, {
                "page": page, "pageSize": 20, "newVersion": 1, "planId": plan_id,
            })
            if str(r.get("code")) != "200" or not isinstance(r.get("data"), dict):
                print(f"项目列表查询失败：code={r.get('code')} msg={r.get('msg')}")
                return
            d = r["data"]
            projects.extend(d.get("list") or [])
            if page >= int(d.get("maxPage") or 1):
                break
            page += 1
        snapshot["projects"][str(plan_id)] = projects
        for idx, p in enumerate(projects, 1):
            print(f"  [{idx}] 项目ID={p['id']} | {p['name']}")
            print(f"       报名时间：{p.get('signupStartDate')} ~ {p.get('signupEndDate')}")
            for d in p.get("dates") or []:
                adv = ""
                opts = (d.get("optionalAdvisers") or {}).get("list") or []
                names = [a.get("name") for a in opts if isinstance(a, dict) and a.get("name")]
                if names:
                    adv = f" 导师：{'/'.join(names)}"
                print(f"       批次日期ID projectDateId={d['id']} | 名额 acceptNum={d.get('acceptNum')} | 可报 canApply={d.get('canApply')} | 实训日期 {d.get('startDate')}~{d.get('endDate')}{adv}")
            if p.get("dates"):
                d0 = p["dates"][0]
                print(f"       👉 config.json targets 参考：{{\"id\": {p['id']}, \"projectDateId\": {d0['id']}, \"name\": \"{p['name']}\"}}\n")

        # 顺手生成建议配置（把项目按列表顺序填入，用户自行调整顺序后改名 config.json）
        start_date = None
        for p in projects:
            sd = p.get("signupStartDate")
            if sd:
                start_date = normalize_time_text(sd)
                break
        suggested = build_default_config(plan_id, projects, start_date)
        with open(os.path.join(BASE_DIR, "config.suggested.json"), "w", encoding="utf-8") as f:
            json.dump(suggested, f, ensure_ascii=False, indent=2)
        print(f"已生成建议配置：{os.path.join(BASE_DIR, 'config.suggested.json')}（请按需调整 targets 顺序并删掉不需要的项目后，另存为 config.json）")
        print("⚠️ 以上 targets 顺序默认是列表顺序，请务必按你的真实志愿优先级重排，并删除不想报的项目！")

    snap_path = os.path.join(BASE_DIR, "计划与项目快照.json")
    with open(snap_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, ensure_ascii=False, indent=2)
    print(f"完整列表快照已保存：{snap_path}")


def normalize_time_text(text):
    """把 '2026.12.30 00:00' 规范为 '2026-12-30 00:00:00'。"""
    s = str(text).strip().replace(".", "-").replace("/", "-")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(s, fmt)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return text


def build_default_config(plan_id, projects, start_date):
    return {
        "plan_id": plan_id,
        "signup_time": start_date or "",
        "strategy": "parallel",
        "stop_on_first_success": False,
        "lead_ms": 60,
        "stagger_ms": 15,
        "pool_size": 12,
        "request_timeout": 4.0,
        "retry_interval_ms": 80,
        "biz_retry_interval_ms": 2000,
        "max_duration_seconds": 300,
        "token_freeze_before_sec": 8,
        "auto_verify_after_run": True,
        "targets": [
            {"id": p["id"], "projectDateId": (p.get("dates") or [{}])[0].get("id"), "name": p.get("name", "")}
            for p in projects
        ],
    }


def mode_check(client, cfg):
    """只读预检：验证登录态、风控 token 与参数签名；不提交报名。"""
    client.refresh_token()
    print("\n[1/2] 正在测试账户登录态（只读接口）...")
    r, ms = client.call_readonly("/student/practiceplan/loadStudentPlan.action", {
        "page": 1, "pageSize": 5, "history": "false", "newRequest": 1,
        "planNameOrProjectName": "", "schoolTermId": 0,
    })
    print(f"      loadStudentPlan 返回 code={r.get('code')} msg={r.get('msg')}（{ms:.0f}ms）")
    if str(r.get("code")) != "200":
        print("预检未通过：登录态失效或风控拒绝。若 code=205 说明 Cookie/JSESSIONID 已过期，请重新抓包提取凭据。")
        return False

    print("\n[2/2] 正在测试报名前校验接口（只读，不会提交报名）...")
    targets = resolve_targets(client, cfg)
    all_ok = True
    for t in targets:
        r, ms = client.call_readonly(CHECK_API, {"projectId": t["id"], "projectDateId": t["projectDateId"]}, retries=2)
        code = str(r.get("code"))
        ok = code in ("200", "202")
        if code == "202":
            msg_l = str(r.get("msg", ""))
            # 202 若是业务性提示（如未开始）说明签名和链路正常；若是明确账号错误也提醒
            print(f"      {t['name']}（{t['id']}）：code=202 msg={msg_l}（{ms:.0f}ms）→ 接口链路通畅")
        else:
            all_ok = all_ok and ok
            print(f"      {t['name']}（{t['id']}）：code={code} msg={r.get('msg')}（{ms:.0f}ms）")
    print("\n预检通过：凭据与签名有效，可以安排定时开抢。" if all_ok else "\n部分预检返回异常，请根据上方 code/msg 排查。")
    return all_ok


def mode_run(client, cfg):
    targets = resolve_targets(client, cfg)
    print("\n即将开始定时报名任务，请务必核对目标顺序与开抢时间：")
    for i, t in enumerate(targets, 1):
        print(f"  志愿/目标 {i}：{t['name']} | id={t['id']} | projectDateId={t['projectDateId']}")

    strategy = cfg.get("strategy", "parallel")
    stop_on_first = bool(cfg.get("stop_on_first_success", False))
    lead_ms = int(cfg.get("lead_ms", 60))
    stagger_ms = int(cfg.get("stagger_ms", 15))
    req_timeout = float(cfg.get("request_timeout", 4.0))
    retry_ms = int(cfg.get("retry_interval_ms", 80))
    biz_retry_ms = int(cfg.get("biz_retry_interval_ms", 2000))
    max_sec = int(cfg.get("max_duration_seconds", 300))
    serial_per_target_sec = float(cfg.get("serial_per_target_seconds", 60))
    freeze_before = float(cfg.get("token_freeze_before_sec", 8))
    auto_verify = bool(cfg.get("auto_verify_after_run", True))

    start_raw = str(cfg.get("signup_time") or "").strip()
    now = time.time()
    if not start_raw or start_raw.lower() == "now":
        start_epoch = now + 2.0
        print("未设置开抢时间（signup_time 为空或 now）：将在 2 秒后立即开始提交。")
    else:
        dt = datetime.strptime(normalize_time_text(start_raw), "%Y-%m-%d %H:%M:%S")
        start_epoch = dt.timestamp()
        print(f"计划开抢时间：{dt.strftime('%Y-%m-%d %H:%M:%S')}（本地电脑时间，建议开启系统自动对时）")

    if start_epoch - now < 15 and start_raw and start_raw.lower() != "now":
        log("提示：距开抢不足 15 秒，直接进入冲刺准备。")

    # 开抢前最后一次刷新 token + 重建全新热连接
    prep_ts = start_epoch - freeze_before
    while True:
        remain = prep_ts - time.time()
        if remain <= 0:
            break
        if int(remain) % 30 == 0:
            log(f"距 token 刷新/开抢准备还剩 {remain:.1f} 秒...")
            time.sleep(min(1.0, remain))
        else:
            time.sleep(min(0.5, remain))

    client.pool.reset()
    if not client.refresh_token():
        log("开抢前获取 token 失败，3 秒后兜底重试...")
        time.sleep(3)
        client.refresh_token()
    log("token 与热连接池已就绪，进入静默倒计时（不再提前拉取新 token，避免互相顶掉）")

    trigger_ts = start_epoch - lead_ms / 1000.0
    while time.time() < trigger_ts:
        remain_ms = (trigger_ts - time.time()) * 1000
        time.sleep(0.0005 if remain_ms < 300 else min(0.05, remain_ms / 1000.0))

    deadline_ts = time.time() + max_sec
    stop_event = threading.Event()
    state_lock = threading.Lock()
    histories = {}
    done_map = {}

    def record_attempt(tid, attempt, r, ms):
        with state_lock:
            hist = histories.setdefault(tid, [])
            hist.append({"attempt": attempt, "time": datetime.now().strftime("%H:%M:%S.%f")[:-3], "code": str(r.get("code")), "msg": r.get("msg"), "ms": round(ms, 1)})
            if len(hist) > 300:
                del hist[:100]

    def mark_done(tid, reason, done_status="done"):
        with state_lock:
            done_map[tid] = {"done_status": done_status, "reason": reason, "time": datetime.now().strftime("%H:%M:%S.%f")[:-3]}
            done_flag = True
        if stop_on_first:
            log(f"已触发 stop_on_first_success（先到先得/限报1个模式），停止所有其他志愿线程")
            stop_event.set()
        return done_flag

    def submit_loop(t, tid_label, local_deadline=None):
        end_ts = min(deadline_ts, local_deadline) if local_deadline else deadline_ts
        attempt = 0
        tname = t["name"]
        label = f"{tid_label} {tname}"
        log(f"[{label}] 线程启动")
        while time.time() < end_ts and not stop_event.is_set():
            with state_lock:
                if t["id"] in done_map:
                    break
            tok = client.get_token()
            if not tok:
                client.refresh_token()
                time.sleep(0.05)
                continue
            attempt += 1
            params = {"id": str(t["id"]), "projectDateId": str(t["projectDateId"]), "agree": "true", "teacherStr": ""}
            r, ms = client.signed_post(CONSENT_API, params, timeout=req_timeout, token=tok)
            code = str(r.get("code"))
            msg = str(r.get("msg", ""))
            record_attempt(t["id"], attempt, r, ms)

            if code == "200":
                log(f"🎉 报名提交成功！【{label}】第 {attempt} 发命中，服务端返回：{msg}（本次响应 {ms:.0f}ms，时间 {datetime.now().strftime('%H:%M:%S.%f')[:-3]}）")
                mark_done(t["id"], f"报名成功（第{attempt}发，服务端code=200）")
                return
            if code == "604":
                client.on_604(tok)
                time.sleep(0.05)
                continue
            if code == "205":
                if attempt == 1 or attempt % 20 == 0:
                    log(f"⚠️ [{label}] 返回 205 未登录（Cookie 可能已失效）：{msg}")
                time.sleep(2.0)
                continue
            if code == "202":
                if "还未到报名开始时间" in msg or "未开始" in msg:
                    time.sleep(retry_ms / 1000.0)
                elif any(h in msg for h in ALREADY_SIGNED_HINTS):
                    log(f"✅ [{label}] 服务端提示已报名过：{msg}")
                    mark_done(t["id"], f"服务端提示已报名过：{msg}", done_status="already_signed")
                    return
                else:
                    if attempt <= 3 or attempt % 5 == 0:
                        log(f"⚠️ [{label}] 业务提示（第{attempt}发）：{msg}（稍后继续尝试）")
                    time.sleep(biz_retry_ms / 1000.0)
                continue
            # 502/404/500/超时/连接失败：网关拥堵常见现象，短间隔换连接重发
            if attempt <= 10 or attempt % 10 == 0:
                log(f"⚠️ [{label}] 第{attempt}发未通：code={code} msg={msg}（{ms:.0f}ms），继续重试...")
            time.sleep(retry_ms / 1000.0)

        with state_lock:
            is_done = t["id"] in done_map
        if not is_done:
            with state_lock:
                hist = histories.get(t["id"]) or []
            last_desc = f"{hist[-1]['code']} {hist[-1]['msg']}" if hist else "未发出请求"
            done_map[t["id"]] = {"done_status": "unconfirmed", "reason": f"达到截止时间或提前停止，最后返回: {last_desc}", "time": None}

    threads = []
    try:
        if strategy == "serial":
            # 串行依次报：一个确认成功后立刻下一个；每个志愿最长尝试 serial_per_target_seconds 秒，防止卡死在第一志愿
            for idx, t in enumerate(targets):
                submit_loop(t, f"志愿{idx+1}", local_deadline=time.time() + serial_per_target_sec)
                if stop_event.is_set():
                    break
        else:
            for idx, t in enumerate(targets):
                th = threading.Thread(target=submit_loop, args=(t, f"志愿{idx+1}"), daemon=True)
                th.start()
                threads.append(th)
                if stagger_ms > 0 and idx < len(targets) - 1:
                    time.sleep(stagger_ms / 1000.0)
            for th in threads:
                th.join(max(1.0, deadline_ts - time.time() + 1.0))
    except KeyboardInterrupt:
        log("收到手动中断（Ctrl+C），停止冲刺并保存当前结果...")
        stop_event.set()

    summary = []
    for i, t in enumerate(targets, 1):
        info = done_map.get(t["id"]) or {"done_status": "unconfirmed", "reason": "未完成", "time": None}
        summary.append({"seq": i, "name": t["name"], "id": t["id"], "projectDateId": t["projectDateId"], **info})

    print("\n" + "=" * 60)
    print("冲刺结束汇总（注意：这里仅代表提交接口回执，最终以官方名单核验为准）：")
    for s in summary:
        icon = "✅" if s["done_status"] in ("done", "already_signed") else "❓"
        print(f"  {icon} {s['seq']}. {s['name']} | {s['reason']} | {s['time'] or '-'}")
    print("=" * 60)

    with open(os.path.join(BASE_DIR, "报名结果.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "histories": histories}, f, ensure_ascii=False, indent=2)

    if auto_verify:
        print("\n接下来自动执行官方【我的实习】接口复核，检查真实报名记录 signUpId...")
        time.sleep(2)
        client.refresh_token()
        mode_verify(client, cfg)


def interactive_menu(args):
    print("\n=== 校友邦项目报名脚本（纯标准库版）===")
    print("1. 查询我可报的计划列表 / 某计划下的项目与名额")
    print("2. 只读预检：测试 Cookie 登录态与签名是否正常（不会报名）")
    print("3. 开始定时开抢（按 config.json 冲刺，报完自动查官方名单）")
    print("4. 查询官方已报名记录（我的实习 signUpId 核验）")
    print("0. 退出")
    choice = input("请输入序号回车：").strip()
    if choice == "1":
        pid = input("输入要查看的项目计划 planId 回车（直接回车只看计划总列表）：").strip()
        mode_list(args.client, int(pid) if pid.isdigit() else None)
    elif choice == "2":
        if not os.path.exists(args.config):
            print(f"未找到正式配置文件 {args.config}，请先准备好 config.json。")
            return
        with open(args.config, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        mode_check(args.client, cfg)
    elif choice == "3":
        if not os.path.exists(args.config):
            print(f"未找到正式配置文件 {args.config}。请复制 config.example.json 为 config.json 并填入你的真实志愿后再开抢。")
            return
        with open(args.config, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        mode_run(args.client, cfg)
    elif choice == "4":
        cfg = None
        if os.path.exists(args.config):
            with open(args.config, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
        mode_verify(args.client, cfg)


def main():
    ap = argparse.ArgumentParser(description="校友邦实习项目定时报名与官方核验工具")
    ap.add_argument("--mode", choices=["list", "check", "run", "verify"], help="运行模式")
    ap.add_argument("--list", action="store_true", help="同 --mode list")
    ap.add_argument("--check", action="store_true", help="同 --mode check")
    ap.add_argument("--run", action="store_true", help="同 --mode run")
    ap.add_argument("--verify", action="store_true", help="同 --mode verify")
    ap.add_argument("--plan-id", type=int, help="--list 模式下指定要展开项目列表的计划ID")
    ap.add_argument("--config", default=os.environ.get("XYB_CONFIG", os.path.join(BASE_DIR, "config.json")))
    ap.add_argument("--credentials", default=os.environ.get("XYB_CREDENTIALS", os.path.join(BASE_DIR, "credentials.json")))
    args = ap.parse_args()

    if args.list:
        args.mode = "list"
    elif args.check:
        args.mode = "check"
    elif args.run:
        args.mode = "run"
    elif args.verify:
        args.mode = "verify"

    cred_path = args.credentials
    if not os.path.exists(cred_path):
        print(f"未找到凭据文件：{cred_path}\n请先按 README 抓包导出 HAR，然后运行：python har_extract.py 你的抓包.har")
        sys.exit(1)

    cfg = None
    if args.mode in ("check", "run"):
        if not os.path.exists(args.config):
            print(f"未找到配置文件：{args.config}\n请先复制 config.example.json 为 config.json 并填入你的真实志愿，或运行 python main.py --list --plan-id 你的计划ID 生成建议配置。")
            sys.exit(1)
        with open(args.config, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
    elif args.mode == "verify":
        if os.path.exists(args.config):
            with open(args.config, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)

    # pool_size 与超时优先取配置值
    pool_size = int((cfg or {}).get("pool_size", 12)) if (cfg or {}).get("pool_size") else 12
    timeout = float((cfg or {}).get("request_timeout", 4.0)) if (cfg or {}).get("request_timeout") else 4.0
    client = XYBClient(cred_path, pool_size=pool_size, timeout=timeout)

    if args.mode is None:
        interactive_menu(argparse.Namespace(client=client, config=args.config))
        return

    if args.mode == "list":
        mode_list(client, plan_id=args.plan_id)
    elif args.mode == "check":
        mode_check(client, cfg)
    elif args.mode == "run":
        mode_run(client, cfg)
    elif args.mode == "verify":
        mode_verify(client, cfg)


if __name__ == "__main__":
    main()
