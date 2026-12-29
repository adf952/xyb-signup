# -*- coding: utf-8 -*-
"""
从 Reqable / Charles / Fiddler 导出的 HAR 文件中提取校友邦小程序凭据。

安全特性：
1. 严格按 URL 的 hostname 过滤（只认 xybsyw.com 及其子域名），绝不读取/保存 HAR 里混杂的其它网站 Cookie；
2. 输出到本地 credentials.json（已被 .gitignore 忽略），控制台只打印脱敏摘要，不打印完整凭据。

用法：
  python har_extract.py 你的抓包.har
  python har_extract.py 你的抓包.har --out 自定义路径.json
  也可以直接双击运行后，把 HAR 文件路径粘贴/拖入窗口回车。
"""
import argparse
import json
import os
import re
import sys
import urllib.parse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def is_xyb_host(url):
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host == "xybsyw.com" or host.endswith(".xybsyw.com")


def extract_cookie_value(cookie_header, key):
    for part in str(cookie_header or "").split(";"):
        part = part.strip()
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    return None


def mask(val, head=4):
    if not val:
        return "（未找到）"
    s = str(val)
    if len(s) <= head + 4:
        return s[:2] + "***"
    return f"{s[:head]}***{s[-3:]}（长度 {len(s)}）"


def extract_from_har(har_path):
    with open(har_path, "r", encoding="utf-8-sig") as f:
        har = json.load(f)
    entries = (har.get("log") or {}).get("entries") or []

    # 只保留校友邦域名的请求（关键安全过滤）
    xyb_entries = [e for e in entries if is_xyb_host(e.get("request", {}).get("url", ""))]
    if not xyb_entries:
        raise RuntimeError("该 HAR 中没有找到 xybsyw.com 域名的请求！请确认你在抓包时操作过校友邦小程序。")

    best = None
    # 优先挑选业务接口请求（非 GetToken / 登录接口，头部信息最全），取时间最晚的一条
    for e in reversed(xyb_entries):
        req = e.get("request", {})
        url_path = urllib.parse.urlparse(req.get("url", "")).path
        hdrs = {h.get("name", "").lower(): h.get("value", "") for h in (req.get("headers") or [])}
        jsid = extract_cookie_value(hdrs.get("cookie"), "JSESSIONID")
        enc = hdrs.get("encryptvalue")
        n = hdrs.get("n")
        if jsid and enc and n:
            is_biz = "GetToken" not in url_path and "/login/" not in url_path
            score = 2 if is_biz else 1
            if best is None or score > best[0]:
                best = (score, req, hdrs, jsid, enc, n, url_path)
        if best and best[0] == 2:
            break

    if not best:
        raise RuntimeError(
            "找到了校友邦请求，但请求头里缺少完整的 Cookie(JSESSIONID)、encryptvalue 或 n。\n"
            "通常是 Reqable 没抓到 HTTPS 明文（显示锁图标/Connect隧道）。请确认已安装并信任证书，且在手机/电脑微信小程序里重新进入校友邦页面产生新请求后再导出。"
        )

    _, req, hdrs, jsid, enc, n, url_path = best
    fp = None
    body_text = (req.get("postData") or {}).get("text") or ""
    m = re.search(r"(?:^|&)fp=([0-9a-fA-F]{16,64})", body_text)
    if m:
        fp = m.group(1)
    if not fp:
        # 回退：从其余校友邦签名请求体里找 fp
        for e2 in reversed(xyb_entries):
            t2 = (e2.get("request", {}).get("postData") or {}).get("text") or ""
            m2 = re.search(r"(?:^|&)fp=([0-9a-fA-F]{16,64})", t2)
            if m2:
                fp = m2.group(1)
                break
    if not fp:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(req.get("url", "")).query)
        if qs.get("fp"):
            fp = qs["fp"][0]

    cred = {
        "jsessionid": jsid,
        "encryptvalue": enc,
        "n": n,
        "fp": fp or "",
        "user_agent": hdrs.get("user-agent", "Mozilla/5.0 MicroMessenger"),
        "referer": hdrs.get("referer", f"https://servicewechat.com/{hdrs.get('appid', '')}/622/page-frame.html"),
        "v": hdrs.get("v", "1.7.10"),
        "_source": f"提取自 {os.path.basename(har_path)} 的 {url_path}",
        "_extracted_at": __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    return cred


def main():
    ap = argparse.ArgumentParser(description="从 HAR 提取校友邦小程序请求凭据（仅读取校友邦域名）")
    ap.add_argument("har_file", nargs="?", help="HAR 文件路径（不填则交互输入）")
    ap.add_argument("--out", default=os.path.join(BASE_DIR, "credentials.json"), help="输出凭据 JSON 路径（默认脚本旁 credentials.json）")
    args = ap.parse_args()

    har_path = (args.har_file or input("请把 HAR 文件拖进本窗口（或粘贴完整路径）后回车：").strip().strip('"')).strip()
    har_path = har_path.strip('"')
    if not os.path.isfile(har_path):
        print(f"文件不存在：{har_path}")
        sys.exit(1)

    try:
        cred = extract_from_har(har_path)
    except Exception as e:
        print(f"提取失败：{e}")
        sys.exit(1)

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(cred, f, ensure_ascii=False, indent=2)

    print("\n提取成功！已写入：", os.path.abspath(args.out))
    print("脱敏预览（请核对是否是你刚才抓包时的登录会话）：")
    print("  JSESSIONID   :", mask(cred["jsessionid"], 6))
    print("  encryptvalue :", mask(cred["encryptvalue"], 6))
    print("  n（排除字段） :", (cred["n"][:40] + "...") if len(cred["n"]) > 40 else cred["n"])
    print("  fp           :", mask(cred["fp"], 8) if cred["fp"] else "（未从body找到，运行时会自动生成随机fp）")
    print("  来源接口     :", cred["_source"])
    print("\n提醒：credentials.json 等同于你的登录身份，请勿发给他人或上传到公开仓库（.gitignore 已忽略）。")
    print("下一步建议先运行：python main.py --check  验证凭据是否有效。")


if __name__ == "__main__":
    main()
