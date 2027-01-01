#!/usr/bin/env python3
"""SQLTutor v6: explainable, safe-mode SQL injection *detection* for learning.

Sends only harmless probes (a quote, true/false conditions, one short
sleep-style delay). It never extracts data, writes to a database, evades
WAFs, or runs OS commands. Default: localhost targets only. Other targets
require --i-own-this-target, i.e. the operator asserting they own / are
authorized to test the target.
"""
import argparse, html, json, sys, time, urllib.error, urllib.parse, urllib.request
from dataclasses import dataclass, field

# 报错指纹：每种数据库报错长得不一样。认出是哪种库，学习者就知道
# 后面该查哪种方言（比如延迟函数），也明白"报错本身就是信息泄露"。
DB_ERROR_SIGNS = [
    ("MySQL", ["you have an error in your sql syntax", "mysql_fetch", "mysql_num_rows"]),
    ("PostgreSQL", ["pg_query", "psql:", "postgresql query failed", "unterminated quoted string"]),
    ("SQLite", ["sqlite3.", "sqlite error"]),
    ("Oracle", ["ora-0", "ora-1"]),
    ("SQL Server", ["unclosed quotation mark", "microsoft ole db", "odbc sql server"]),
    ("通用 SQL", ["sql syntax", "operationalerror"]),
]
ERROR_SIGNS = [sign for _, signs in DB_ERROR_SIGNS for sign in signs]


def classify_db_error(body):
    """从响应里认数据库报错：返回 (库类型, 命中的指纹, 大白话讲解) 或 None。

    只认明确指纹、不猜：页面里偶然出现 "error" 不算。认不出具体库但有
    通用 SQL 报错痕迹时归为「通用 SQL」。讲解重点：报错说明输入进了
    SQL 语法层，且把库类型泄露给了外面——生产环境应关掉详细报错。"""
    low = body.lower()
    for db, signs in DB_ERROR_SIGNS:
        hit = next((x for x in signs if x in low), None)
        if hit:
            return db, hit, (f"这是 {db} 风格的报错（指纹：{hit}）。说明两件事："
                             "①你的输入进了 SQL 语法层、把语句弄坏了；"
                             f"②程序把内部报错直接吐给了外面，连用的哪种数据库都泄露了——"
                             "生产环境应只给用户看一句笼统的「出错了」，细节写进内部日志。")
    return None
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


@dataclass
class Step:
    title: str
    why: str          # 为什么发这个请求（大白话）
    request: str      # 实际请求（URL / 参数值）
    expected: str     # 如果有漏洞 / 如果安全，预期看到什么
    actual: str       # 实际看到什么
    conclusion: str   # 这一步说明什么
    score: int = 0


@dataclass
class ScanResult:
    url: str
    param: str
    base: str
    steps: list = field(default_factory=list)

    @property
    def score(self):
        return sum(s.score for s in self.steps)

    @property
    def verdict(self):
        if self.score >= 4:
            return "高度疑似存在 SQL 注入"
        if self.score >= 2:
            return "疑似存在 SQL 注入（建议人工复核）"
        return "未发现明显注入迹象（不等于绝对安全，可能是探针没覆盖到）"


def fetch(url, data=None, content_type=None, extra_headers=None):
    headers = {"User-Agent": "SQLTutor/0.5 (learning)"}
    if content_type:
        headers["Content-Type"] = content_type
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace"), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), time.time() - t0


def with_param(url, param, value):
    p = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(p.query))
    q[param] = value
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q)))


def similarity(a, b):
    if a == b:
        return 1.0
    sa, sb = set(a.split()), set(b.split())
    return len(sa & sb) / max(1, len(sa | sb))


def validate_target(url, own=False, require_query=True):
    host = urllib.parse.urlparse(url).hostname or ""
    if host not in LOCAL_HOSTS and not own:
        raise ValueError("拒绝：默认只测本机靶场。测自己授权的目标请加 --i-own-this-target")
    qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    if require_query and not qs:
        raise ValueError("URL 里没有参数，没法测。例：.../search?id=1（POST 请用 --data/--json-data）")
    return qs


def _boolean_step(title, why, url, param, true_val, false_val, baseline, probe):
    _, bt, _ = probe(true_val)
    _, bf, _ = probe(false_val)
    sim_t, sim_f = similarity(baseline, bt), similarity(baseline, bf)
    hit = sim_t > 0.8 and sim_f < 0.8
    return Step(
        title=title, why=why,
        request=f"{param}={true_val!r}  与  {param}={false_val!r}",
        expected="有漏洞：真条件页面≈基准、假条件明显不同；安全（参数化）：两者差不多（通常都查不到）",
        actual=f"真条件与基准相似度 {sim_t:.2f}，假条件 {sim_f:.2f}",
        conclusion=("数据库真的在执行你拼进去的逻辑——这一型注入基本坐实。" if hit
                    else "真假没拉开差距，这一型没测出来（可能参数不是这一型，或已参数化）。"),
        score=2 if hit else 0)


def _scan_core(url, param, base, probe, time_probe=True, delay=2.0):
    """probe(value) -> (status, body, elapsed)：只替换目标参数、其余保持原值。
    GET 查询串、POST 表单、JSON 三种入口共用同一套探针逻辑——漏洞在参数怎么进 SQL，
    不在参数走 URL 还是请求体，所以检测道理完全一样，只是“信封”不同。"""
    result = ScanResult(url=url, param=param, base=base)
    add = result.steps.append

    # 1 基准
    s0, b0, t0 = probe(base)
    add(Step("第1步【基准】",
             "先正常访问，记住页面长什么样、响应多快——后面所有判断都跟它比。",
             url, "正常页面，作为对照组",
             f"状态 {s0}，页面 {len(b0)} 字符，耗时 {t0:.2f}s",
             "对照组已记录。"))

    # 2 引号探针（报错型）
    s1, b1, _ = probe(base + "'")
    classified = classify_db_error(b1)
    err = classified[1] if classified else None
    add(Step("第2步【引号探针】",
             "把值改成「基准+单引号」。引号在 SQL 里是字符串的边界：如果程序把输入直接拼进 SQL，"
             "多出的引号会把语句弄坏、数据库报错；如果用了参数化查询，引号只是普通字符，页面应无异常。",
             f"{param}={base + chr(39)!r}",
             "有漏洞：可能出现数据库报错；安全：无报错（最多查不到数据）",
             f"状态 {s1}" + (f"，发现数据库报错：{classified[2]}" if classified else "，没看到典型报错"),
             "报错说明输入进了 SQL 语法层，苗头很强！" if classified else "没报错不代表安全——很多程序会把报错藏起来，所以还要做下面的对比探针。",
             score=2 if err else 0))

    # 3 数字型真假对比
    add(_boolean_step(
        "第3步【数字型真假对比】",
        "分别拼 AND 1=1（永远真）和 AND 1=2（永远假）。参数如果是数字型（如 id=1），"
        "拼接时数据库会把这段逻辑一起执行；参数化时整串只会被当成一个查不到的值。",
        url, param, f"{base} AND 1=1", f"{base} AND 1=2", b0, probe))

    # 4 字符型真假对比（引号闭合）
    add(_boolean_step(
        "第4步【字符型真假对比】",
        "参数如果是字符型（如 name='keyboard'），输入被包在引号里。先用一个单引号把字符串提前闭合，"
        "再拼 AND '1'='1（真）/ AND '1'='2（假），最后留一个未闭合的引号让程序原有的引号来收尾——"
        "这样整句 SQL 语法仍然完整，数据库就会执行我们拼的逻辑。",
        url, param, f"{base}' AND '1'='1", f"{base}' AND '1'='2", b0, probe))

    # 5 时间延迟探针
    if time_probe:
        add(_time_step(url, param, base, t0, delay, probe))

    return result


def scan(url, param=None, fetch_fn=fetch, time_probe=True, delay=2.0):
    qs = validate_target(url, own=True)  # 调用方负责授权校验；scan 本身只做检测
    param = param or next(iter(qs))
    return _scan_core(url, param, qs[param],
                      lambda v: fetch_fn(with_param(url, param, v)), time_probe, delay)


def scan_post(url, data, param=None, json_mode=False, fetch_fn=fetch,
              time_probe=True, delay=2.0):
    """POST 参数检测：data 是 dict。json_mode=False 发表单（a=1&b=2），
    True 发 JSON（{"a": "1"}）。只改目标参数，其余字段原样保留。"""
    if not data:
        raise ValueError("POST 数据为空，没法测。例：--data 'id=1' 或 --json-data '{\"name\": \"keyboard\"}'")
    param = param or next(iter(data))
    if param not in data:
        raise ValueError(f"POST 数据里没有参数 {param!r}；现有参数：{list(data)}")
    def probe(value):
        payload = dict(data); payload[param] = value
        if json_mode:
            body = json.dumps(payload).encode()
            return fetch_fn(url, data=body, content_type="application/json")
        body = urllib.parse.urlencode(payload).encode()
        return fetch_fn(url, data=body,
                        content_type="application/x-www-form-urlencoded")
    return _scan_core(url, param, str(data[param]), probe, time_probe, delay)


def scan_post_all(url, data, json_mode=False, fetch_fn=fetch,
                  time_probe=True, delay=2.0):
    return [scan_post(url, data, param=n, json_mode=json_mode, fetch_fn=fetch_fn,
                      time_probe=time_probe, delay=delay) for n in data]


def parse_cookies(text):
    """把 'id=1; theme=dark' 解析成 dict。Cookie 也是用户输入：
    很多程序把 Cookie 里的 id/语言/排序直接拼进 SQL，以为“藏在请求头里就没人改”——
    其实浏览器/Burp 改 Cookie 和改 URL 一样容易，所以同样要测。"""
    cookies = {}
    for part in (text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError(f"Cookie 格式不对：{part!r}，应为 名字=值，如 'id=1; theme=dark'")
        k, v = part.split("=", 1)
        cookies[k.strip()] = v.strip()
    if not cookies:
        raise ValueError("Cookie 为空，没法测。例：--cookie 'id=1'")
    return cookies


def scan_cookie(url, cookies, param=None, fetch_fn=fetch, time_probe=True, delay=2.0):
    """Cookie 参数检测：只改目标 Cookie、其余原样保留，探针与 GET/POST 共用同一套。"""
    if isinstance(cookies, str):
        cookies = parse_cookies(cookies)
    if not cookies:
        raise ValueError("Cookie 为空，没法测。例：--cookie 'id=1'")
    param = param or next(iter(cookies))
    if param not in cookies:
        raise ValueError(f"Cookie 里没有参数 {param!r}；现有参数：{list(cookies)}")
    def probe(value):
        jar = dict(cookies); jar[param] = value
        header = "; ".join(f"{k}={v}" for k, v in jar.items())
        return fetch_fn(url, extra_headers={"Cookie": header})
    return _scan_core(url, f"Cookie:{param}", str(cookies[param]), probe, time_probe, delay)


def scan_header(url, headers, param=None, fetch_fn=fetch, time_probe=True, delay=2.0):
    """自定义请求头参数检测（如 X-User-Id、X-Forwarded-For 被记日志/拼 SQL 时）。
    道理同 Cookie：请求头是客户端发的，完全可控，不能因为“普通用户看不见”就信任它。"""
    if not headers:
        raise ValueError("请求头为空，没法测。例：--header 'X-User-Id: 1'")
    param = param or next(iter(headers))
    if param not in headers:
        raise ValueError(f"请求头里没有 {param!r}；现有：{list(headers)}")
    def probe(value):
        hdrs = dict(headers); hdrs[param] = value
        return fetch_fn(url, extra_headers=hdrs)
    return _scan_core(url, f"Header:{param}", str(headers[param]), probe, time_probe, delay)


def _time_step(url, param, base, baseline_t, delay, probe):
    """保守的时间探针：只用一种 sleep 风格、短延迟、命中后复测一次确认。

    说明：各数据库延迟函数不同（MySQL 的 SLEEP()、PostgreSQL 的 pg_sleep()、
    SQL Server 的 WAITFOR DELAY，SQLite 原生没有——本地靶场注册了 sleep() 来模拟）。
    本工具不逐个方言乱试：没延迟不证明安全，可能只是方言不对。
    误报风险：网络抖动、服务器忙、缓存冷热都会让响应变慢，所以命中后必须复测，
    两次都慢才算数；即便如此也只是「疑似」，要结合其他探针看。
    """
    candidates = [
        ("数字型", f"{base} AND sleep({delay:g})"),
        ("字符型", f"{base}' AND sleep({delay:g}) AND '1'='1"),
    ]
    tried, hit_kind = [], None
    for kind, value in candidates:
        _, _, elapsed = probe(value)
        tried.append(f"{kind}耗时 {elapsed:.2f}s")
        if elapsed >= delay * 0.75 and elapsed > baseline_t + delay * 0.5:
            # 复测确认，防网络抖动误报
            _, _, again = probe(value)
            tried.append(f"{kind}复测耗时 {again:.2f}s")
            if again >= delay * 0.75:
                hit_kind = kind
            break
    return Step(
        "第5步【时间延迟探针】",
        f"让数据库「睡」{delay:g} 秒再回答（sleep 函数）。道理：页面内容看不出差别时（盲注），"
        "就看时间——如果响应真的慢了约这么久，说明数据库执行了我们拼进去的函数。"
        "注意各数据库延迟函数不同（MySQL: SLEEP，PostgreSQL: pg_sleep，SQL Server: WAITFOR DELAY；"
        "SQLite 原生没有，本地靶场注册了 sleep() 模拟），这里只试一种、短延迟，保守优先。",
        "；".join(f"{param}={v!r}" for _, v in candidates),
        f"有漏洞：响应比基准（{baseline_t:.2f}s）慢约 {delay:g}s 且复测仍慢；安全：耗时与基准差不多。"
        "误报风险：网络抖动/服务器忙也会变慢，所以必须复测、且只作辅助证据。",
        "，".join(tried),
        (f"{hit_kind}延迟两次都成立——数据库执行了拼进去的 sleep，支持注入判断。" if hit_kind
         else "没有稳定延迟。可能已参数化，也可能只是延迟函数方言不对，不能单独凭这步下结论。"),
        score=2 if hit_kind else 0)


def scan_all(url, params=None, fetch_fn=fetch, time_probe=True, delay=2.0):
    """逐个检测 URL 里的每个参数，其余参数保持原值。

    大白话：一个链接里常有好几个输入口（id、name、page...），漏洞可能只藏在
    其中一个。逐个测、单独下结论，才不会把 A 参数的漏洞算到 B 头上。
    """
    qs = validate_target(url, own=True)  # 调用方负责授权校验
    names = list(params) if params else list(qs)
    unknown = [n for n in names if n not in qs]
    if unknown:
        raise ValueError(f"URL 里没有这些参数：{unknown}；现有参数：{list(qs)}")
    return [scan(url, param=n, fetch_fn=fetch_fn, time_probe=time_probe, delay=delay)
            for n in names]


def render_text(result):
    lines = [f"目标参数：{result.param}={result.base}", ""]
    for s in result.steps:
        lines += [s.title, f"  为什么：{s.why}", f"  请求：{s.request}",
                  f"  预期：{s.expected}", f"  实际：{s.actual}",
                  f"  小结论：{s.conclusion}", ""]
    lines.append(f"结论：{result.verdict}（证据分 {result.score}）。"
                 "修复：参数化查询（预编译），永远不要拼接 SQL。")
    lines.append("说明：本工具只做无害检测，不提取任何数据。")
    return "\n".join(lines)


def render_html(result):
    esc = html.escape
    cards = "\n".join(f"""
    <section class="step{' hit' if s.score else ''}">
      <h2>{esc(s.title)}{' <span class="badge">命中 +' + str(s.score) + '</span>' if s.score else ''}</h2>
      <table>
        <tr><th>为什么发这个请求</th><td>{esc(s.why)}</td></tr>
        <tr><th>请求</th><td><code>{esc(s.request)}</code></td></tr>
        <tr><th>预期</th><td>{esc(s.expected)}</td></tr>
        <tr><th>实际</th><td>{esc(s.actual)}</td></tr>
        <tr><th>小结论</th><td>{esc(s.conclusion)}</td></tr>
      </table>
    </section>""" for s in result.steps)
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>SQLTutor 讲解报告</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:860px;margin:2em auto;padding:0 1em;line-height:1.7;color:#222}}
.step{{border:1px solid #ddd;border-radius:10px;padding:1em 1.2em;margin:1em 0}}
.step.hit{{border-color:#d97706;background:#fffbeb}}
.badge{{background:#d97706;color:#fff;border-radius:6px;padding:.1em .5em;font-size:.75em}}
table{{border-collapse:collapse;width:100%}}th{{text-align:left;vertical-align:top;width:9em;color:#555;padding:.3em .6em .3em 0}}
td{{padding:.3em 0}}code{{background:#f3f4f6;padding:.1em .4em;border-radius:4px;word-break:break-all}}
.verdict{{font-size:1.15em;font-weight:700}}
</style></head><body>
<h1>SQLTutor 讲解报告</h1>
<p>目标：<code>{esc(result.url)}</code>，参数 <code>{esc(result.param)}={esc(result.base)}</code></p>
<p class="verdict">结论：{esc(result.verdict)}（证据分 {result.score}）</p>
{cards}
<p>修复方法：参数化查询（预编译），永远不要把用户输入拼进 SQL。</p>
<p><small>本报告由 SQLTutor 安全模式生成：只发无害探针，不提取数据。仅用于授权测试与学习。</small></p>
</body></html>
"""


def render_html_multi(results):
    """多参数时把每个参数的讲解报告拼成一页，顶部先给总览表。"""
    esc = html.escape
    rows = "".join(
        f"<tr><td><code>{esc(r.param)}={esc(r.base)}</code></td>"
        f"<td>{r.score}</td><td>{esc(r.verdict)}</td></tr>" for r in results)
    overview = (f"<h1>SQLTutor 多参数讲解报告</h1>"
                f"<table><tr><th>参数</th><th>证据分</th><th>结论</th></tr>{rows}</table>"
                f"<p>下面逐个参数讲清每一步为什么发、看到了什么。</p><hr>")
    pages = []
    for r in results:
        page = render_html(r)
        # 只取 body 内容，避免嵌套整页 HTML
        pages.append(page.split("<body>", 1)[1].rsplit("</body>", 1)[0])
    return ("<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<title>SQLTutor 多参数讲解报告</title></head><body>"
            + overview + "<hr>".join(pages) + "</body></html>\n")


def _md_cell(text):
    """把文本塞进 Markdown 表格前先转义，避免 | 和换行把表格撑坏。"""
    return str(text).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def render_markdown(result):
    """Markdown 讲解报告：方便贴进笔记/博客/GitHub，内容与 HTML 版一致。"""
    lines = ["# SQLTutor 讲解报告", "",
             f"- 目标：`{result.url}`",
             f"- 参数：`{result.param}={result.base}`",
             f"- **结论：{result.verdict}（证据分 {result.score}）**", ""]
    for s in result.steps:
        hit = f"（命中 +{s.score}）" if s.score else ""
        lines += [f"## {s.title}{hit}", "",
                  "| 项目 | 内容 |", "| --- | --- |",
                  f"| 为什么发这个请求 | {_md_cell(s.why)} |",
                  f"| 请求 | `{_md_cell(s.request).replace('`', chr(39))}` |",
                  f"| 预期 | {_md_cell(s.expected)} |",
                  f"| 实际 | {_md_cell(s.actual)} |",
                  f"| 小结论 | {_md_cell(s.conclusion)} |", ""]
    lines += ["修复方法：参数化查询（预编译），永远不要把用户输入拼进 SQL。", "",
              "> 本报告由 SQLTutor 安全模式生成：只发无害探针，不提取数据。"
              "仅用于授权测试与学习。", ""]
    return "\n".join(lines)


def render_markdown_multi(results):
    """多参数 Markdown 报告：顶部总览表 + 逐个参数的讲解。"""
    lines = ["# SQLTutor 多参数讲解报告", "",
             "| 参数 | 证据分 | 结论 |", "| --- | --- | --- |"]
    lines += [f"| `{r.param}={r.base}` | {r.score} | {_md_cell(r.verdict)} |"
              for r in results]
    lines += ["", "下面逐个参数讲清每一步为什么发、看到了什么。", ""]
    return "\n".join(lines) + "\n---\n\n".join(
        render_markdown(r) for r in results)


def render_home(error=""):
    """v6 网页界面首页：填 URL 和参数名，提交后在浏览器里看讲解报告。
    大白话：命令行对新手不友好，网页版把「填地址→点检测→看每一步讲解」
    做成一个表单；检测逻辑和 CLI 完全共用，只是换了个入口。"""
    esc = html.escape
    err = f'<p class="err">{esc(error)}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>SQLTutor 网页版</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:760px;margin:2em auto;padding:0 1em;line-height:1.7;color:#222}}
label{{display:block;margin:1em 0 .3em;font-weight:600}}
input{{width:100%;padding:.6em;border:1px solid #ccc;border-radius:8px;box-sizing:border-box}}
button{{margin-top:1.2em;padding:.6em 1.6em;border:0;border-radius:8px;background:#d97706;color:#fff;font-size:1em;cursor:pointer}}
.err{{background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:.6em 1em}}
code{{background:#f3f4f6;padding:.1em .4em;border-radius:4px}}
</style></head><body>
<h1>SQLTutor 网页版</h1>
<p>会讲课的 SQL 注入检测：只发无害探针（引号、真假条件、短延迟），
不提取数据。网页版只允许测本机靶场（如先运行 <code>python3 demo_app.py</code>）。</p>
{err}
<form method="get" action="/scan">
<label>目标 URL（带参数）</label>
<input name="url" placeholder="http://127.0.0.1:8765/search?id=1" required>
<label>参数名（留空取第一个）</label>
<input name="param" placeholder="id">
<button type="submit">开始检测并讲解</button>
</form>
<p><small>仅用于授权测试与学习。测非本机授权目标请用命令行并加 --i-own-this-target。</small></p>
</body></html>
"""


def web_scan(url, param=None, fetch_fn=fetch, delay=2.0):
    """网页版检测入口：先过安全校验（只许本机），再共用 scan + HTML 报告。
    网页入口不提供「我授权了」开关——浏览器里点一下就能打别人站点太危险，
    非本机目标一律走命令行显式声明。"""
    validate_target(url, own=False)
    result = scan(url, param=param or None, fetch_fn=fetch_fn, delay=delay)
    return render_html(result)


def serve(port=8766):
    """启动网页版（只绑 127.0.0.1，本机外访问不到）。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            p = urllib.parse.urlparse(self.path)
            qs = dict(urllib.parse.parse_qsl(p.query))
            try:
                if p.path == "/":
                    body, code = render_home(), 200
                elif p.path == "/scan":
                    body, code = web_scan(qs.get("url", ""), qs.get("param")), 200
                else:
                    body, code = render_home("页面不存在，回到首页填 URL。"), 404
            except (ValueError, urllib.error.URLError) as e:
                body, code = render_home(f"检测没跑起来：{e}"), 400
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"SQLTutor 网页版已启动：http://127.0.0.1:{port}/（Ctrl+C 停止）")
    server.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(description="会讲课的 SQL 注入检测（安全模式）")
    ap.add_argument("url", nargs="?", help="带参数的 URL，如 http://127.0.0.1:8765/search?id=1")
    ap.add_argument("--serve", action="store_true",
                    help="启动网页版界面（只绑本机，默认端口 8766）")
    ap.add_argument("--port", type=int, default=8766, help="网页版端口（默认 8766）")
    ap.add_argument("--param", help="要测的参数名（默认取第一个）")
    ap.add_argument("--all-params", action="store_true",
                    help="逐个检测 URL 里的全部参数（与 --param 二选一）")
    ap.add_argument("--explain", action="store_true", help="逐步讲解（默认开，保留兼容）")
    ap.add_argument("--html", metavar="PATH", help="同时生成 HTML 讲解报告到 PATH")
    ap.add_argument("--md", metavar="PATH",
                    help="同时生成 Markdown 讲解报告到 PATH（方便贴笔记/GitHub）")
    ap.add_argument("--data", help="POST 表单数据，如 'id=1&name=keyboard'（参数不在 URL 里时用）")
    ap.add_argument("--json-data", help='POST JSON 数据，如 \'{"name": "keyboard"}\'')
    ap.add_argument("--cookie", help="Cookie 参数，如 'id=1; theme=dark'（配合 --param 指定测哪个）")
    ap.add_argument("--header", action="append", default=[],
                    help="自定义请求头，如 'X-User-Id: 1'，可重复；配合 --param 指定测哪个")
    ap.add_argument("--no-time-probe", action="store_true", help="跳过时间延迟探针")
    ap.add_argument("--delay", type=float, default=2.0, help="时间探针延迟秒数（0.5–5，默认 2）")
    ap.add_argument("--i-own-this-target", action="store_true",
                    help="断言这是你拥有/获授权测试的目标（非本机时必需）")
    args = ap.parse_args(argv)
    if args.serve:
        serve(port=args.port)
        return
    if not args.url:
        ap.error("缺少 URL（或用 --serve 启动网页版）")
    if not 0.5 <= args.delay <= 5:
        ap.error("--delay 必须在 0.5–5 秒之间（保守短延迟）")
    modes = sum(bool(x) for x in (args.data, args.json_data, args.cookie, args.header))
    if modes > 1:
        ap.error("--data / --json-data / --cookie / --header 四选一")
    try:
        validate_target(args.url, own=args.i_own_this_target,
                        require_query=not (args.data or args.json_data or args.cookie or args.header))
        tp = not args.no_time_probe
        if args.cookie:
            cookies = parse_cookies(args.cookie)
            if args.all_params:
                results = [scan_cookie(args.url, cookies, param=n, time_probe=tp, delay=args.delay)
                           for n in cookies]
            else:
                results = [scan_cookie(args.url, cookies, param=args.param,
                                       time_probe=tp, delay=args.delay)]
        elif args.header:
            headers = {}
            for h in args.header:
                if ":" not in h:
                    raise ValueError(f"请求头格式不对：{h!r}，应为 '名字: 值'，如 'X-User-Id: 1'")
                k, v = h.split(":", 1); headers[k.strip()] = v.strip()
            if args.all_params:
                results = [scan_header(args.url, headers, param=n, time_probe=tp, delay=args.delay)
                           for n in headers]
            else:
                results = [scan_header(args.url, headers, param=args.param,
                                       time_probe=tp, delay=args.delay)]
        elif args.data or args.json_data:
            data = (json.loads(args.json_data) if args.json_data
                    else dict(urllib.parse.parse_qsl(args.data)))
            if args.all_params:
                results = scan_post_all(args.url, data, json_mode=bool(args.json_data),
                                        time_probe=tp, delay=args.delay)
            else:
                results = [scan_post(args.url, data, param=args.param,
                                     json_mode=bool(args.json_data),
                                     time_probe=tp, delay=args.delay)]
        elif args.all_params:
            results = scan_all(args.url, time_probe=tp, delay=args.delay)
        else:
            results = [scan(args.url, param=args.param, time_probe=tp, delay=args.delay)]
    except (ValueError, json.JSONDecodeError) as e:
        sys.exit(str(e))
    for r in results:
        print(render_text(r)); print()
    if args.html:
        page = render_html_multi(results) if len(results) > 1 else render_html(results[0])
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(page)
        print(f"HTML 讲解报告已写入 {args.html}")
    if args.md:
        page = (render_markdown_multi(results) if len(results) > 1
                else render_markdown(results[0]))
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(page)
        print(f"Markdown 讲解报告已写入 {args.md}")


if __name__ == "__main__":
    main()
