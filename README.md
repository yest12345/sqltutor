# SQLTutor — 会讲课的 SQL 注入检测工具

sqlmap 很强，但对学习者不友好：它直接甩结果，你不知道它为什么发这个请求、凭什么判断有漏洞。
SQLTutor 的定位不是替代 sqlmap 拖库，而是**把每一步讲清楚**：

## 和 sqlmap 的区别
| | sqlmap | SQLTutor |
|---|---|---|
| 目标 | 自动化利用、提取数据 | 检测 + 教学解释 |
| 输出 | 结果和 payload | 每一步：为什么发、预期什么、实际看到什么、说明什么 |
| 默认模式 | 直接打 | 安全模式：只做无害探针，不提取数据、不写库、不拿 shell |
| 语言 | 英文日志 | 中文大白话，先讲人话再讲术语 |
| 靶场 | 自己找 | 自带本地漏洞演示站，一键练 |

## 检测原理（大白话）
把参数想成你递给数据库的一句话。SQLTutor 依次发五类无害探针，每一步都讲清道理：

1. **基准**：正常访问，记住页面样子和响应速度，后面都跟它比。
2. **引号探针**：输入多加一个单引号。引号是 SQL 里字符串的边界，拼接的程序会被弄坏报错；
   参数化的程序只把引号当普通字符。v4 起还会**认报错是哪种数据库**（MySQL/PostgreSQL/SQLite/Oracle/SQL Server），
   并讲清：报错本身就是信息泄露，生产环境应关掉详细报错。
3. **数字型真假对比**：拼 `AND 1=1`（真）和 `AND 1=2`（假）。真页面≈基准、假页面不同，
   说明数据库在执行你拼的逻辑。
4. **字符型真假对比**：参数被引号包着时（如 `name='keyboard'`），先用单引号闭合字符串，
   再拼 `AND '1'='1` / `AND '1'='2`，留程序原有的引号收尾，语法完整、逻辑被执行。
5. **时间延迟探针**：让数据库 `sleep` 几秒再回答，页面看不出差别（盲注）时看时间。
   各数据库延迟函数不同（MySQL `SLEEP`、PostgreSQL `pg_sleep`、SQL Server `WAITFOR DELAY`；
   SQLite 原生没有，本地靶场注册了 `sleep()` 模拟），本工具只试一种、短延迟、命中后复测确认——
   网络抖动和服务器忙都会造成误报，所以它只作辅助证据，没延迟也不证明安全。

证据分：每类探针命中 +2；≥4 高度疑似，≥2 疑似需人工复核，0 未发现明显迹象（不等于绝对安全）。

## 用法
```bash
# 1. 起本地靶场（故意写得有漏洞，只在本机）
python3 demo_app.py
#   数字型漏洞版 /search?id=1        安全版 /safe?id=1
#   字符型漏洞版 /search_name?name=keyboard   安全版 /safe_name?name=keyboard
#   多参数漏洞版 /search_multi?id=1&name=keyboard   安全版 /safe_multi?id=1&name=keyboard
#   POST表单漏洞版 /search_post (id=1)  安全版 /safe_post；POST JSON漏洞版 /search_json 安全版 /safe_json
#   Cookie漏洞版 /search_cookie (Cookie: id=1) 安全版 /safe_cookie；请求头漏洞版 /search_header (X-User-Id: 1) 安全版 /safe_header

# 2. 检测并看讲解（可同时生成 HTML 报告）
python3 sqltutor.py "http://127.0.0.1:8765/search?id=1" --explain --html report.html --md report.md
python3 sqltutor.py "http://127.0.0.1:8765/search_name?name=keyboard" --explain
# 多参数逐个测（其余参数保持原值，每个参数单独下结论）
python3 sqltutor.py "http://127.0.0.1:8765/search_multi?id=1&name=keyboard" --all-params --html report.html
# POST 参数（登录框、搜索框常走 POST，参数不在 URL 里；检测道理和 GET 一样，只是信封不同）
python3 sqltutor.py "http://127.0.0.1:8765/search_post" --data 'id=1' --explain
python3 sqltutor.py "http://127.0.0.1:8765/search_json" --json-data '{"name": "keyboard"}' --explain
# Cookie / 请求头参数（藏在请求头里不等于可信，客户端照样能改；探针与 GET 共用同一套）
python3 sqltutor.py "http://127.0.0.1:8765/search_cookie" --cookie 'id=1; theme=dark' --param id --explain
python3 sqltutor.py "http://127.0.0.1:8765/search_header" --header 'X-User-Id: 1' --explain

# 网页版（v6）：浏览器里填 URL、点检测、看讲解报告；只绑本机、只测本机靶场
python3 sqltutor.py --serve            # 打开 http://127.0.0.1:8766/

# 可选：--no-time-probe 跳过时间探针；--delay 1 调整延迟秒数（0.5–5）

# 3. 跑自动化测试（漏洞版/安全版/字符型/多参数/HTML/安全边界）
python3 -m unittest -v
```

## 安全边界
- 默认只允许测本机/localhost；测自己的授权目标需显式加 `--i-own-this-target`。
- 只发无害探针（引号、真假条件、短延迟），不提取数据、不绕 WAF、不执行系统命令。
- 仅用于授权测试与学习。

## 路线图
- [x] v1：基准 + 引号探针 + 数字型真假对比，中文讲解，本地靶场
- [x] v2：字符型检测、时间延迟探针（含误报讲解与复测）、HTML 讲解报告、自动化测试
- [x] v3：多参数逐个测（`--all-params`，含多参数 HTML 总览报告）、POST 表单与 JSON 参数检测（`--data` / `--json-data`，靶场含对应漏洞版/安全版）
- [x] v4：报错信息分类讲解（认 MySQL/PostgreSQL/SQLite/Oracle/SQL Server 报错指纹，讲清信息泄露）
- [x] v5：Cookie / 自定义请求头参数检测（`--cookie` / `--header`，靶场含对应漏洞版/安全版）
- [x] 报告导出 Markdown（`--md report.md`，多参数含总览表，方便贴笔记/GitHub）
- [x] v6：网页可视化界面（`--serve`，浏览器填 URL 看讲解报告；只绑本机、只测本机靶场）
- [x] 上线 GitHub（github.com/yest12345/sqltutor）
- [x] 学习向介绍 [LEARN.md](LEARN.md)（面试可讲：威胁模型、误报控制、安全边界设计）
