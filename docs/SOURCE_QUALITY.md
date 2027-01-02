# 规则收集的持续复核

2026-11-02。新增上游变更复核、转换缺口检查和问题回归，用于控制自动发布。规则调整仍需审查，客户端配置不会自动修改。

最新的[共享规则复核记录](POLICY_AUDIT.md)列出了精确直连、隔离项和未转换正则的实际影响。每日 source-quality.json 中，overlap_outcomes 统计交叠边界的域名决策，quarantine_scopes 分别给出根域和子域默认决策，regex_subtrees 记录整段后缀的覆盖证明或限制。已限定为精确直连的主机若被更大的直连后缀覆盖，自动发布会停止。

## 从来源到候选

每次联网更新先在临时目录比较新旧快照，查完来源差异再判断 NO_CHANGE。即使配置文本相同，域名撤表和冲突仍要审核。纯注释或提交号变化可以保留旧快照。旧输入缺失、摘要不符或来源定义改变时停止自动发布，来源迁移单独审查。

报告包含：

- 每个域名来源完整的新增和删除记录，不只保留少量例子。
- 所有直连/代理来源在具体域名边界上的重叠、命中证据及最终规则。来源名称、提交、URL 和摘要可追溯；v2fly 和继承它的 Loyalsoldier 不被当成多份独立投票。
- 新出现或证据改变、最终仍为 DIRECT 的冲突进入待复核队列。受保护层最终为 PROXY 的重叠仍展示，但不会被当成放宽直连。
- 某直连来源删除记录、候选却仍直连时，记录剩余来源和最终命中。既检查根域名、代表性子域，也检查当前已知的子域规则边界，避免遗漏“删除大范围规则但另一来源保留具体子域”的情况。
- 同一来源把具体记录合并到覆盖它的父后缀，视为表示方式调整，不当成撤回直连。删除动机无法从集合差异推断，报告明确要求核对上游重分类、整理和同步时间差。

现存重叠完整列出，尚未全部逐项复核。初始快照有 764 个重叠域名边界，它们不是 764 个已确认错误。11 月 1 日至 2 日的历史对照有 3 条 enhanced 新增、9 条 proxy 新增，没有触发待复核项。

## 争议规则隔离

原始候选先做独立审计，超出 IP 预算的地址族按[更新保护](UPDATE_GUARD.md)冻结。新增直连超出已有范围时暂缓收录。来源撤表后仍有直连时，优先移除争议范围的直连条目，交给其余规则和 IP 分流。遇到覆盖更宽的直连父域或新增直连与代理冲突时，只在重叠范围内优先代理。已有人工直连与临时代理冲突时停止更新。

隔离记录及其摘要保存在 `dist/manifest.json`，原始来源完整保留。每轮重建和离线复现都应用已有记录，普通来源更新不会清空队列。隔离后重新审核来源、完整边界和变化预算。仍有未解决的冲突、未知正则、回归或超限就停止发布。

### 已限定为精确直连的主机

12 月 16 日的更新读到了[上游将 Oka 中文站正则改为后缀的变更](https://github.com/v2fly/domain-list-community/pull/4459)。项目已排除该后缀，只保留 `zh.okaapps.com` 和 `cdn.zh.okaapps.com` 两个中文站精确入口。旧审核把原始来源中的重叠当作新增直连，生成了与人工例外冲突的整段代理。

新旧快照的本地策略摘要一致、同一精确直连仍命中，且相关变化只有已被排除的后缀新增时，报告在 `current_conflicts` 中标记 `filtered_suffix_additions`。原始证据仍保留。代理来源变化、撤表、其他直连证据变化或实际扩大直连范围继续进入复核。

## 调查和复核

`python scripts/build.py` 将原始差异、审核和决策存入 `.build/update-review/`。执行 `python scripts/investigate.py` 查询公开 DNS、RDAP 和 BGP，记录在 `observations.json`。本地每轮默认 16 个主机。发布成功后，独立只读任务 Investigate public rule evidence 每批最多 64 个主机，90 秒内可续取一批，总计最多 128 个。最多四个并发，到时停止启动新查询。两类任务各用一半名额，空位互借。隔离项中优先复核强制代理和新增直连风险，其他项保留轮转名额。超时和临时解析错误会重试，未开始的任务保留位置。网络观测只用于复核。

本地沿用报告目录中的 `queue.json`。远端从 `investigation-evidence` 恢复进度，按时间补齐中断期间的成功更新。首次迁移读取旧发布附件。每页 100 次，最多 10 页。缺少可信断点、分页重叠或附件过期时停止恢复，保留上次成功记录。报告来源、摘要、配置或隔离清单校验失败时，调查单独报错。可手动运行调查工作流继续处理。连续保留旧 IP 快照达 72 小时会提示复核。

定时和手动健康检查单独统计调查积压。变化项等待满 72 小时提示，满 7 天、连续失败两次或 36 小时无成功存档时调查健康检查失败。重复隔离项单独计数。旧队列缺少入队时间时，从最近的有效调查附件开始计时。调查健康状态独立于发布。

来源报告列出 PRIVATE 区段中被直连后缀覆盖的托管边界。用同一份候选后缀表核对新旧配置，新增覆盖进入审核。注册后缀保护独立执行。

本地可用 `python scripts/investigate.py --active-host 主机名` 对清单中的公开主机补测 HTTPS、Ping 和路由。默认使用运行中的桥接 Windows 11，核对网卡、代理及资源占用后串行执行。指定 `--active-network current` 可测当前环境。只保存汇总，不记录逐跳地址。Actions 不启用主动探测。

Actions 中的 `Replay rule quarantine` 可手动回放 12 月 9 日到 12 日的 154 条来源变化。任务在临时目录中核对隔离范围、重复构建和公开调查，只有仓库读取权限。回放沿用 12 月 9 日的策略，因此后续人工收录的天钡入口在这组样本中仍待审核。

## 发布前复核

复核先查看报告中的原始新增/删除、源提交和匹配范围，再查上游修改理由，必要时做对应业务测试。可以修复来源处理或本地策略；确认为合理变化时，才在 `config/source-reviews.json` 增加审批记录：

```json
{
  "id": "从待复核报告原样复制的指纹",
  "reason": "说明删除或冲突的原因，以及为什么维持该策略",
  "evidence": ["上游修改链接或本地实测记录"],
  "expires": "YYYY-MM-DD"
}
```

指纹绑定具体发现和新旧两份 manifest；输入或候选变化后不能重复沿用，过期也不能放行。审批只允许这一轮候选继续接受其余检查，不直接把域名添加到 DIRECT。没有全局忽略冲突的开关。

上游同步时间差也可能触发复核，导致更新暂缓。

### 2026-12-18 区域直连重复项退出增强表

上游调整了导出方式。[本次核对](reviews/2026-12-18-export/README.md)绑定前后两份来源清单及重复记录的摘要，要求来源定义与本地策略一致。逐项核对通过的记录保存在 `equivalent_source_changes`。新代理冲突、真实撤表和扩大直连仍走原复核流程。来源摘要变化或记录过期后，这次核对不再适用。

### 2026-11-07 的九项待审规则

腾讯游戏的变动发生在分类引用上。v2fly 把 `category-games-cn` 中的引用改为 `include:tencent-games @-!cn`，即排除带 `!cn` 的条目。这次新增并标记海外业务的是 `tencentgames.com`、`levelinfinite.com` 和 `nikke-en.com`。待审的八个域名仍在原文件里，均无标签。[上游补丁](https://github.com/v2fly/domain-list-community/pull/4261/files)

Loyalsoldier 的生成器把带筛选条件的引用作为正向属性查找，`@-!cn` 不会命中无标签记录。核对其相邻两次发布的 `cn.txt`，旧版含这八条，新版全部消失。本项目按 v2fly 的排除语义读取原始文件，仍会得到这八条。这个差异解释了撤表原因，域名该走哪条线路还要看业务和接入地址。[生成器实现](https://github.com/Loyalsoldier/domain-list-custom/blob/0b3b2122b819ff0b8a747663890e6b3ef4ace4a0/listinfo.go#L197-L231) · [旧表](https://github.com/Loyalsoldier/domain-list-custom/blob/27d7b38a569e730d6251967afd7f989e8eaced22/cn.txt) · [新表](https://github.com/Loyalsoldier/domain-list-custom/blob/e036fcca2cfe1e8d89e5a41f8e0849f6bfae10d6/cn.txt)

11 月 8 日用阿里公共 DNS 查了根域 A、AAAA 和 www 的 A 记录。

| 域名 | 查询结果 | 当前策略 |
|---|---|---|
| `gameitop.com` | 根域返回 193.112.125.33，在中国地址表内 | 按该应答直连 |
| `gameloop.com` | 根域和 www 均返回 104.20.43.73、172.66.174.89，均在中国地址表外 | 按该应答走代理 |
| `mahjongai.net`、`mahjongcup.com`、`mahjongcup.net`、`proximabeta.com`、`texasholdemcup.com`、`texasholdemcup.net` | 根域无 A/AAAA，www 返回 NXDOMAIN。其他业务主机未实测 | 有地址时按中国 IP 表分流，未解析时按默认代理策略处理 |

这八项仅移除普通直连表中覆盖整棵域名树的后缀条目。后续收录的具体业务主机及区域规则仍可优先命中。此次验证范围为 DNS、地址表和配置路由，未测试游戏登录或对局。

Apple Radio 保留上游的精确直连。v2fly 给 `full:radio.itunes.apple.com` 标了 `@cn`，并附有四个大陆网段的 DNS 结果。本次复查得到金山云 CDN 的 CNAME 链，返回地址在中国 IP 表内。保留主机名向 120.220.213.129 发起 HTTPS 请求，证书校验通过，根路径返回 403。已验证大陆接入点，未验证账号、节目授权或实际播放。审批只绑定本次新旧快照和这个精确主机，子域仍走原规则。[上游实测与补丁](https://github.com/v2fly/domain-list-community/pull/4266)

### 2026-11-16 的 Apple 接入点

11 月 16 日用 AliDNS 查询，captive.apple.com、configuration.ls.apple.com 和 mzstorekit.itunes.apple.com 返回 42.202.215.179，musicstatus.itunes.apple.com 返回 42.202.215.180。Mac 通过 Wi-Fi 向这些地址发送带原域名的 HTTPS 请求，四个证书均验证成功。联网检测路径返回 200，其余三个根路径返回 404。验证范围为大陆接入和 TLS，未测试 StoreKit 购买或音乐账户状态。

三个新主机沿用区域表的精确直连。联网检测的上游说明只验证了裸域，但实际提交写为后缀。项目保留已有精确直连，并在普通和区域直连表去重前排除同名后缀；具体子域如果日后单独收录，仍能按自身规则匹配。两种发布格式均覆盖四个裸域与对应子域的回归检查。[联网检测补丁](https://github.com/v2fly/domain-list-community/pull/4280/files) · [三个精确主机](https://github.com/v2fly/domain-list-community/pull/4287)

## 正则转换缺口

`config/coverage-review.json` 逐条记录暂未找到已验证等价转换的正则、处理理由和代表性回归样本。检查从已校验输入重新读取省略项，并核对 manifest，不只相信一份手写清单。

新出现的未登记正则、记录与源不一致、已登记样本的策略变化都会阻止发布。上游删除正则后，对应记录列为 inactive，供后续清理。不会执行上游正则，也不会把正则随意扩大成共享 CDN 后缀。

登记的 8 种正则及其代表性结果（不提供 DNS 答案）：

| 类型 | 样本当前如何处理 |
| --- | --- |
| 两类 awsdns-cn 主机 | 无域名直连命中，进入 IP 兜底/默认代理；有真实 DNS 答案时可能不同 |
| mihayo 的 akamaized 主机 | 命中普通代理后缀 |
| zh.okaapps 主机 | 中文站及其 CDN 精确直连，其他子域走代理。12 月 16 日候选中该正则已转为 inactive |
| 两类 Epic myqcloud 下载主机 | 已由 myqcloud.com 后缀直连 |
| 指定 googlevideo 主机 | 受保护代理优先，维持 PROXY |
| 指定 xn--ngstr-lra8j 主机 | 命中普通代理后缀 |

每条同时检查外部后缀反例。这些合成样本用于检查规则边界，不对应实际服务器，也不覆盖正则的全部可能匹配。报告的整体覆盖结论始终是 UNKNOWN；“登记并接受暂时省略”不等于“缺口已经修好”。

## 问题记录与回归测试

`tests/incidents.json` 把问题背景、公开的本地验证文档、测试编号和实测范围关联起来，复用 `tests/routing_cases.json` 的测试，避免重复维护断言。缺少证据文件、引用不存在的用例或用例失败都会阻止检查通过。

初始记录包括国际品牌中国服务误走代理、国内业务受海外 CDN 解析影响，以及 iPhone ChatGPT 代理路径。加入了手机实际观察到的 OpenAI、ChatGPT 长连接和静态资源主机。Claude 仅保留静态保护回归，不调用其服务。Steam 下载、完整 iCloud 同步仍未完成验证。

问题记录应包含脱敏后的必要证据、复现条件、期望策略和边界反例。修复后运行完整检查。这套机制不会自动收集或上传浏览记录，也不会自动给上游发送 issue。

## 使用和限制

```sh
# 当前清单、转换缺口和事件回归；不代表已完成版本间比较。
python scripts/check_source_quality.py --output .build/source-quality.json
# 自动发布必须提供包含 dist/ 和 sources/sources.json 的旧快照目录。
python scripts/check_source_quality.py --previous-root .build/previous-root --require-baseline --output .build/source-quality.json
```

JSON 保存完整证据，同名 Markdown 和 Actions 摘要提供简要结果。该机制仍无法自动认定上游分类的真伪、重建上游所有删除动机或发现尚未收录的新业务。语义检查是静态的，不代替运营商网络下的原生客户端测试。

本轮本地验证：90 项单元/故障测试、118 项路由/DNS 契约、559,387 个域名边界及 IPv4/IPv6 精确集合审计、离线复现、actionlint 均通过。专项故障覆盖删除父后缀后仍保留子域、新增父子冲突、等价合并、未知正则、样本回归、缺失旧快照及复核指纹过期/跨版本失效。命令行失败测试确认报告保存且配置文件不变。未修改订阅配置、Mac 或 iPhone 设置。

### 2026-12-04 的中国地址表口径与失效域名

上游将 china.txt、china6.txt 恢复为仅 BGP 数据，另发布 china-rir.txt、china-rir6.txt 继续包含未公告的中国注册地址。项目改用后者，保持此前的 BGP 加 RIR 口径。12 月 3 日快照的 IPv4 前缀数为 4,133（仅 BGP）和 6,255（含 RIR），正式基线为 6,226。相对基线，仅 BGP 表移除 59,087,872 个 IPv4 地址和约 63% 的 IPv6 覆盖；含 RIR 的 IPv4 表只移除 150,528 个、新增 12,800 个。记录数和地址覆盖检查继续执行。

来源迁移审批绑定新旧完整 sources.json 的摘要，任何其他来源修改都要另审。含 RIR 的注册兜底仍可能包含未实际路由的地址，适用边界沿用旧口径；这次未将大规模收缩作为普通每日更新接受。[上游拆分](https://github.com/gaoyifan/china-operator-ip/commit/74030c39ae554571790a62302d8e706cb2843d55) · [两种数据用途的讨论](https://github.com/gaoyifan/china-operator-ip/issues/67)

v2fly 以失效为由删除 123juzi.com、123juzi.net。12 月 4 日对两者根域与 www 的 A、AAAA 查询全部返回 NXDOMAIN。项目撤掉这两条普通直连后缀，具体地址仍按现有 IP 规则分流。[删除记录](https://github.com/v2fly/domain-list-community/pull/4340)

本轮本地候选使用固定上游提交构建。110 项测试、210 个路由用例、559,849 个域名边界及两族地址集合审计通过，Mihomo 内核 40 项隔离检查通过。另以候选为基线联网预演下一轮更新，返回 NO_CHANGE，离线复现和来源审查均通过。未导入日用客户端。

### 2026-12-09 的 bytevcloudvod.com 撤表

dnsmasq-china-list 在 12 月 5 日删除该域名，Loyalsoldier 增强表随后同步移除。v2fly 的 bytedance 文件仍将其收录，项目合并来源后继续整域直连，触发了撤表复核。dnsmasq 删除提交未说明原因，故不认定为已注销或已转手。[删除提交](https://github.com/felixonmars/dnsmasq-china-list/commit/14e2b9a6932d1a651a1ae8b583fd96b85fd9f8da)

本次 AliDNS 与 Google DNS 查询根域和 www 均返回 SERVFAIL，Google 的 AAAA、NS 查询也返回 SERVFAIL。查询失败不足以证明全部业务子域失效。项目收回普通整域直连，将可解析的主机交给已有地址规则；后续更具体的上游业务条目仍独立匹配。

本地使用 12 月 8 日失败任务的固定来源快照复现原配置哈希，再移除这一条直连后缀。另行预演 12 月 9 日快照发现增强表新增 271 条、移除 1,634 条，并有 ovscdns.net、sinaapp.com 两项撤表分歧，变化预算未通过。首轮先针对原失败候选完成修复，后续批量复核见下文。

原候选修复版通过 110 项单元及故障测试、216 个路由用例、558,325 个域名边界与地址集合审计、离线逐字节复现，以及 Mihomo 内核 40 项隔离检查。和原失败候选逐行比较只删除 bytevcloudvod.com 的后缀直连。这属于首轮固定快照验证；后续批量处理和更新预演以新记录为准。

后续已对照 dnsmasq 前后文件逐项核实 1,905 条变更，移除撤回的整域直连，暂缓 271 条新增整域直连。单次域名变更复核绑定旧新完整配置、独立审计及原预算摘要，保留原始超限记录，IP 超预算继续阻塞。详见[十二月九日批量复核](reviews/2026-12-09/README.md)及完整清单。

### 2026-12-12 的来源冲突

国际 Qwen、微软三个撤表主机及香港授时入口的处置，见[12 月 12 日复核](reviews/2026-12-12/README.md)。记录包含失败快照、随后一次上游更新及 154 条域名来源增删。
