# 12 月 12 日自动更新复核

基线为 `36e56b3`。按 GitHub 失败任务记录的八份来源重建，配置摘要与来源审核报告均与远端一致。三次定时更新分别有 2、5、11 条阻塞，最后一次涉及六个域名或主机。[失败任务及报告](https://github.com/jhz1022/Shadowrocket-Rules/actions/runs/48875678347)

## 六个冲突入口

| 入口 | 处理和依据 |
|---|---|
| `qwen.ai`、`qwenlm.ai` | 两个国际服务域及其子域走代理。v2fly 已将它们转入国际 AI 分类，Qwen 服务条款列出新加坡运营主体。两个根域与两个 chat 主机在 AliDNS、DNSPod 返回的 A 均在中国表外。`www.qianwen.com` 保留国内直连，本次大陆 HTTPS 请求取得千问中文首页。[上游变更](https://github.com/v2fly/domain-list-community/pull/4422) · [服务条款](https://qwen.ai/termsservice) |
| `collaborateppe`、`msdn`、`surface`，均位于 `download.prss.microsoft.com` 下 | 三个主机逐一核对，dnsmasq 分别撤表，v2fly 的精确 @cn 条目标注源自该表。两家解析器分别查询三个主机的 A 和 AAAA，全部返回 NXDOMAIN。三个主机改为精确代理，优先于残留的 @cn 条目。`collaborate.download.prss.microsoft.com` 与复数 `surface.downloads.prss.microsoft.com` 仍直连。撤表及解析结果不足以判定永久停用。[固定版本的来源说明](https://github.com/v2fly/domain-list-community/blob/af726614e140010acaafbc8f2c26899ba048de1e/data/microsoft) |
| `time.hko.hk` | 香港天文台公开授时主机，使用前置精确代理，与同服务的 `stdtime.gov.hk` 一致。原 `hko.hk` 后缀继续处理其他主机。两家解析器均取得 A 和 AAAA。未做真实 UDP 授时或校时。[香港天文台](https://www.hko.gov.hk/sc/nts/ntime.htm) · [上游 NTP 清单](https://github.com/v2fly/domain-list-community/pull/4366) |

## 从发布版到最新来源

[154 条域名来源增删](source-changes.tsv)逐行列出来源、上游依据及前后命中。同一域名可出现在多个来源。“IP 兜底”表示没有固定域名命中，解析到中国地址时直连，境外地址或无应答时走默认代理。

- 增强表撤下 126 个后缀，新增 5 个。131 条都核对了 dnsmasq 对应提交中实际修改的行。撤下的三个微软主机按上表处理，其余 123 个根域回到 IP 分流。
- 普通直连表新增的 `qingtingfm.com` 在发布版已整域直连。普通代理表新增和撤下各 10 条，包含国际 Qwen、授时精确主机及后续新增的 `buygpt.pro`。区域表与 Apple 中国表的解析条目无增删。
- 公共后缀表更新后，用于过滤的 6,953 条 ICANN 注册边界完全相同。中国地址表沿用含 RIR 的来源。IPv4 地址集合新增 20,992、移除 25,088，IPv6 仅有移除，两族均通过原变化预算。

五个新增后缀均核对了根域和 www。AliDNS、DNSPod 查询 A 和 AAAA，有公网 A 的入口用物理接口绑定目标地址、校验证书并请求公开首页。

| 来源 | 决定 |
|---|---|
| `dishang.com` | 迪尚有国内工装及海外业务。两个入口返回大陆 A，HTTPS 均返回防护页 403，暂按 IP 分流。[集团介绍](https://www.dishang.com/) |
| `lakecn.com` | 根域跳转至 www，返回影视聚合首页。两个入口的 A 在中国表外，未取得大陆运营主体或区域业务依据，按 IP 分流。 |
| `bjybzjx.com`、`blueyeeeee.xyz` | 两个根域均无 A、AAAA，两个 www 均为 NXDOMAIN。上游提交只给出域名，暂按 IP 分流。 |
| `sztbkj.com` | 只收录裸域与 www。裸域两轮 HTTPS 均跳至同业务 www，www 两轮均返回天钡中文首页。两轮解析取得的 A 为 139.196.181.231，未取得 AAAA。第二轮 DNSPod 对 www 的一次查询中断，AliDNS 及 HTTPS 复测成功。其他子域仍按原规则。[天钡中文站](https://www.sztbkj.com/) · [品牌资料](https://www.chongdiantou.com/brand/1765277719822.html) |

## 验证范围

最终配置 SHA-256 为 `51310b9d96dc8deaf2a8a2548fdf43ae4606d5ab66ffc0b185b3ef607233208d`。失败快照和最新快照分别与发布版比较，来源审核均无阻塞，未新增审批记录。最新候选在 554,221 个域名边界样本中有 251 个由直连转为代理、2 个由代理转为直连（天钡两个入口，按无 DNS 应答统计）。两族 IP 产物与各自来源地址集合完全一致。

111 项单元及故障测试通过，12 月 9 日收录的 60 个入口仍逐项命中原有精确直连规则。Shadowrocket 与 Mihomo 各通过 2,564 个路由用例。Mihomo v1.19.34 在隔离环境完成 46 项检查，包括香港授时精确主机及其子域的路由和 DNS 分流。候选完整离线复现；以候选为基线联网更新返回 NO_CHANGE，产物逐字节一致。公开首页和解析检查未使用账户。未导入设备，真实节点、Qwen 对话、微软下载、香港授时和照片同步未在本候选上验收。
