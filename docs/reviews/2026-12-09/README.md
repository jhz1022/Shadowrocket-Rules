# 十二月九日上游批量变更复核

新增 271 条的后续处置见[新增规则复核](../2026-12-09-additions/README.md)。以下保留上一轮结果。

以正式版 ae4ccc2 为基线，对 Loyalsoldier 4f4b1bf7e40f3c2d18b9b8a49e8d1c0bea489670 的增强表和其余固定来源进行比较。当前复核只生成本地候选。

## 来源与逐项范围

增强表新增 271 条、删除 1,634 条，全部为 DOMAIN-SUFFIX。逐条比较 dnsmasq-china-list 在 12 月 2 日与 12 月 8 日的文件，全部新增都在其新增集合中，全部删除都在其删除集合中。v2fly 原始直连类别、本项目区域类别、Apple 中国表及普通代理表没有相应域名集合变化。历史文件说明变化来源，不能据此判定每个业务的可用性。Loyalsoldier 的生成流程读取这些上游可变分支，历史文件日期不等于每次下载的精确时刻。

[旧文件](https://github.com/felixonmars/dnsmasq-china-list/blob/a81e0aa9cbdb18942d912e8ca884176240e7a779/accelerated-domains.china.conf) · [新文件](https://github.com/felixonmars/dnsmasq-china-list/blob/69161c2efcdcdab54333821b60829f33f38ec2db/accelerated-domains.china.conf) · [增强表构建流程](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/master/.github/workflows/run.yml)

[完整清单](domains.tsv) 覆盖 1,905 条，每条包含来源变化、根域和 www 的 DNS 状态、IP 分类，以及根域和代表性子域的旧新规则。[撤表清单](withdrawals.tsv) 与 [新增待核清单](pending.tsv) 方便独立查看。

## 两项来源分歧

ovscdns.net 在 dnsmasq-china-list 有独立删除提交。AliDNS 与 Google DNS 对根域 A 都返回 NOERROR 无地址，www 返回 NXDOMAIN。根域没有 A 记录对基础设施域名很常见，不能据此判断具体子域已经停用。

sinaapp.com 也有独立删除提交。AliDNS 对根域 A 返回 203.98.7.65，www 查询失败；Google DNS 对根域和 www 均返回 SERVFAIL。指定根域地址，使用 Mac 物理接口 en7、保留原域名发起 HTTPS，连接超时。没有从这次测试推断全部新浪云应用都不可用。

两条删除提交都未解释业务原因。候选撤回两条普通整域直连，已有更具体的业务规则继续优先匹配，余下请求按已有代理或 IP 规则处理。静态专项覆盖根域与子域，分别注入大陆、境外及无应答三种结果。

[ovscdns.net 删除](https://github.com/felixonmars/dnsmasq-china-list/commit/f1dac8650b2b178bbe79c0e26e712fe28e5c1b8e) · [sinaapp.com 删除](https://github.com/felixonmars/dnsmasq-china-list/commit/f739f28ed546660a2a421022899af2ae4eacd8b0)

## 批量处理

对每条来源记录查询根域与 www 的 A，共 3,810 次，通过 AliDNS 获取结果。根据本次候选的中国 IPv4 表划分地址，私网单列。查询超时、SERVFAIL、NXDOMAIN、成功无 A 都保存在逐项清单。一次 A 查询既不能覆盖全部子域，也不能证明 AAAA 和业务流程。

| 来源变化 | 含中国表内应答 | 只有表外应答 | 只有私网应答 | 无可用 A 或查询失败 |
|---|---:|---:|---:|---:|
| 新增 271 条 | 159 | 55 | 2 | 55 |
| 删除 1,634 条 | 35 | 870 | 4 | 725 |

撤表处理遵从上游撤回普通直连依据的事实，删除后逐条检查原域名与一个新子域，共 3,268 个点都从直连转为代理。对于尚未命中具体代理规则的名称，真实请求得到中国地址时仍能命中 IP 直连。域名有中国 A 应答并不等于应继续覆盖所有子域。

本轮暂缓全部 271 条新增的整域直连。即便 159 条至少一个入口返回中国地址，也不足以证明整域业务都适合直连。候选在这 271 条边界上的旧新判定一致，保留已有 IP 判断或具体规则。清单中的待核依据需要补充业务主机、官网或正常使用流程，之后可以逐项缩小范围收录。

## 大批变化的发布控制

原预算原值保留。未经复核的候选仍因 3,268 个域名判定点变化被阻止。来源撤表的根域及代表性子域已逐条验证，当前配置没有 PROXY 转 DIRECT 的变化，因而只登记这批撤回的单次复核。

复核指纹同时绑定旧新完整配置 SHA-256、整个独立审计报告和原预算；任何候选、基线、统计或预算改变都会使其失效，到期也会失效。原始超限项仍出现在报告中。出现任何 PROXY 转 DIRECT 或 IP 变化超预算时，这种批次复核都无法放行。这样可以处理有证据的批量撤回，同时继续阻止后续未知大批变化。

## 验证结果

最终候选 SHA-256 为 ccaa0519c3e20099029cf8e8bf26943958c519ab70eb36851e6cc58db7422b33。111 项单元及故障测试、两端 228 个路由用例、557,509 个域名边界及两族 IP 精确集合检查通过。Mihomo 内核 40 项隔离检查通过，未配置真实节点或接管软路由。最终收紧的复核机制专项 6 项测试通过。

以本候选作为下一轮基线重新联网构建，结果为 NO_CHANGE，随后离线逐字节复现和带基线来源审查通过。本轮未提交、推送或导入日用设备。
