# 共享规则审计与体积对比

以下为 2ca7a2f 输入快照的对比。每天的数据量会变，以当次 CI 审计附件为准。配置命中与网站在某个运营商网络下是否可用是两个问题。

## 为什么保留直连和代理两层

域名未命中会进入 IP 判定。解析到中国 IP 仍可直连，其余由代理兜底。审计将这个中间状态单列为 IP_STAGE。自动更新时，明确代理改为 IP 判定、IP 判定改为直连、明确代理改为直连三类变化合计受原有风险上限约束。

Shadowrocket 原文件 4,948,374 字节，147,135 条规则，包括 109,338 条普通直连、26,687 条普通代理、9,724 条中国 IP 规则。使用相同的 2,733 个路由和解析触发用例，把各层分别在内存中移除，其他条件不变。

| 实验 | 节省字节 | 出口变化 | 额外触发解析 | 失败用例 |
| --- | ---: | ---: | ---: | ---: |
| 去掉普通直连 | 3,670,028 | 45 | 38 | 45 |
| 去掉普通代理 | 920,500 | 2 | 58 | 60 |
| 去掉完全被前序规则覆盖的域名 | 5,678 | 0 | 0 | 0 |

出口和解析变化可能出现在同一个用例。模拟返回中国 IP 时，删除代理层会使 gemini.google.com 和 generativelanguage.googleapis.com 改走直连。完全遮挡的 143 条中，69 条同向，74 条方向不同。保留原始优先级和冲突证据，iPhone 输出逐字节不变。客户端显示的导入占用还需在真机上分别测量。

源审计记录 770 个交叠边界、191 个隔离项和 7 处正则转换缺口。交叠本身不代表误判。当前输入与本次输出有 552,023 个静态边界样本，零偏差，IPv4 和 IPv6 并集一致。真实服务可用性、所有未列子域及应用自带 DNS 仍需单独验证。

## Windows 规则格式

用 domain 保存精确域名与带 +. 的后缀，用 ipcidr 保存原始 IPv4 和 IPv6 网段。LAN 的域名和地址拆开，地址保留 no-resolve。Windows 只在保护层之后加入两条精确的联网检测规则。静态检查逐条还原顺序和标志，内核检查每个规则集实际载入数量。压缩采用带引号的 YAML 流式数组。大于 3.5 MiB 提醒，超过 3.75 MiB 阻止发布。

同机使用 Mihomo 1.19.35 的一次离线对比。启动校验用 -t，预热一次后取五次中位数。MRS 由同一版内核的 convert-ruleset 生成，大小含主文件和全部规则集。回环测试用相同的本地 DNS、SOCKS 节点和 HTTP 服务替代公网，每个主机预热五次，再取三十次请求中位数。MRS 与内嵌测试的规则来自同一批输入。数值受本机负载影响。

| 指标 | 旧 classical | 内嵌 domain / ipcidr | 本地 MRS 样本 |
| --- | ---: | ---: | ---: |
| 总字节数（早期候选） | 5,416,433 | 2,661,275 | 771,507 |
| 启动校验毫秒 | 222 | 336 | 42 |
| 受保护域名回环毫秒 | 0.83 | 0.82 | 0.81 |
| Gemini 回环毫秒 | 14.99 | 1.02 | 0.76 |
| 未分类域名回环毫秒 | 17.00 | 1.48 | 1.27 |

后续加入局域网私有名字本地空应答策略，最终内嵌文件 2,661,229 字节。回环数据包含建连开销，不能推算公网速度或实际吞吐量。MRS 在本地加载更快，远程独立刷新多个文件还需要解决版本一致性、初次下载和失败回滚。当前采用单文件原生索引，接受启动校验的额外开销。

## 复查

使用 Python 3.12 安装 requirements-test.txt。运行下列命令后查看 .build/layers.json 中的命中赢家、具体受影响的用例和各层字节数。每日流程同时保留上游校验、变更审计、离线复现和健康检查。原生回环测试使用临时端口，强制关闭 TUN。

~~~sh
python scripts/build.py --offline --check
python scripts/audit.py --output .build/policy-audit.json
python scripts/check_source_quality.py --output .build/source-quality.json
python scripts/check_routing_contract.py
python scripts/analyze_policy.py
python scripts/check_mihomo.py
python -m unittest discover -s tests -v
python scripts/verify_mihomo_native.py --binary /path/to/mihomo
~~~
