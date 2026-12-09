# 十二月九日新增规则复核

其中 72 条可读首页的后续结果见[继续复核](../2026-12-09-readable/README.md)。本文保留上一轮结果。

接续[上一轮批量变更复核](../2026-12-09/README.md)，检查暂缓收录的 271 个新增后缀。基线为 681bfdc。历史待核表保留，本次结果另存。

本轮增加 14 个域名下的 23 个精确入口，未批准任何整域直连。其余 257 条暂不新增固定直连；14 条已收录入口的域名，其余子域也仍按原规则处理。

## 收录范围

| 业务 | 精确入口 | 业务依据 |
|---|---|---|
| 开博效率软件 | 757abc.com、www.757abc.com | [官网产品、技术支持和帮助入口](https://www.757abc.com/) |
| 氢离子 | ali-doctor.com、www.ali-doctor.com | [阿里健康业务介绍](https://www.alihealth.cn/zh-CN/about/)及医学工具首页；根域跳转 www |
| Art Design Pro | www.artd.pro | [项目仓库](https://github.com/Daymychen/art-design-pro)列出文档地址 |
| 东莞市松山湖中心医院 | dg3yy.com、www.dg3yy.com | [市政府医院简介](https://www.dg.gov.cn/zwgk/ggqsydwxxgk/wsjk/content/post_3979432.html)列出官网 |
| 东莞轨道交通 | dggdjt.com、www.dggdjt.com | [运营官网](https://www.dggdjt.com/)及[公司声明报道](https://www.thepaper.cn/newsDetail_forward_26040209)中的官网地址一致 |
| 嘉立创钣金 | jlc-bj.com、www.jlc-bj.com | [嘉立创下单帮助](https://m.jlc.com/portal/server_guide_42908.html)列出入口 |
| 嘉立创机电工坊 | jlc-jdgf.com、www.jlc-jdgf.com | [社区协议](https://www.jlc-jdgf.com/agreement)说明业务归属；[深交所披露材料](https://reportdocs.static.szse.cn/UpFiles/rasinfodisc1/202604/RAS_202604_2216451340EBA697C84116AB31FA98AEBCD72B.pdf)列出域名 |
| 雷电加速器 | ldboost.com、www.ldboost.com | [关于页](https://www.ldboost.com/about.html)列出产品和运营方，[App Store](https://apps.apple.com/cn/app/id6758335983)列出同一官网；未核验加速节点 |
| Lodop | www.lodop.net | [打印控件官网文档](https://www.lodop.net/faq/pp39.html)；根域 404，未收录 |
| MaaFramework | maafw.com | [仓库](https://github.com/MaaXYZ/MaaFramework)及其[部署流程](https://github.com/MaaXYZ/MaaFramework/actions/workflows/deploy-website.yml)确认网站；www 为 NXDOMAIN |
| 美碧 | mb518.com、www.mb518.com | [官网](https://www.mb518.com/)公开门店管理产品；根域跳转 www |
| 天籁K歌 | tlkg.com、www.tlkg.com | [官网](https://www.tlkg.com/)公开公司、音频技术及产品 |
| 西安市知识产权保护中心 | www.xaippc.com | [机构官网](https://www.xaippc.com/)与[保护中心名录](https://www.zjippc.org.cn/web/files/2026-04-28/d1eec6e82bff47b998b4455899174d4c.pdf)；根域跳向 HTTP，未收录 |
| 苏易标签 | www.yixlab.com | [关于页](https://www.yixlab.com/about/)与产品说明；根域证书已过期，未收录 |

精确规则按主机匹配，不区分 URL 路径。同一主机上的登录、接口和下载也会匹配；本次实测只覆盖公开首页。未测试登录、付款、挂号、收银、上传、媒体播放或加速节点，不能据此认定整个业务已经可用。

## 检查记录

[完整处置表](review.tsv)覆盖全部 271 条；[精确收录表](accepted.tsv)列出 23 个主机；[未收录表](pending.tsv)保留另外 257 条；[网络观测表](observations.tsv)保留 542 个根域和 www 的逐项应答、状态及标题。

根域和 www 分别查询 AliDNS、DNSPod 的 A。对取得公网 A 的名称，使用 Mac 物理接口 en7、绕过代理、绑定查询所得地址，保留域名校验证书并请求 HTTPS 首页。未跟随跳转，也未执行页面脚本；重定向目标另按具体主机检查。私网地址不访问，错误、超时和空应答均保留。IP 分类采用本次构建固定的中国 IP 表，不把它当作业务归属证明。

收录入口完成第二轮解析和 HTTPS 复测。开博根域、雷电根域第二轮有 DNSPod 查询失败，首次双解析一致，复测 AliDNS 仍为中国表内地址且 HTTPS 成功；没有把失败记为正常。对 14 个域名的根域及 www 补查两家解析器 AAAA：已得到的 IPv6 地址均在中国表内，也有空应答及查询失败。未进行原生 IPv6 连接测试。

两轮 HTTPS 均只验证当次选择的一个公网 A，不代表同一域名所有 CDN 节点、各运营商、全部地区或所有时段都可用。网页自报备案号只作旁证，未通过工信部实时核验。业务材料采用可确认的仓库、官方文件、产品说明或官网内容；其中以官网自身内容确认的入口，证据强度低于外部官方文件交叉确认。

## 仍待核实

| 未收录情况 | 条数 |
|---|---:|
| 只有中国 IP 表外地址 | 55 |
| 根域及 www 均未取得可用 A | 55 |
| 出现非公网 A | 2 |
| 存在表内外差异 | 1 |
| 有中国表内 A，但首页检查未形成有效业务依据 | 72 |
| 有可读首页，业务归属或服务范围仍未确认 | 72 |

例如 www.linkease.net、tencentmaas.com 出现非公网应答，本轮未访问；gxb.icu 与 www 的表内外结果不同；fjnews.com 返回“爱近邻”，eezygoapi.com 返回“轩辕春秋”，不能只按名称猜业务。1panel.dev 的表外地址和默认 Welcome 页面也不足以证明它是应当固定直连的 1Panel 服务入口。没有把这些情况解释成永久停用或恶意域名。

暂缓固定直连不等于强制代理。没有命中更具体规则的请求仍可通过中国 IP 表直连；表外或无法解析时保持原有处理。整域排除清单、受保护代理、IP 表及变化预算都不放宽。

## 验证

最终 Shadowrocket 配置 SHA-256：58111f4da182d7b74abdb143f54ee165c3e520ae11e36cd91a4f8f92cb2163b9。

- 111 项单元及故障测试通过。
- Shadowrocket 文本路由与 Mihomo 展开规则各 1,079 个用例通过，包含全部 271 条的未收录子域及五个未收录根域 / www 的地址与解析失败场景。
- 独立审计检查 554,307 个域名边界，变化恰好为 23 个精确主机从代理转为直连；没有删除规则，两族中国 IP 集合完全一致。
- 带基线来源审查、原变化预算检查、完整离线复现通过。固定来源、整域排除、代理保护、变化阈值和此前单次批量撤表的审批记录均未修改。
- Mihomo v1.19.34 内核隔离检查 114 项通过，其中 23 个新入口分别验证 HTTP 直连和本地 DNS，14 个域名分别验证未收录子域的表内 / 表外分流。测试使用本地 DNS、节点和地址替身，不代表真实 VLESS 节点或软路由验收。
- 在隔离副本联网重建，结果为 NO_CHANGE，完整产物与候选逐字节一致。

最后仅修订说明文字并重建来源记录，两端运行配置与通过全套测试的版本逐字节相同。没有更新 Mac 或 iPhone 的配置；未验证账户业务及原生 IPv6 连接，未提交或推送。
