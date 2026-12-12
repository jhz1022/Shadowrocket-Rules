# 直连覆盖的代理规则复核

以 `8293fd1` 为基线。125 条完整覆盖的代理规则中，本轮调整 [50 条](decisions.tsv)。首轮对照覆盖 252 个公开主机，Win11 桥接直连，Mac 临时使用代理，逐项核对原生 PROXY 记录。29 个主机做了直连复测。HTTP 拒绝、重定向和证书异常分别记录。

## 规则范围

- 33 条优先代理，含 32 个后缀和 1 个精确主机。小米只调整 `c.mi.com` 分支，建行只调整 `ru.ccb.com` 分支。GitLab 香港资源桶只匹配主机本身，其他 OSS 租户按原规则分流。
- 17 条收窄直连。16 个域族合计保留 34 个精确直连主机，其余由普通代理规则接管。长桥只将 `www.lbkrs.com` 改为代理，活动页面及其资源仍直连。
- 阿里云保留 `account-cn.alibabacloud.com`。国际站后缀退出增强直连，`api`、`cn`、`status` 三个原有精确直连也改为代理。MiniMax 和 Moonshot 的国际接口及 Kimi 国际平台走代理，中国接口和中文平台保留原策略。[阿里云国际门户](https://next.api.alibabacloud.com/openmeta/guide) · [中国账号入口](https://docs.qoder.cn/user-guide/firewall-configuration) · [MiniMax 区域说明](https://github.com/MiniMax-AI/cli/blob/main/README.md)
- `qiao-cn.com` 依据完整区域来源中的 `full:qiao-cn.com @cn` 只保留裸域。先前的整域直连来自增强表。单独选择 Google 的 126 条区域记录时有 2 条正则，超过原比例上限；完整区域来源含 1,127 条记录和 7 条正则，原检查继续生效。

按相同的规则顺序统计，仍有 76 条普通代理被前置直连覆盖，包含本轮未调整的 75 条和长桥的普通后缀。长桥的 www 例外先于后缀命中。`conflicts.json` 还记录受保护代理、人工例外和上游规则的重叠，条数包含已处理的情况。

## 资源复测

下列五个主机原来由后缀直连覆盖。官网和公开页面核对后，Win11 对实际引用的资源路径均取得 200，现保留精确直连。

| 主机 | 公开依据 |
|---|---|
| ms.kuke.com | [库客音乐](https://ms.kuke.com/)的播放器脚本 |
| static.tigerbbs.com | [老虎社区文章](https://www.laohu8.com/post/694499639)引用的图片 |
| static.powercx.com | [问卷发布说明](https://www.powercx.com/help/23)引用的图片 |
| cdn.zh.okaapps.com | [Oka 中文站](https://zh.okaapps.com/)的样式表 |
| webcnstatic.yostar.net | [悠星官网](https://www.yostar.net/)的脚本及样式表 |

长桥 `activity.lbkrs.com` 引用的 `assets.lbkrs.com` 脚本也返回 200。老虎社区脚本来自 `c1.itigergrowtha.com`，按原路径直连。Qoder 的三个 `api*.qoder.sh` 公开 ping 接口返回 pong，本轮只调整 `qoder.com`。海外服务跳转到其他后缀时仍由目标域名自己的规则决定。[Qoder 连通性检查](https://docs.qoder.com/troubleshooting/common-issue)

## 验证范围

本地候选 147,248 条规则。独立审计 554,047 个边界样本，130 个由直连转为代理，两个中国地址集合均无变化。Shadowrocket 和 Mihomo 各 2,725 个路由用例通过。Mihomo v1.19.34 隔离内核完成 979 项检查，包含 311 个主机的 HTTP 路由与 DNS 选择。带基线来源审核、原变化预算、离线复现均通过，联网预演为 NO_CHANGE。

候选尚未导入设备。校园授权、媒体播放、真实问卷填写和提交、账户登录、证券交易、游戏更新及模型调用均未验收。
