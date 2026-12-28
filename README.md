# Shadowrocket 与 Clash Verge Rev 分流规则

> 墙外有更广阔的信息，也有偏见、误解和未经证实的说法。多看一种声音，是为了多一份判断的依据。愿你始终保有独立思考的心：不因观点顺耳就全盘接受，也不因立场不同就急着否定。多查证、多思考，把判断留给自己。

iPhone 与 Windows 共用一套分流策略，公开分享。以「绕过大陆」为基础，让国内及适合直连的服务尽量直连，海外服务按规则走代理，未命中的流量默认代理。

## iPhone 使用 Shadowrocket

在 Shadowrocket 的「配置」页从 URL 添加：

```text
https://raw.githubusercontent.com/jhz1022/Shadowrocket-Rules/main/dist/Shadowrocket.conf
```

也可以在 Shadowrocket 的「配置」页扫码添加：

<img src="docs/assets/config-qr.png" alt="Shadowrocket 配置订阅二维码" width="280" height="280">

选择「使用配置」，首页的「全局路由」设为「配置」，再选择自己的节点并连接。

**这里只提供分流配置，不提供节点。** 每天北京时间 00:47、12:23 计划检查上游，GitHub 可能延迟调度。两次都执行完整审核，内容不变时不重复发布。客户端刷新配置后才会使用新版。更新情况可在 [Actions](https://github.com/jhz1022/Shadowrocket-Rules/actions) 查看。

## Windows 使用 Clash Verge Rev

公共订阅地址为 `https://raw.githubusercontent.com/jhz1022/Shadowrocket-Rules/main/dist/mihomo/Mihomo.yaml`。
部署前确认[主分支版本清单](https://raw.githubusercontent.com/jhz1022/Shadowrocket-Rules/main/dist/mihomo/manifest.json)中的 `target` 为 `Clash Verge Rev`。

**公共配置没有节点**。先按[Windows 部署说明](docs/MIHOMO.md)在该订阅的独立 YAML 扩展中接入自己的节点，核对生效配置，再开启 TUN。无需本地扩展脚本。空节点组拒绝连接，避免受保护服务意外直连。

使用 3x-ui 自动更新节点时，请在**订阅专属扩展**中按[无缓存启动说明](docs/MIHOMO.md#节点也要自动更新时)填写订阅的精确主机名。已在用旧扩展的用户也需要补上这一项。公共配置不会获取或推断你的私有订阅域名。

两端从相同的有序规则生成。Windows 另加两条精确的联网检测规则，使用原生域名和 IP 规则集，规则随单个订阅一起更新。[规则审计与体积对比](docs/POLICY_AUDIT.md)记录了删减实验与限制。

## 分流方式

- 局域网、国内网站及上游收录的可直连服务优先直连。
- 国外服务的中国站点和国内下载节点单独判断，例如 Bing 中国、iCloud 中国、Steam 国内下载，不按品牌一概代理。
- Claude、OpenAI、Copilot 等受保护服务优先走代理；Google 按具体服务分类，中国下载和字体资源可直连。
- 未分类域名解析后按中国 IP 规则判断，最后由代理兜底；不因 `.cn` 后缀直接放行。中国政府、教育域按服务类别直连。

iPhone 使用首页当前选择的代理节点，没有复杂的地区分组，也不包含广告拦截、MITM、脚本或重写。

## 几点说明

- **DNS**：iPhone 直连使用当前网络的系统 DNS，Windows 对已知直连公网域名使用指定的国内 DNS。代理侧及未分类域名使用代理解析或经代理访问的加密 DNS。未分类服务仍可能受海外 DNS 的 CDN 调度影响。
- **IPv6**：默认采用 IPv4 兼容设置。这不等于关闭手机或电脑的系统 IPv6；iPhone 建议开启小火箭「隧道 → 包括所有网络」，重连后检查实际出口。
- **UDP**：节点不支持转发时拒绝请求，不回退到直连；部分游戏、语音等功能需要支持 UDP 的节点。
- **体积**：完整规则内置在一份配置中。小火箭导入后显示的大小可能包含数据库和索引，不能直接用来推算下载量或运行内存。去重仅移除已被完整覆盖的规则，新增直连例外单独复核。

规则会随上游更新，但无法保证所有地区、运营商和服务都始终适用。遇到异常，可先在小火箭的连接记录中查看命中的规则和出口；检查方法见 [客户端检查说明](docs/CLIENT_TEST.md)。

## 来源

感谢这些持续维护的数据来源：

- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)：增强直连列表、Apple 中国服务。
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)：国内域名及国外服务的中国节点分类。
- [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules)：代理域名列表。
- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip)：中国 IPv4 / IPv6 地址段。
- [Public Suffix List](https://github.com/publicsuffix/list)：域名边界校验。

构建、排查与测试记录见 [docs](docs/)。代码及组合配置按 [GPL-3.0](LICENSE) 分发，上游数据的许可与署名见 [NOTICE](NOTICE.md)。
