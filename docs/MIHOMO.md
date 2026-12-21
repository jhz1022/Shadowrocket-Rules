# Windows 长期开启 Clash Verge Rev

适用基线为 Clash Verge Rev 2.6.0、Mihomo 1.19.35、单个 VLESS + TCP + TLS 节点。iPhone 继续用原来的 Shadowrocket 订阅。公共配置中没有节点，首次使用前要在本机接入自己的节点。

## 一次配置

1. 备份当前可用的配置，保留旧客户端以便回退。先保持 Verge 的 TUN 和系统代理关闭。**两套 TUN 不可同时接管默认路由**。
2. 在订阅页添加远程配置，地址见下。把自动更新间隔设为 1440 分钟，首次下载需有可用的 GitHub 访问路径。仓库每天 12:23（北京时间）检查上游，有变动且全部检查通过才发布。客户端刷新与仓库发布时间彼此独立。
3. 右键该订阅，选择「扩展覆写配置」。已有 3x-ui 的 HTTPS Mihomo 订阅时，优先用下文的自动更新模板。若只有单个节点，则复制[单节点模板](../config/verge-node.example.yaml)，在客户端内替换节点地址、端口、UUID 和证书对应的 SNI。传输、flow、指纹及 ALPN 以真实入站设置为准。保留证书校验。UDP 未经实测，初始关闭，确认两端都支持后再打开。不要把私有配置写回 Git、截图或上传诊断记录。
4. 选择规则模式，关闭系统代理、局域网共享和单独的 DNS 覆写。检查全局扩展没有覆盖分组、规则、DNS。核对运行配置中 PROXY 只含自己的节点，健康时可以打开境外站点。若仍显示 REJECT，先修复本地扩展。
5. 安装并启用服务模式，停止旧客户端的 TUN，再开启 Verge 的虚拟网卡。界面可覆盖订阅字段，在首页的「网络设置」选择「虚拟网卡模式」，点齿轮。选 Mips，打开自动设置全局路由、自动选择流量出口接口和严格路由，MTU 1500。DNS 模式用 Auto 或 Hijack，DNS 劫持填写 `any:53,tcp://any:53`。保存后核对运行配置。[Mihomo TUN 文档](https://wiki.metacubex.one/config/inbound/tun/)说明 Windows 启用自动路由时 Auto 默认使用 Hijack，严格路由用于阻止多网卡 DNS 绕行。订阅默认关闭 TUN，由界面管理开关。测试通过后再开启随系统启动和静默启动。
6. 执行下方验收，手动更新一次，重启客户端后再次核对。独立 YAML 与远程订阅分开保存。不要把实际节点写进下载的公共 YAML。

~~~text
https://raw.githubusercontent.com/jhz1022/Shadowrocket-Rules/main/dist/mihomo/Mihomo.yaml
~~~

## 节点也要自动更新时

如果 3x-ui 已提供受信任的 HTTPS Mihomo 订阅，可用下面的独立 YAML **替换整个单节点模板**。仅向自己控制的订阅端点发送请求。使用仅含一个 VLESS 节点的专用订阅，确认端点能从国内直连，返回内容支持 TCP + TLS，节点列表和证书有效。此模式信任提供者更新的节点参数，排除直连类型不能替代服务端审查。详见 [3x-ui 导出说明](3X_UI_SUBSCRIPTION.md)。

升级时先确认公共版本清单有 `dns_only` 和 `subscription-bootstrap`。已使用旧模板时，在该订阅专属扩展顶层补上以下 `rule-providers` 段，保留自己的 `proxy-providers` 和 `proxy-groups`。把 `payload` 中的示例改成订阅 URL 的主机名，使用小写 ASCII，不带通配符、端口、路径或令牌。使用 IP 地址的 HTTPS 端点可省略整个 `rule-providers` 段，证书仍须有效。

~~~yaml
rule-providers:
  subscription-bootstrap:
    type: inline
    behavior: domain
    payload: ["subscription.example.invalid"]
proxy-providers:
  nodes:
    type: http
    url: "https://subscription.example.invalid/mihomo/REPLACE_LOCALLY"
    path: ./proxy_provider/nodes.private.yaml
    proxy: DIRECT
    interval: 3600
    size-limit: 16777216
    header:
      User-Agent: [mihomo]
    exclude-type: "direct|reject|reject-drop|pass|compatible"
    health-check:
      enable: true
      lazy: false
      interval: 300
      url: https://www.gstatic.com/generate_204
proxy-groups:
  - name: PROXY
    type: select
    use: [nodes]
    empty-fallback: REJECT
~~~

**首次启动**时，节点提供者走 DIRECT，但未分类域名默认要通过代理 DNS 解析。新模板给这个主机名单独指定国内直连 DoH，避免空节点组阻断首次下载。该解析策略对同名主机的其他查询也适用，建议使用独立订阅主机名，确保国内可访问且无跨域重定向。规则不为它添加通用直连出口，不改变子域、相似域名或其他未知域名的 DNS。节点服务器自身仍使用 proxy-server-nameserver。切换订阅域名时同步修改 payload。

[Verge 的合并规则](https://www.clashverge.dev/guide/extend.html)允许覆盖这一个规则提供者。避免在扩展内填写 nameserver-policy，否则会替换整张表。若原先手动固定过订阅 IP，请先核对是否还需要固定。仅更新公共 YAML 无法为旧模板补齐私有主机名。回退时恢复原来的订阅及扩展，保留上次可用的本地缓存。

节点检查每五分钟运行一次，状态可在客户端查看。探测失败也可能是检查目标异常。不能保证客户端主动弹出系统通知。静态单节点模式需手动测延迟。两个模式都没有 DIRECT 备用节点。节点故障期间，已知直连域名仍可用，受保护服务与依赖代理 DNS 的未知域名可能不可用。

## 分流与本机验收

- 公网直连域名返回真实 IP，经 223.5.5.5 和 223.6.6.6 明文 UDP 查询。受保护及未知域名采用 Fake-IP，解析通过代理访问加密 DNS。未知域名若解析到中国 IP 可直连，再未命中才交给代理。节点引导解析独立走国内加密 DNS。
- 局域网 IP 段直连且不主动解析。对于 .lan、.local、home.arpa 及反向查询等私有名字，内核默认返回空结果，避免送到公网 DNS。NAS 若依赖内部名称，请在本地 hosts 提供精确映射或使用内网 IP。检查映射盘、打印机、休眠恢复、切换 Wi-Fi 和有线网络后的连通性。
- Windows 联网检测仅放行 www.msftconnecttest.com 和 dns.msftncsi.com。访问 http://www.msftconnecttest.com/connecttest.txt 应返回 Microsoft Connect Test。再核对国内网站、受保护服务、未分类域名和节点中断时的连接记录。
- 进程识别使用 strict，按需查找。没有游戏、浏览器、进程或大范围端口豁免。嗅探关闭。节点不支持 UDP 时，代理域名和最终兜底有拒绝保护。由 IP 阶段明确判为直连的流量仍走直连。
- IPv4 为验证基线。系统 IPv6、应用私有 DoH、其他 VPN 和虚拟网卡可能绕开预期路径。启用后检查实际 IPv4、IPv6 及 DNS 出口。若异常，先关闭 Verge TUN，再恢复旧客户端。不要同时启动两套隧道。

## 实机验收

在仓库根目录的 Windows Python 3.12 环境安装 requirements-test.txt。以下工具按需运行，无需加入自启动或 Clash 脚本。默认以当前仓库构建为准，请用同版订阅验收。

~~~powershell
python scripts/verify_verge_windows.py --traffic
pktmon list
python scripts/probe_verge_dns.py --components 155 157
~~~

- 第一行只读本地生成配置和运行内核，检查 TUN、DNS 策略顺序、分流规则、节点选择和自动启动。加上 `--traffic` 会向百度、GitHub、ChatGPT 建立 TLS 连接，用源端口关联 TUN 连接和实际出口。报告只有检查项和结果。切换分支时可用 `--reference` 指向正在部署的公共 YAML。旧公共配置缺少订阅解析入口时，自动节点模式的 cold_start 会报告 false。
- 最后一行需要管理员权限。示例编号仅供说明，**执行前必须换成本机出网网卡编号**，Hyper-V 外部交换机需同时检查对应 vEthernet 和物理网卡，不要填 TUN 网卡。确认 Packet Monitor 空闲且无筛选器，测试期间独占使用。只采集指定组件的 53 端口短包，临时文件限当前用户访问，完成后清理。会向本机 7874 DNS 发出国内对照请求，通过系统解析和显式 TCP、UDP 53 查询随机测试名。必须观察到对照、所有测试返回 Fake-IP 且外网未出现这些测试名才通过。没有对照或捕获不完整时不能下结论。此测试不覆盖浏览器自带 DoH、其他网卡或所有 IPv6 场景。
- 启动后和休眠恢复、切换网络后各跑一次，另核对 NAS、Hyper-V、联网检测和节点刷新。勿上传本地配置、日志或抓包。实机验收与 CI 内核隔离测试的范围见[第三轮报告](ROUND3.md)。

## 维护与验证

构建、审计和内核回环测试在仓库与 CI 完成。客户端只使用原生订阅和静态扩展。开发者可用 scripts/prepare_mihomo_nodes.py 离线生成私有 YAML，或用 scripts/check_mihomo_subscription.py 单独验证自己的订阅语法。运行时不需要这些工具。私有 URL 只从本地私密文件读取，禁止放进命令行或工作流。

参考 [Verge 订阅扩展](https://www.clashverge.dev/guide/extend.html)、[2.6.0 下载逻辑](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.6.0/src-tauri/src/utils/network.rs#L232-L242)、[Mihomo 规则集](https://wiki.metacubex.one/config/rule-providers/)、[代理集合](https://wiki.metacubex.one/config/proxy-providers/)、[DNS](https://wiki.metacubex.one/config/dns/) 和 [TUN](https://wiki.metacubex.one/config/inbound/tun/)。
