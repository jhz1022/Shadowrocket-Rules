# Windows 长期开启 Clash Verge Rev

适用基线为 Clash Verge Rev 2.6.0、Mihomo 1.19.35、单个 VLESS + TCP + TLS 节点。iPhone 继续用原来的 Shadowrocket 订阅。公共配置中没有节点，首次使用前要在本机接入自己的节点。

## 一次配置

1. 备份当前可用的配置，保留旧客户端以便回退。先保持 Verge 的 TUN 和系统代理关闭。**两套 TUN 不可同时接管默认路由**。
2. 在订阅页添加远程配置，地址见下。把自动更新间隔设为 1440 分钟，首次下载需有可用的 GitHub 访问路径。仓库每天 12:23（北京时间）检查上游，有变动且全部检查通过才发布。客户端刷新与仓库发布时间彼此独立。
3. 只编辑这份订阅的独立 YAML 扩展。复制[单节点模板](../config/verge-node.example.yaml)，在客户端内替换节点地址、端口、UUID 和证书对应的 SNI。传输、flow、指纹及 ALPN 以真实入站设置为准。保留证书校验。UDP 未经实测，初始关闭，确认两端都支持后再打开。不要把私有配置写回 Git、截图或上传诊断记录。
4. 选择规则模式，关闭系统代理、局域网共享和单独的 DNS 覆写。检查全局扩展没有覆盖分组、规则、DNS。核对运行配置中 PROXY 只含自己的节点，健康时可以打开境外站点。若仍显示 REJECT，先修复本地扩展。
5. 安装并启用服务模式，停止旧客户端的 TUN，再开启 Verge 的虚拟网卡。界面可覆盖订阅字段，核对实际生效的是 mixed 栈、自动路由、自动检测网卡、严格路由、MTU 1500，DNS 劫持包含 UDP 和 TCP 的 53 端口。订阅默认关闭 TUN，由界面管理开关。测试通过后再开启随系统启动和静默启动。
6. 执行下方验收，手动更新一次，重启客户端后再次核对。独立 YAML 与远程订阅分开保存。不要把实际节点写进下载的公共 YAML。

~~~text
https://raw.githubusercontent.com/jhz1022/Shadowrocket-Rules/main/dist/mihomo/Mihomo.yaml
~~~

## 节点也要自动更新时

如果 3x-ui 已提供受信任的 HTTPS Mihomo 订阅，可用下面的独立 YAML **替换整个单节点模板**。仅向自己控制的订阅端点发送请求。使用仅含一个 VLESS 节点的专用订阅，确认端点能从国内直连，返回内容支持 TCP + TLS，节点列表和证书有效。此模式信任提供者更新的节点参数，排除直连类型不能替代服务端审查。详见 [3x-ui 导出说明](3X_UI_SUBSCRIPTION.md)。

~~~yaml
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

**首次启动要能在没有代理时解析订阅端点**。若该域名没有独立直连解析路径，可在相同扩展的顶层 hosts 中仅映射自己的订阅域名到已核实的固定 IP，并保留 localhost 映射。证书仍须匹配原域名。IP 会变或不清楚解析路径时，选单节点模板。节点服务器自身使用独立的 proxy-server-nameserver。不要在扩展中填写 nameserver-policy，避免覆盖整张策略表。

节点检查每五分钟运行一次，状态可在客户端查看。探测失败也可能是检查目标异常。不能保证客户端主动弹出系统通知。静态单节点模式需手动测延迟。两个模式都没有 DIRECT 备用节点。节点故障期间，已知直连域名仍可用，受保护服务与依赖代理 DNS 的未知域名可能不可用。

## 分流与本机验收

- 公网直连域名返回真实 IP，经 223.5.5.5 和 223.6.6.6 明文 UDP 查询。受保护及未知域名采用 Fake-IP，解析通过代理访问加密 DNS。未知域名若解析到中国 IP 可直连，再未命中才交给代理。节点引导解析独立走国内加密 DNS。
- 局域网 IP 段直连且不主动解析。对于 .lan、.local、home.arpa 及反向查询等私有名字，内核默认返回空结果，避免送到公网 DNS。NAS 若依赖内部名称，请在本地 hosts 提供精确映射或使用内网 IP。检查映射盘、打印机、休眠恢复、切换 Wi-Fi 和有线网络后的连通性。
- Windows 联网检测仅放行 www.msftconnecttest.com 和 dns.msftncsi.com。访问 http://www.msftconnecttest.com/connecttest.txt 应返回 Microsoft Connect Test。再核对国内网站、受保护服务、未分类域名和节点中断时的连接记录。
- 进程识别使用 strict，按需查找。没有游戏、浏览器、进程或大范围端口豁免。嗅探关闭。节点不支持 UDP 时，代理域名和最终兜底有拒绝保护。由 IP 阶段明确判为直连的流量仍走直连。
- IPv4 为验证基线。系统 IPv6、应用私有 DoH、其他 VPN 和虚拟网卡可能绕开预期路径。启用后检查实际 IPv4、IPv6 及 DNS 出口。若异常，先关闭 Verge TUN，再恢复旧客户端。不要同时启动两套隧道。

## 维护与验证

构建、审计和内核回环测试在仓库与 CI 完成。客户端只使用原生订阅和静态扩展。开发者可用 scripts/prepare_mihomo_nodes.py 离线生成私有 YAML，或用 scripts/check_mihomo_subscription.py 单独验证自己的订阅语法。运行时不需要这些工具。私有 URL 只从本地私密文件读取，禁止放进命令行或工作流。

参考 [Verge 订阅扩展](https://www.clashverge.dev/guide/extend.html)、[2.6.0 下载逻辑](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.6.0/src-tauri/src/utils/network.rs#L232-L242)、[Mihomo 规则集](https://wiki.metacubex.one/config/rule-providers/)、[代理集合](https://wiki.metacubex.one/config/proxy-providers/)、[DNS](https://wiki.metacubex.one/config/dns/) 和 [TUN](https://wiki.metacubex.one/config/inbound/tun/)。
