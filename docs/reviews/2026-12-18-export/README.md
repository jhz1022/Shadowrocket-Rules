# 区域直连重复项复核

基线为 `eb94925`。Loyalsoldier 调整导出流程，停止把境外分类下的 `@cn` 记录再次合入中国分类。项目单独读取 v2fly 区域表，因此增强表里消失的条目仍可能有相同来源。旧审核对 `amp-api-edge.apps.apple.com` 生成临时代理，与此前人工确认的 App Store 精确直连冲突。[导出流程变更](https://github.com/Loyalsoldier/domain-list-custom/pull/161/files) · [列表生成流程](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/f2a44bc22869f5f62b2d66276c52459118826725/.github/workflows/run.yml)

## 逐项判定

[1,787 条来源变化](changes.tsv)保留原始增删、命中规则和子域样本。IP 表示进入地址分流，解析失败时默认代理。

- 增强表撤下 633 条。555 条在前后区域表均有同名同类型记录，34 条仍由增强表上级后缀覆盖。其余 44 条与中国加速表撤回清单一致，其中 43 条回到 IP 分流，`heyuedi.com` 命中已有代理。[旧加速表](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/726f16779ff7356117c4e73e3ec10599d3fcca25/china-list.txt) · [新加速表](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/56b01baefe7b9f61f1172599c6901417c6e30737/china-list.txt)
- 增强表新增 303 条。其中 60 个子域此前由 8 个父域覆盖，父域仍在区域表中。9 个新增范围暂缓直连，含加速表新增的 6 项和原始分类带 `@ads` 的 3 项。其余沿用既有覆盖或排除。
- 代理表撤下 657 条，656 条由两版共有的代理后缀覆盖。原 `clickserver.googleads.com` 后缀被新的 `googleads.com` 覆盖，冲突主机精确代理隔离。192 条新增代理中，`browser.events.data.msn.cn` 仅隔离该分支。
- 区域表新增两台 Apple 主机。`amp-api-edge.media.apple.com` 已有 [iCloud+ 实测](../../ICLOUD_STORAGE.md)和精确直连，实际命中一致。`sandbox.itunes.apple.com` 此前走代理，继续精确代理隔离。[iCloud+ 来源](https://github.com/v2fly/domain-list-community/pull/4502) · [沙盒来源](https://github.com/v2fly/domain-list-community/pull/4501)

## 验证

原始 962 项复核中，439 项撤表与 519 项重叠逐一确认实际命中一致。另 4 项涉及 3 个范围，保留隔离。队列由 167 项增至 179 项，含上述 9 项暂缓直连与 3 项代理隔离。原始和最终候选均通过原变化预算。最终没有代理转直连的边界变化，IPv4、IPv6 地址集合与基线一致。

独立候选共 147,231 条规则，Shadowrocket、Mihomo 各通过 2,725 个路由用例。Mihomo 隔离内核检查覆盖 App Store、iCloud+、沙盒、共享父域和新增待审主机。新旧快照重复构建及联网预演均通过。未进行账户、购买或沙盒交易测试。
