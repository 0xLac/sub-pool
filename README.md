# sub-pool

每小时自动聚合公开代理订阅源：抓取 → 去重 → 延迟测速 → 输出订阅文件。

## 订阅地址

- sing-box：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/singbox.json`
- Clash / Mihomo：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/clash.yaml`
- v2ray（base64）：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/v2ray-base64.txt`

## 工作方式

- `sources.txt`：订阅源列表，一行一个
- `update.py`：抓取、解析（vless / trojan / hysteria2 / anytls / naive / snell / wireguard）、去重、并发测速、按协议配额取前 300
- `.github/workflows/update.yml`：每小时第 17 分钟跑一次，也支持手动触发
- `output/meta.json`：本次更新时间、节点数、中位延迟、各地区节点数、各协议节点数

## 地区分组

节点名里能识别出地区（国旗 emoji、中文地名、US/JP/SG 等代码）的，会按地区归类：

- 节点按「地区 + 延迟」排序，同地区的编号连续
- Clash：`PROXY` 里可选 `AUTO` 或具体地区组（`日本 JP`、`美国 US`…），每个地区组是 url-test 自动择优
- sing-box：每个地区两个组 —— `<code>`（selector，手动挑节点）和 `<code>-auto`（urltest，按延迟自动切换）；`all-auto`（只在各地区 `-auto` 组之间选最优）、`all`（全部节点，手动选）、`proxy`（默认 `all-auto`）、`GLOBAL`
- 识别不出地区的归到 `other`

## 广告过滤

Clash 配置内置 [AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) 规则集（rule-provider，behavior: domain，每天更新），规则第一条 `RULE-SET,AWAvenue-Ads-Rule,REJECT`，命中即拒绝。sing-box 配置不含广告规则。

## 协议与排序

保留的协议：vless（reality / vision）、trojan、hysteria2、anytls、naive、snell、wireguard。vmess、shadowsocks、tuic、shadowtls 不收录。

地区组内排序优先级：vless+reality > vless+vision > anytls > hysteria2 > trojan > 其它。

协议配额（不足时由其它协议补位）：vless 120 / trojan 60 / hysteria2 60 / anytls 20 / naive、snell、wireguard 各 10。

注意：naive / snell / wireguard 只写进 sing-box 配置，Clash 配置里没有（mihomo 映射不可靠）。

## 说明

节点全部来自公开渠道，可用性随时变化。测速测的是真实握手：TCP 节点做 TCP 握手，hysteria2 做 QUIC 握手（aioquic），握手失败即丢弃，延迟为真实握手 RTT，不代表实际可用带宽。

## 许可证

MIT License (Non-Commercial)，见 [LICENSE](LICENSE)。允许使用、修改、分发，禁止商用。
