# sub-pool

每小时自动聚合公开代理订阅源：抓取 → 去重 → TCP 延迟测速 → 输出订阅文件。

## 订阅地址

- sing-box：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/singbox.json`
- Clash / Mihomo：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/clash.yaml`
- v2ray（base64）：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/v2ray-base64.txt`

## 工作方式

- `sources.txt`：订阅源列表，一行一个
- `update.py`：抓取、解析（vless / hysteria2 / vmess / anytls / naive / snell / wireguard）、去重、并发测速、排序取前 150
- `.github/workflows/update.yml`：每小时第 17 分钟跑一次，也支持手动触发
- `output/meta.json`：本次更新时间、节点数、中位延迟、各地区节点数

## 地区分组

节点名里能识别出地区（国旗 emoji、中文地名、US/JP/SG 等代码）的，会按地区归类：

- 节点按「地区 + 延迟」排序，同地区的编号连续
- Clash：`PROXY` 里可选 `AUTO` 或具体地区组（`日本 JP`、`美国 US`…），每个地区组是 url-test 自动择优
- sing-box：`proxy` selector 里可选 `auto` 或地区 tag（`JP`、`US`…），每组都是 urltest
- 识别不出地区的归到 `OTHER`

## 协议与排序

保留的协议：vless（reality / vision）、hysteria2、vmess、anytls、naive、snell、wireguard。trojan、shadowsocks、tuic、shadowtls 不收录。

地区组内排序优先级：vless+reality > vless+vision > anytls > hysteria2 > 其它 > vmess。

注意：naive / snell / wireguard 只写进 sing-box 配置，Clash 配置里没有（mihomo 映射不可靠）。

## 说明

节点全部来自公开渠道，可用性随时变化；测速只测连通性（TCP 节点用 TCP 握手，hysteria2 这类 QUIC 节点用 UDP 探测），不代表实际可用带宽。
