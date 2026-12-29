# sub-pool

每 2 小时自动聚合公开代理订阅源：**抓取 → 去重 → 延迟测速 → 按协议配额输出**。

## 订阅地址

- sing-box：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/singbox.json`
- Clash / Mihomo：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/clash.yaml`
- v2ray（base64）：`https://raw.githubusercontent.com/0xLac/sub-pool/main/output/v2ray-base64.txt`

## 工作方式

- `sources.txt`：11 个公开订阅源，一行一个
- `update.py`：抓取 → 解析 → 去重 → 并发测速（TCP / QUIC 真实握手）→ 按协议配额截断 → 分别生成 sing-box 与 Mihomo 配置
- `.github/workflows/update.yml`：**每 2 小时一次**（UTC 偶数小时 = 北京时间偶数小时），每天 12 次；也支持手动触发
- `output/meta.json`：更新时间、节点数、中位延迟、各地区/各协议节点数、两边各自的节点数与地区数

## 协议清单（11 种，每协议上限 200）

| 协议 | sing-box | Mihomo | 输出 |
|---|---|---|---|
| VLESS（含 Reality / Vision / XHTTP） | ✅ | ✅ | 双写 |
| Trojan | ✅ | ✅ | 双写 |
| VMess | ✅ | ✅ | 双写 |
| Shadowsocks（仅现代 AEAD） | ✅ | ✅ | 双写 |
| Hysteria2 | ✅ | ✅ | 双写 |
| TUIC v5 | ✅ | ✅ | 双写 |
| AnyTLS | ✅ | ✅ | 双写 |
| ShadowTLS | ✅ | ✅ | 双写 |
| WireGuard | ✅ | ✅ | 双写 |
| **Naive** | ✅ | ❌ | **仅 `singbox.json`** |
| **mieru** | ❌ | ✅ | **仅 `clash.yaml`** |

**Naive 只有 sing-box 支持，mieru 只有 Mihomo 支持** —— 所以两份输出的节点数与地区数会不一样，`meta.json` 里分别记录（`singbox_nodes` / `clash_nodes`）。

### SS 加密白名单

只收现代 AEAD：

```
aes-256-gcm                       chacha20-ietf-poly1305
aes-128-gcm                       2022-blake3-aes-128-gcm
2022-blake3-aes-256-gcm           2022-blake3-chacha20-poly1305
```

**已破解 / 已被识别的加密直接丢弃**：`rc4-md5`、`aes-256-cfb`、`aes-128-cfb`。

> 注：公开源里 SS-2022 占比不到 1%（实测 1487 个 SS 节点里只有 10 个），所以 SS 组实际收的是现代 AEAD 而非纯 SS-2022。

### 配额与排序

- **每协议硬上限 200，不跨协议补位** —— 某协议不足 200 不会拿别的协议节点来填
- **地区保底**：每个识别出的地区至少保留 5 个节点（`MIN_PER_REGION`，仍受协议配额约束）。没这条的话，节点少的地区（韩国/香港/新加坡往往只有一两个）一旦全死就整组报废。`OTHER` 不参与保底 —— 它本来就已经是最大的一类
- 协议内排序优先级：Reality > Vision > XHTTP > AnyTLS > Hysteria2 > TUIC / ShadowTLS > Trojan > WireGuard / SS > VMess > mieru > Naive，同级按延迟
- 延迟 > 800ms 的节点直接丢弃

### 关于冷门协议

公开免费源几乎只产 `vmess / vless / trojan / ss / hysteria2`。`tuic`、`naive`、`mieru`、`shadowtls`、`wireguard` **实测覆盖为 0**，这些协议组通常是空的 —— 解析能力保留着，方便你自己搭的节点走同一套流程。

## 地区分组

节点名里能识别出地区的，会按地区归类。识别靠两套规则：

- **国旗 emoji** —— 96 个国家 / 地区
- **文字规则** —— 81 条，覆盖中文地名、英文全称、城市名、2 字母代码（如 `意大利` / `italy` / `milan` / `it` 都归到 IT）

**地区保底**：每个识别出的地区至少保留 5 个节点，避免小地区整组报废。

- 节点按「地区 + 延迟」排序，同地区的编号连续
- Clash：`PROXY` 里可选 `AUTO` 或具体地区组（`日本 JP`、`美国 US`…），每个地区组是 url-test 自动择优
- sing-box：每个地区两个组 —— `<code>`（selector，手动挑节点）和 `<code>-auto`（urltest，按延迟自动切换）；`all-auto`（只在各地区 `-auto` 组之间选最优）、`all`（全部节点，手动选）、`proxy`（默认 `all-auto`）、`GLOBAL`
- 识别不出地区的归到 `other`

## 广告过滤

两份配置**都内置** [AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)：

- 规则在生成时下载并**内联**进配置（不用 remote rule-provider / rule-set）—— 手机端 `raw.githubusercontent.com` 拉不到时也不会导致配置加载失败
- sing-box：内联成一条 `action: reject` 规则
- Clash：展开成 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR` 四类 `REJECT` 规则，排在 `MATCH` 之前

## 说明

节点全部来自公开渠道，可用性随时变化。**实测衰减很快：更新 8 小时后约 70% 的节点已经连不上** —— 这也是更新频率定为每 2 小时的原因。

测速测的是**真实握手**：TCP 节点做 TCP 握手，hysteria2 / tuic 做 QUIC 握手（aioquic），握手失败即丢弃；延迟为真实握手 RTT，不代表实际可用带宽。

分组测速 URL 用的是 `http://cp.cloudflare.com/generate_204`（Cloudflare，国内可达、响应快），**不用 Google 的 `gstatic.com`** —— 后者在国内被墙，节点能连但翻不出去时会整片测速 timeout。

## 许可证

[MIT + No Capture License (MITNC-1.1)](LICENSE) —— SPDX `LicenseRef-MITNC-1.1`，源码可用但**不是 OSI 认可的开源许可证**。

简单说：个人和普通公司可以随便用、修改、分发、闭源再分发甚至出售；但**对公众施加不对称 AI 研究限制、或只向 VIP 开放前沿模型能力的 AI 公司及其关联方**，不授予任何权利（详见 LICENSE 第 2 节）。
