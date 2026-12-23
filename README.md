# singbox-rules

自动化每日同步上游规则集，并通过官方最新稳定版 `sing-box` 编译为 `.srs` 二进制规则集。不同上游通过独立无历史分支完全隔离，长期运行不产生历史体积膨胀。

## 分支结构

| 分支 | 上游来源 | 目录结构 | 更新时间（北京时间） | 协议 |
| :--- | :--- | :--- | :--- | :--- |
| `main` | 本仓库构建代码 | `.github/workflows/`、`scripts/` | 按需维护 | [AGPL-3.0](./LICENSE) |
| `sukka` | [ruleset.skk.moe](https://ruleset.skk.moe)（仅 `sing-box/`） | `sing-box/{domainset,non_ip,ip}/*.srs` | 每日 04:00 | AGPL-3.0 |
| `loyalsoldier` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)（全量 `geoip` + `geosite`） | `geoip/geoip-*.srs`、`geosite/geosite-*.srs` | 每日 07:30 | GPL-3.0 |

## 使用示例

### 1. Sukka 上游（`sukka` 分支）

```json
{
  "tag": "skk-apple-cn",
  "type": "remote",
  "format": "binary",
  "url": "[https://raw.githubusercontent.com/Jamfly/singbox-rules/sukka/sing-box/non_ip/apple_cn.srs](https://raw.githubusercontent.com/Jamfly/singbox-rules/sukka/sing-box/non_ip/apple_cn.srs)"
}
```

### 2. Loyalsoldier 上游（`loyalsoldier` 分支）

```json
{
  "tag": "geosite-google@cn",
  "type": "remote",
  "format": "binary",
  "url": "[https://raw.githubusercontent.com/Jamfly/singbox-rules/loyalsoldier/geosite/geosite-google@cn.srs](https://raw.githubusercontent.com/Jamfly/singbox-rules/loyalsoldier/geosite/geosite-google@cn.srs)"
},
{
  "tag": "geoip-cn",
  "type": "remote",
  "format": "binary",
  "url": "[https://raw.githubusercontent.com/Jamfly/singbox-rules/loyalsoldier/geoip/geoip-cn.srs](https://raw.githubusercontent.com/Jamfly/singbox-rules/loyalsoldier/geoip/geoip-cn.srs)"
}
```

## 版权与开源声明

本仓库仅对上游规则集进行自动化二进制格式编译，不修改上游规则内容：

- `sukka` 分支规则版权归原作者 [Sukka](https://github.com/SukkaW) 所有，遵循 [AGPL-3.0](https://github.com/Jamfly/singbox-rules/blob/sukka/LICENSE) 协议。
- `loyalsoldier` 分支规则版权归原作者 [Loyalsoldier](https://github.com/Loyalsoldier) 及上游社区所有，遵循 [GPL-3.0](https://github.com/Jamfly/singbox-rules/blob/loyalsoldier/LICENSE) 协议。
