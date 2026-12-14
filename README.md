# reality-sni-hardener

给 Xray REALITY 节点换一个「自洽」的伪装域名（dest / serverNames）：
扫描服务器所在 /24 网段，找出同网段邻居站点中支持 TLS 1.3 + h2
的真实域名，用它替换掉大站伪装，并自动完成备份、校验、重启、
回落证书验证，失败自动回滚。

## 为什么大站 SNI 是破绽

很多 REALITY 教程推荐把 dest 设成 `www.tesla.com:443`、
`www.microsoft.com:443`、`www.apple.com:443` 这类大站。问题在于：

- **SNI 与 IP 归属不符**：你的服务器 IP 属于云厂商机房（如 AWS、
  Azure、GCP 的某个区域），却声称自己是特斯拉/微软官网。审查方
  做主动探测时，拿着你的 IP 连上去，看到的证书和归属对不上，
  这是 REALITY 节点很典型的指纹。
- **热门伪装的统计特征**：大站 SNI 被成千上万个节点共用，按
  「SNI + IP 段」批量标记非常容易。
- **地理不一致**：大站域名通常解析到 CDN 的全球节点，和你服务器
  所在地区毫无关系。

换成同网段邻居的真实站点后，IP 归属、地理位置、证书三者自洽：
探测方看到的就是一个普通的小网站，流量在运营商眼里也是访问
同地区站点的正常 HTTPS。

## 原理

1. 并发探测本机公网 IP 所在 /24 的全部主机 443 端口，做 TLS
   握手（ALPN 提供 h2 + http/1.1），取证书 SAN 域名。
2. 筛选支持 **TLS 1.3 + h2** 的候选（REALITY 回落需要目标站
   支持这两项，否则特征不完整）。
3. 验证候选域名：DNS 解析结果包含同网段 IP、HTTPS 请求有正常
   响应。两者都满足的标 `*`，优先选。
4. 备份 xray 配置，替换所有 REALITY inbound 的 `dest` 与
   `serverNames`，`xray run -test` 校验，重启服务。
5. 用 `openssl s_client` 以新 SNI 连本机端口，验证回落拿到的是
   目标站的真实证书；任何一步失败自动恢复备份并重启。

## 用法

要求：Linux 服务器，已装 Xray（systemd 服务名默认 `xray`），
Python 3.8+，openssl。扫描脚本零第三方依赖（装了 `cryptography`
会优先用它解析证书，没装则走内置的 DER 解析降级）。

```bash
git clone https://github.com/<your-name>/reality-sni-hardener.git
cd reality-sni-hardener
chmod +x harden.sh scan_neighbors.py

# 只扫描看看邻居里有什么候选，不改任何配置
./harden.sh --dry-run

# 交互模式：扫描后按编号选域名，自动完成替换/校验/重启/验证
sudo ./harden.sh

# 直接指定域名（跳过扫描）
sudo ./harden.sh example.com

# 非默认路径/服务名
sudo ./harden.sh --config /etc/xray/config.json --service xray example.com
```

只想看候选表也可以单独跑扫描脚本：

```bash
python3 scan_neighbors.py                 # 自动探测公网 IP 的 /24
python3 scan_neighbors.py 203.0.113.0/24  # 指定网段
python3 scan_neighbors.py --json          # JSON 输出
```

输出示例（占位数据）：

```text
network 203.0.113.0/24: 33 hosts answer TLS on 443
  203.0.113.10     TLSv1.3  h2        example.com, www.example.com
  ...

candidates (TLS1.3 + h2):
 * example.com        seen_on=203.0.113.10 dns=203.0.113.10 https=200
   other-example.net  seen_on=203.0.113.20 dns=198.51.100.7 https=200

* = DNS resolves inside the scanned /24 and HTTPS answers: preferred dest/SNI choice
```

## 注意事项

- **客户端必须同步改 SNI**：服务端换完之后，所有客户端配置里
  的 `sni` / `servername` 都要改成新域名，旧 SNI 立刻连不上。
  建议先改一台设备验证通了，再推广到其他设备，并删掉旧节点
  配置避免混用。
- **小站有消失风险**：邻居小站可能关站、换 IP、证书过期，届时
  回落失效、节点可能连不上。隔几个月重跑一次 `--dry-run`
  检查当前域名还活着；脚本每次都会留带时间戳的备份。
- **不要选 CDN 域名**：证书 SAN 里是 `*.cloudflare.com`、
  `*.akamai.net` 这类 CDN 通配名的直接跳过——那等于又把归属
  暴露成 CDN，和大站伪装是同一类破绽。脚本已过滤通配 SAN，
  但人工挑选时仍要注意域名实际解析是否落在同网段。
- **优先选 `*` 标记的**：DNS 解析包含同网段 IP 的域名自洽度
  最高；只有证书出现、DNS 却解析到别处的域名次之。
- **扫描礼仪**：工具只对 /24 做一次 TLS 握手探测，不发任何
  应用层请求（候选验证时对域名首页发一个普通 GET）。不要拿它
  去扫不属于你的网段做其他用途。
- 本工具降低的是被识别/封锁的概率，不保证永不被封。节点 IP
  本身被标记时，换 SNI 也救不回来。

## 文件

| 文件 | 说明 |
|---|---|
| `scan_neighbors.py` | 扫描 /24 输出候选域名表，零第三方依赖 |
| `harden.sh` | 一键扫描→选域名→备份→替换→校验→重启→验证→失败回滚，支持 `--dry-run` |

## License

MIT，见 [LICENSE](LICENSE)。
