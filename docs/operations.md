# 部署与运维

## 机器与域名

- 一台就能跑。要让很多设备稳定使用，建议至少两台，放在不同地区，一台出问题时设备会自动走另一台。
- 配置：1 核 / 1 GB 足够，瓶颈是带宽。按月流量计费的套餐，见下面的「带宽估算」。
- DNS：每台一条 A 记录（有 IPv6 就再加 AAAA），**直接指向机器，不要开 CDN 代理**，因为 UDP 端口和 WebSocket 都要直连。
- 端口：TCP 80、TCP 443、UDP 7842。云厂商的安全组也要放行。
- 客户端里内置的中继列表要和实际部署一致。加机器或改名后，记得同步客户端的列表。

## 首次部署

1. 从本仓库的 GitHub Release 下载对应架构的包（`baocode-relay-vX.Y.Z-linux-x86_64.tar.gz` 或 `-aarch64`），传到机器上：

   ```sh
   gh release download vX.Y.Z -R baocode-dev/relay -p '*x86_64*'
   scp baocode-relay-*-x86_64.tar.gz root@<机器>:/root/
   ```

2. 在机器上安装：

   ```sh
   tar xzf baocode-relay-*-x86_64.tar.gz && cd baocode-relay-*-x86_64
   sudo ./deploy/install.sh relay.example.com ops@example.com
   ```

   脚本会：建 `baocode-relay` 系统用户；装二进制；配置不存在时写 `/etc/baocode-relay/relay.toml`；写空的 `banned.txt`；调大 QUIC 用的内核缓冲区；ufw / firewalld 开着的话就放行端口；装 systemd 服务并启动。

3. 等一分钟，Let's Encrypt 证书签下来后，在任何地方检查：

   ```sh
   curl -fsS https://relay.example.com/healthz
   ```

   第一次部署想先试流程，可以在 `relay.toml` 里 `[tls]` 加 `staging = true`，用 Let's Encrypt 的测试环境（证书不受信任，客户端连不上，只用来验证签发），确认没问题后删掉 `/var/lib/baocode-relay/certs` 再改回去。

4. 用 Docker 也可以：

   ```sh
   docker build -t baocode-relay .
   docker run -d --name relay --restart always --network host \
     -v /etc/baocode-relay:/etc/baocode-relay:ro -v baocode-relay:/var/lib/baocode-relay \
     baocode-relay
   ```

   推荐用 `--network host`，因为 UDP 打洞要用到真实的源地址和端口。

## 机器上已有 Caddy / nginx 占着 80/443

域名和证书交给反向代理，中继在后面：

- `relay.toml` 里 `behind_proxy = true`：中继在 `[bind] http` 上用明文提供服务，不绑 `https`；`[tls]` 用 `mode = "files"` 指向代理的证书，只给 UDP 7842 上的 QUIC 地址发现用（每小时重读一次，代理续期后自动跟上）。
- Caddyfile：

  ```
  relay.example.com {
      reverse_proxy baocode-relay:3340
  }
  ```

- compose 里中继和代理在同一个网络，只映射 `7842:7842/udp`；把代理的证书目录只读挂进去。Docker 映射的 UDP 端口走 iptables DNAT，源地址不变，QUIC 地址发现看到的是设备的真实地址。
- QUIC 用的内核缓冲区（`net.core.rmem_max` / `wmem_max`）是整机的，在宿主机的 `/etc/sysctl.d/` 里设，容器里设不了。
- 升级：把新的 `baocode-relay` 二进制放进构建目录，`docker compose up -d --build baocode-relay`。

## 升级

下载新版本的包，再执行一次 `install.sh`。配置、封禁名单和证书都会保留。重启时已连着的设备会断开几秒，然后自动重连。如果有另一台中继，设备在这期间会走那一台。

## 日常操作

| 要做的事 | 怎么做 |
|---|---|
| 看日志 | `journalctl -u baocode-relay -f` |
| 封禁设备 | 往 `/etc/baocode-relay/banned.txt` 加一行 `<设备 id> 原因`，几秒内生效，已连接的会被踢掉 |
| 解封 | 删掉那一行 |
| 改限速 | 改 `relay.toml` 的 `[limits]`，几秒内对所有连接（包括已连着的）生效 |
| 其它配置 | 改完 `systemctl restart baocode-relay` |
| 看指标 | 在机器上 `curl -s 127.0.0.1:9090/metrics`，或者用 SSH 隧道接 Prometheus |

设备 id 就是 EndpointId（64 位十六进制）。

`reload` 出错时（比如名单文件写坏了），旧规则继续生效，日志里只报一次。

## 指标

我们自己的（前缀 `baocode_relay_`）：

| 指标 | |
|---|---|
| `admitted_total` | 放行的连接数 |
| `denied_banned_total` / `denied_unentitled_total` | 拒绝的连接数（被封 / 没有权益） |
| `kicked_total` | 规则变化后踢掉的设备数 |
| `connected` / `connected_standard` / `connected_other` | 当前在线设备数（总数 / 按档位） |
| `active_connections` | 当前活跃 WebSocket 连接数（重连切换期间可能短暂大于在线设备数） |
| `disconnected_total` | 已关闭的受跟踪连接数 |
| `draining` / `denied_draining_total` | 优雅排空期间为 `1` / 因排空拒绝的新连接数 |
| `reloads_total` / `reload_errors_total` / `fetch_errors_total` | 规则重载、出错、远端拉取失败的次数 |

iroh-relay 自带的（前缀 `relayserver_`）：`bytes_sent`、`bytes_recv`、`bytes_rx_ratelimited_total`、`conns_rx_ratelimited_total`、`accepts`、`disconnects` 等。

这些指标都只有总数，不含设备 id、IP 或流量内容。

## 带宽估算

大多数连接都会打洞直连，中继只承担打不通的那部分，以及打洞成功之前的头一两秒。

- 走中继的流量 = 两端实际产生的流量 × 走中继的比例。
- 限速默认是每台设备持续 4 MB/s、突发 16 MB。带宽上限 = 同时活跃的走中继设备数 × 实际速率，正常远低于这个上限。

## 浸泡测试

`examples/soak.rs` 模拟很多对手机和电脑只经一台中继通信：每对每秒各 20 条小消息往返，每 30 秒传 1 MB，每 2 分钟断开重连。上线前（以及升级 iroh 之后）在真实机器上跑一次：

```sh
# 在另一台机器上（不要和中继同机），对着已部署的中继跑 200 对、2 小时
cargo build --release --example soak
./target/release/examples/soak https://relay.example.com 200 120 | tee soak.log

# 同时在中继机器上每 30 秒记一次内存和 CPU
while sleep 30; do echo "$(date +%T) $(ps -o rss=,%cpu= -C baocode-relay)"; done | tee rss.log
```

看什么：

- 每 30 秒一行的 `errors` 一直是 0，`over 1 s`（超过 1 秒的往返）很少；
- 中继内存涨一段后稳定，不随重连持续增长；
- 指标里 `relayserver_conns_rx_ratelimited_total` 不涨（200 对的流量远低于限速）。

本机跑过一轮（20 对、10 分钟，中继和客户端同机）：24 万次往返 0 失败、最慢 37 ms，100 次重连全部成功，中继内存稳定在 30 MB 左右、CPU 单核 5–6%。

## 准入与权益（现在都是同一档）

- `default_tier = "standard"`：所有设备都能用，都是同一档。
- 以后收费：把 `default_tier` 设成 `""`（只放行有权益的设备），权益由账号服务通过 `entitlements_url` 提供，格式是 `{"endpoints": {"<id>": "<档位>"}, "banned": {"<id>": "原因"}}`。中继每 `refresh_secs` 秒拉取一次，成功后写入 `cache`。**拉不到的时候一直用最后一次的缓存**，准入不依赖账号服务在线。
- 本地文件 `entitlements`（格式同上，但只认 `endpoints`）适合手动给某些设备加档位。

## 还没做的（以后再做）

- **按档位分别限速。** iroh-relay 1.4.1 的限速对所有连接是同一个值（`RelayService::set_client_rate_limit`），没有按连接设置的接口。要做的话，需要给 iroh-relay 打一个小补丁：在 `http_server.rs` 的 `accept` 里，把 `RateLimited::from_watcher(io, self.rate_limit.subscribe(), …)` 换成按 `AccessControl` 结果选出的 watcher（各档位各一个 `watch::Sender`）。准入是在限速器创建之后进行的，所以还要让 watcher 能在准入之后更换（`RateLimited` 本身已经支持运行中换值）。配置里的 `[tiers]` 已经预留好了。
- 出站限速：不需要单独做。设备是一对一通信的，中继发给 A 的每个字节，都是 B 发给中继、已经限过速的入站流量。
- 连接数上限（`accept_conn_limit`）：iroh-relay 还没有实现，需要的话在防火墙上做（`iptables -m connlimit`）。

## Linux 内核弱网调优

`deploy/install.sh` 会写入 `/etc/sysctl.d/90-baocode-relay.conf`，配置 QUIC UDP 缓冲区上限及面向弱网/高 RTT 移动网络的 TCP 参数：

| sysctl | 值 | 作用 |
|---|---|---|
| `net.core.rmem_max` / `wmem_max` | `7500000` | 放宽 QUIC/UDP 地址发现缓冲区上限，减少丢包 |
| `net.ipv4.tcp_slow_start_after_idle` | `0` | 避免空闲长连接重新触发慢启动、`cwnd` 跌回初始窗口 |
| `net.ipv4.tcp_notsent_lowat` | `131072` | 限制单个 socket 未发送内核缓冲（128 KiB），降低队头尾延迟 |
| `net.core.default_qdisc` | `fq` | BBR 步调控制所需的公平队列（仅在内核支持 `bbr` 时写入） |
| `net.ipv4.tcp_congestion_control` | `bbr` | 在丢包与高 RTT 下比 CUBIC 更稳（仅在内核支持 `bbr` 时写入） |

`install.sh` 会先尝试 `modprobe tcp_bbr` 并检测 `/proc/sys/net/ipv4/tcp_available_congestion_control` 是否包含 `bbr`：支持时才写入 `fq`/`bbr` 并登记 `/etc/modules-load.d/baocode-relay.conf` 持久化加载；不支持时明确告警并跳过，避免破坏重启后的 `systemd-sysctl.service`。应用后脚本会打印实际生效的 `tcp_congestion_control` 和 `default_qdisc`。Docker 部署请在宿主机设置这些 sysctl（容器无法修改宿主机级网络参数）。

## `SIGTERM` 优雅排空

收到 `SIGTERM`（或 `SIGINT`）时，`baocode-relay` 会：

1. 将无锁排空标记置位（`baocode_relay_draining = 1`），以 `"draining"` 拒绝新连接并计入 `baocode_relay_denied_draining_total`。
2. 按 `shutdown_drain_secs`（代码与 `deploy/relay.toml` 默认均为 `0`）等待已有设备断开；当 `connected == 0` 或收到第二次信号时立即结束等待。
3. 停止后台重载/拉取任务并关闭 `iroh-relay`。

**为何默认保持 `shutdown_drain_secs = 0`：** `iroh-relay 1.4.1` 暂未暴露主动广播 `RelayToClientMsg::Restarting` 或覆盖 `/healthz` 返回排空状态的接口；在单区单中继部署下开启等待只会凭空多出数秒不可用，并诱发客户端重连退避。等 M3 补齐 `Restarting` 广播补丁后再按需开启（详见 [relay-evolution-v3.md](relay-evolution-v3.md)）。

## 弱网基准台架（`tests/netbench/run.sh`）

在 Linux root 环境下复现弱网画像（A↔B 往返 4 跳总计 500 ms RTT ± 80 ms 抖动、2% 丢包，每条出口 `tbf` 1 Mbps 限速；同时在客户端→中继和**中继→客户端**双方向施加整形，真实压到中继发送端 BBR/FQ/`tcp_notsent_lowat`）：

```sh
sudo tests/netbench/run.sh
# 可选：先跑无损伤基线再对比弱网，并自定义并发与时长
NETBENCH_BASELINE=1 NETBENCH_PAIRS=4 NETBENCH_MINUTES=2 sudo tests/netbench/run.sh
```

脚本会直接把自签 CA 传给 `examples/soak`（第 4 个参数 `[ca.pem]`，也可通过环境变量 `BAOCODE_RELAY_CA` 传入），且 `peer` 或 `soak` 任一失败都会以非 0 退出码报错。在 macOS 或缺少 `ip netns` / `tc` / root 的环境会打印 `SKIPPED` 原因并以 0 退出。可在特权 Linux 容器中运行：

```sh
docker run --rm --privileged -v "$PWD":/src -w /src rust:1-bookworm bash -c \
  'apt-get update -qq && apt-get install -y -qq iproute2 iptables conntrack openssl curl >/dev/null &&
   update-alternatives --set iptables /usr/sbin/iptables-legacy; bash tests/netbench/run.sh'
```
