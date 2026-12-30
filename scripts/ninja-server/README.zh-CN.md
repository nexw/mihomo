# NINJA 自建节点测试版

通用 Linux x86_64，GOAMD64=v1，CGO 关闭。服务端和模拟客户端共用同一个 `mihomo-ninja`，各自加载独立配置。需要 Python 3.8+ 和支持 `req -addext` 的 OpenSSL 命令来初始化和验收。通常不需要 root 权限。

## 一键验收

在解压后的目录执行

```sh
sha256sum -c SHA256SUMS
./mihomo-ninja -v
./test.sh
```

看到 `PASS: independent TCP and UDP origins confirmed both directions` 且退出码为 0 即通过。脚本每次生成临时证书和三组随机密码，校验证书，启动两个独立进程和本机 TCP、HTTP、UDP 目标服务。测试数据依次经过 SOCKS5、NINJA 客户端、TLS/WebSocket、NINJA 服务端、Mihomo 路由及目标服务。目标端将请求倒序，并附加 SHA-256 摘要。脚本核对目标端的接收记录、返回内容和服务端转发日志。结束后关闭进程并清理临时目录。无需订阅、外网或开放防火墙端口。

覆盖 TCP 长连接多次收发、单次 1 MiB、4 路并发、目标先发数据、HTTP 代理 GET，以及同一 UDP 关联多次收发。最大 UDP 请求为 59,968 字节，响应为 60,000 字节。大包测试需要两端都启用 `with_large_udp`，本包已经启用。

## 保留一对本机配置

```sh
./manage.sh init
./manage.sh check server
./manage.sh check client
./manage.sh start server
./manage.sh start client
./manage.sh status server
./manage.sh logs server
```

初始化只执行一次，已有 `demo` 目录时会拒绝覆盖。默认服务端为 `127.0.0.1:18443`，客户端 HTTP/SOCKS5 入口为 `127.0.0.1:17890`。验收脚本用临时端口，独立于这对长期运行的进程。可以用本机 HTTP 服务手工测试。在空目录运行 `python3 -m http.server 18080 --bind 127.0.0.1`，确认终端显示正在监听 18080 后，在另一终端执行

```sh
curl --noproxy "" -x socks5h://127.0.0.1:17890 http://127.0.0.1:18080/
```

用 `./manage.sh restart server` 重启，`./manage.sh run server` 前台运行。后台管理依赖 Linux /proc、nohup、cmp、readlink 和 info 级别启动日志。日志保存在对应目录的 `run.log`，启动时保留上一份。停止时先停客户端。

```sh
./manage.sh stop client
./manage.sh stop server
```

## 在自己的机器之间使用

- `demo/server/config.yaml` 中的 `listen` 需要改为服务器实际可达的地址。默认规则只允许转发到服务端本机 `127.0.0.1`。对外监听前，先删除这条本机放行规则，按需设置允许访问的目标和端口，保留末尾 `MATCH,REJECT`。可先用 `AND,((IN-TYPE,NINJA),(IP-CIDR,192.0.2.10/32),(DST-PORT,443)),DIRECT` 作为模板，将文档示例地址换成你有权访问的目标。仅向自己的客户端来源开放监听 TCP 端口，UDP 也经此连接传输。
- 更换为与域名匹配的有效证书链及私钥，默认文件为 `demo/server/server.crt` 和 `server.key`。初始化生成的证书仅适用于本地，7 天后过期。请保管好配置和私钥。将客户端目录单独放在客户端，切勿复制服务端私钥。使用受系统信任的证书时可以移走客户端的本地测试证书。
- `demo/client/config.yaml` 中 `server`、`port` 指向服务端，`servername` 和 `ws-opts.headers.Host` 设为证书域名，`ws-opts.path` 与服务端 `ws-path` 一致。保留 `skip-cert-verify: false`。`ninja-plain: true` 表示配置直接提供凭据，连接仍使用 TLS。客户端 `password`、`node-password`、`pass-opts.password` 分别对应服务端 `password`、`node-password`、`pass-password`。
- 双端时钟偏差须在 30 秒内。每个监听器一组凭据，仅支持 AES-128-GCM、TLS、WebSocket 和 pass 组合。UDP 为固定 IP 和端口的单目标关联，最长空闲 2 分钟。重放缓存保存在单个监听器的内存中，重启后清空。此版本用于联调，尚未在公网实机长时间运行。

## 与旧客户端联调

如果要使用已有的 Linux amd64 客户端，可跳过旧版没有的目标先发数据能力，使用默认的小包测试。

```sh
python3 ./test-ninja-server.py --binary ./mihomo-ninja --client-binary /path/to/old-mihomo-ninja --skip-greeting
```

包内附 GPL-3.0 许可。源码树内可执行 `sh scripts/build-ninja-server.sh` 重新打包。
