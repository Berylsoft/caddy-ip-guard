# caddy-ip-guard

[English](README.md) | **简体中文**

基于 CIDR 文件的 Caddy IP 黑白名单插件。它在 TLS 握手和 HTTP 解析之前工作：拒绝 TCP 连接时不写入任何字节，直接关闭连接；HTTP/3（QUIC/UDP）则静默丢弃数据包。

Caddy 模块：

- `caddy.listeners.ip_guard`：TCP 监听器包装器（HTTP/1、HTTP/2、TLS）
- `caddy.packetconns.ip_guard`：UDP packet connection 包装器（HTTP/3）

## 功能

- 黑白名单模式：`allow` / `deny`，可配置多个 CIDR 列表文件
- 支持 IPv4、IPv6、单个 IP（按 `/32` 或 `/128` 处理）、注释与空行
- 作用域可按本地目标端口、目标域名或“端口 + 域名”组合限制
- 未配置端口和域名时，对所有端口和域名生效
- 可选 `allow_loopback`：放行来自回环地址的本机连接（用于健康检查等）
- 拒绝连接时不发送 HTTP 响应、TLS Alert 或任何其他字节
- 可选定时重新读取列表文件，无需重载 Caddy
- 可选设置读取 SNI / HTTP 头时的超时
- 提供 HTTP/3 包装器，避免通过 QUIC 绕过 TCP 过滤

需要 Caddy v2.11.9+ 和 Go 1.26+（已在 Caddy v2.11.9、Go 1.27 上测试）。

## 安装

使用 [xcaddy](https://github.com/caddyserver/xcaddy) 构建：

```bash
# 模块发布到该路径后
xcaddy build --with github.com/Berylsoft/caddy-ip-guard

# 在当前仓库中构建
xcaddy build --with github.com/Berylsoft/caddy-ip-guard=.
```

如果仓库发布在其他模块路径，请相应修改 [go.mod](go.mod) 中的 `module` 路径。

## 快速开始

在 Caddyfile 的全局选项中配置。**`ip_guard` 必须放在 `tls` 之前**；如果省略 `tls`，Caddy 会隐式把 TLS 放在最前面，`ip_guard` 将位于 TLS 之后，从而破坏“零字节拒绝” TLS 连接的能力。

```caddyfile
{
	servers {
		listener_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/blocklist.cidrs
			}
			tls
		}

		# HTTP/3 使用 UDP，不经过 listener_wrappers。
		# 不配置这一段时，开启着 HTTP/3 的站点可以被 UDP/QUIC 绕过。
		packet_conn_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/blocklist.cidrs
			}
		}
	}
}

example.com {
	respond "hello"
}
```

> 注：Caddy 自动 HTTPS 内部生成的独立 HTTP→HTTPS 重定向服务器不会继承这些包装器。若要求 HTTP 端口也严格拒绝，请参考“自动生成的 HTTP→HTTPS 重定向服务器”一节。

`/etc/caddy/blocklist.cidrs`：

```text
# 每行一个 IP 或 CIDR
198.51.100.0/24
203.0.113.7
2001:db8::/32
```

同一份内容需要同时配置在两个位置时，可以用 Caddyfile snippet 避免重复：

```caddyfile
(ip_guard_rule) {
	ip_guard {
		mode deny
		files /etc/caddy/blocklist.cidrs
	}
}

{
	servers {
		listener_wrappers {
			import ip_guard_rule
			tls
		}
		packet_conn_wrappers {
			import ip_guard_rule
		}
	}
}
```

## 配置说明

### Caddyfile 语法

```caddyfile
ip_guard {
	mode <allow|deny>
	file <path...>
	port <port|start-end...>
	domain <hostname...>
	allow_loopback [true|false]
	refresh_interval <duration>
	inspect_timeout <duration>
}
```

| 指令 | 必填 | 说明 |
| --- | --- | --- |
| `mode` | 是 | `allow`（白名单，列表内放行）或 `deny`（黑名单，列表内拒绝）。别名 `whitelist`、`blacklist` 也接受。 |
| `file` | 是 | CIDR 列表文件，可重复，也可一次给多个路径。复数形式 `files` 等价。 |
| `port` | 否 | 本地目标端口或闭区间，如 `443`、`8443-8450`。可重复。复数形式 `ports` 等价。不配置表示所有端口。 |
| `domain` | 否 | 目标域名，如 `example.com`、`*.example.com`。可重复。复数形式 `domains` 等价。不配置表示所有域名。 |
| `allow_loopback` | 否 | 放行回环源地址（`127.0.0.0/8` 和 `::1`）。不带参数等价于 `true`，也可显式写 `false`。默认 `false`。详见下文“放行回环地址”。 |
| `refresh_interval` | 否 | 定时检查并重新加载 `file` 的间隔。默认 `0`，关闭自动刷新。别名 `refresh`。 |
| `inspect_timeout` | 否 | 需要判断域名时，等待 TLS ClientHello 或 HTTP 请求头的超时。默认 `5s`。 |

`port` 与 `domain` 同时配置时，两者必须同时满足才处于作用域内。

### JSON 配置

在 `apps.http.servers.<name>` 中使用：

```json
{
  "listen": [":443"],
  "listener_wrappers": [
    {
      "wrapper": "ip_guard",
      "mode": "allow",
      "files": ["/etc/caddy/allowlist.cidrs"],
      "ports": ["443"],
      "domains": ["admin.example.com", "*.internal.example.com"],
      "allow_loopback": true,
      "refresh_interval": "30s",
      "inspect_timeout": "5s"
    },
    { "wrapper": "tls" }
  ],
  "packet_conn_wrappers": [
    {
      "wrapper": "ip_guard",
      "mode": "allow",
      "files": ["/etc/caddy/allowlist.cidrs"],
      "ports": ["443"],
      "domains": ["admin.example.com"],
      "allow_loopback": true
    }
  ]
}
```

### 列表文件格式

- 列表文件必须是常规文件（符号链接指向常规文件也可以）。
- 每行一个 IP 或 CIDR，例如 `203.0.113.7`、`198.51.100.0/24`、`2001:db8::/32`。
- 单个 IP 会被当作 `/32`（IPv4）或 `/128`（IPv6）。
- 空行和以 `#` 开头的行会被忽略；行尾 `#` 之后的内容会被当作注释忽略。
- 支持 UTF-8 BOM 和 CRLF 换行。
- 同一行出现多个条目、非法地址或非法前缀会导致 Caddy 加载配置失败；自动刷新时则会保留上一次成功加载的列表并记录错误。
- IPv4-mapped IPv6 地址会被规范化为 IPv4 后匹配；列表中的 `::ffff:203.0.113.0/120` 也按 IPv4 前缀处理。

白名单为空时，作用域内所有连接都会被拒绝；如果启用了 `allow_loopback`，回环地址除外。插件会在加载时记录一条警告。

## 行为与语义

### 作用域

- **端口**：匹配连接的本地目标端口（即 Caddy 实际监听的端口），不是请求 `Host` 中的端口。
- **域名**：
  - 对于 TLS：在 TLS 握手开始前解析 ClientHello 中的 SNI。
  - 对于明文 HTTP/1.x：解析请求行和 `Host` 头。
  - `*.example.com` 只匹配一级子域名：匹配 `api.example.com`，不匹配 `example.com` 或 `a.b.example.com`（与 Caddy host matcher 一致）。
  - 域名配置不包含端口；匹配前会去掉 `Host` 中的端口、末尾的点和大小写差异。支持 IDNA/IDN。
  - 当前只匹配 DNS 主机名，不匹配 IPv6 字面量形式的 `Host`。
- **全部**：`ports` 和 `domains` 都为空时，规则对所有端口和域名生效。
- **IP 来源**：使用连接的对端地址，不读取 `X-Forwarded-For`。如果前面有反向代理，请使用 PROXY protocol 并确保 `proxy_protocol` 包装器在 `ip_guard` 之前。

### 放行回环地址

启用 `allow_loopback` 后，来自回环源地址（`127.0.0.0/8` 或 `::1`）的连接会立即放行。该判断先于名单匹配、端口作用域和域名探测执行，因此对 `allow` 和 `deny` 两种模式、TCP 连接以及 HTTP/3 UDP 数据包都生效。它用于本机健康检查和探测，是对本机客户端的显式放行。默认关闭。

该选项覆盖整个 IPv4 回环网段，而不仅是 `127.0.0.1`；IPv4-mapped IPv6 回环地址会先被规范化。

### 拒绝方式：不写任何字节

- **TCP**：在 IP/端口即可决定拒绝时，连接在 `Accept` 阶段就被关闭，根本不会交给 Caddy 的 TLS 或 HTTP 服务器。需要判断域名时，第一次 `Read` 先读取 ClientHello/请求头，确认后关闭底层连接；Caddy 的 TLS 层收不到 ClientHello，因此不会发送 ServerHello 或 TLS Alert；HTTP 层也不会收到请求。
- **HTTP/3 / UDP**：UDP 没有连接可关闭，包装器直接丢弃数据报，不产生任何响应。
- 被拒绝的连接只会在 Caddy 的 debug 日志中记录；不会写回任何响应。

### 作用域内的判定

假设某个对端 IP 的“IP 规则结果”是拒绝（白名单中不包含，或黑名单中包含）：

1. 配置了端口但本地端口不匹配：不在作用域内，放行。
2. 未配置域名：立即拒绝。
3. 配置了域名：读取 SNI 或 `Host`。域名匹配（或无法确定域名、读取超时）时拒绝；域名明确且不匹配时放行。

因此，**无法识别域名的连接按“在作用域内”处理**，避免通过不发送 SNI、畸形请求或非 HTTP 协议绕过域名作用域。这会影响 `h2c`（明文 HTTP/2）：它的 `Host` 在 HPACK 帧中，插件无法按域名区分，因此会保守地应用 IP 规则。

`inspect_timeout` 只对需要读取域名的连接生效。插件在等待期间不会覆盖 Caddy 自身的读取超时：只有插件自己的超时真正触发时才会设置已过期的读取期限，并随后拒绝连接。

### 组合多个规则

一个 `ip_guard` 只有一个模式和一组作用域。需要为不同端口/域名使用不同列表或模式时，可以串联多个 `ip_guard`，它们按配置顺序执行，任一拒绝即关闭连接：

```caddyfile
{
	servers {
		listener_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/high-risk.cidrs
				ports 8443
			}
			ip_guard {
				mode allow
				files /etc/caddy/admin-allow.cidrs
				domains admin.example.com
			}
			tls
		}

		# 如果启用了 HTTP/3，把对应规则同样加到 packet_conn_wrappers。
		packet_conn_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/high-risk.cidrs
				ports 8443
			}
			ip_guard {
				mode allow
				files /etc/caddy/admin-allow.cidrs
				domains admin.example.com
			}
		}
	}
}
```

## 重要注意事项

### 必须放在 `tls` 之前

```caddyfile
listener_wrappers {
	ip_guard { ... }
	tls
}
```

`tls` 是 Caddy 的 listener wrapper 占位符，不是站点里的 `tls` 指令。没有它时，Caddy 会隐式把 TLS 放在所有包装器之前，插件将看不到 TLS ClientHello，也无法在 TLS 握手前关闭连接。

如果使用 PROXY protocol，顺序应为：

```caddyfile
listener_wrappers {
	proxy_protocol { ... }
	ip_guard { ... }
	tls
}
```

这样 `ip_guard` 才能看到真实客户端 IP。如果顺序相反，它看到的是代理的 IP。

### 域名作用域与 SNI/Host 不一致

TLS 握手开始前，插件只能看到 SNI，不能看到 TLS 内部加密后的 HTTP `Host`。在同一端口承载多个站点时，客户端可以用一个不在作用域内的 SNI 完成握手，再发送受保护域名的 `Host`，从而尝试绕过域名作用域。

请在需要域名作用域的服务器上开启 Caddy 的严格 SNI/Host 校验：

```caddyfile
{
	servers {
		strict_sni_host on
		...
	}
}
```

开启后，Caddy 会在 HTTP 层以 `421 Misdirected Request` 拒绝这种不匹配（这个响应由 Caddy 而非本插件发出）。如果要求连这种恶意请求也绝对不返回任何字节，请为受保护域名使用独立监听端口/独立服务器，或只依赖 IP/端口作用域。

同样，ECH（Encrypted Client Hello）、没有 SNI 的 TLS、`default_sni` 等情况无法获得真实域名，会按无法确定域名处理，即保守地拒绝。

### HTTP/3 必须额外配置

Caddy 默认在 HTTPS 端口启用 HTTP/3。HTTP/3 使用 UDP，不经过 `listener_wrappers`。**如果只配置了 `listener_wrappers` 而没有配置 `packet_conn_wrappers`，HTTP/3 流量仍可绕过过滤。**

配置 `packet_conn_wrappers` 后：

- QUIC 的 SNI 是加密的，UDP 包装器无法按域名匹配。
- 一旦配置了 `domain`，对“IP 规则结果为拒绝”的对端，规则会保守地应用到该端口上的**所有域名**，而不是只应用于匹配的域名。这不会造成绕过，但可能让白名单模式下的 HTTP/3 对所有站点都不可用（客户端通常会回退到 TCP 上的 HTTP/2）。
- 如果需要 HTTP/3 下的精确域名语义，请为不同域名使用不同端口，或禁用 HTTP/3：

```caddyfile
{
	servers {
		protocols h1 h2
	}
}
```

禁用 HTTP/3 后，可以不配置 `packet_conn_wrappers`；但若启用了 HTTP/3 却省略它，就会产生绕过。

### 自动生成的 HTTP→HTTPS 重定向服务器

当 Caddy 的自动 HTTPS 找不到现成的 HTTP 服务器来挂载重定向路由时，会在内部创建一个独立的 `remaining_auto_https_redirects` 服务器；这个服务器不会继承 `servers` 中的 `listener_wrappers` 或 `packet_conn_wrappers`。此时未被放行的 IP 仍可能从 HTTP 端口收到一个 301/308（不会代理到后端，但也不是“零字节”）。

若要求 HTTP 端口也严格过滤，可以：

- 显式定义 HTTP 站点来承接重定向，让它们成为普通服务器并继承包装器（见 [examples/Caddyfile](examples/Caddyfile)）；或
- 在全局选项中设置 `auto_https disable_redirects`，自行决定是否以及如何提供 HTTP 服务。

### ACME / Let's Encrypt

白名单可能阻止 ACME 验证服务器访问 80/443 端口（HTTP-01 和 TLS-ALPN-01 都从 CA 的 IP 发起连接）。请把 CA 的 IP 段加入白名单，或改用 DNS-01 验证。

### 其他

- Unix domain socket 等非 IP 对端不会被过滤（没有 IP 可匹配）。
- 端口作用域按本地端口匹配；Unix socket 没有端口，因此不会匹配任何端口作用域。
- 多个 `ip_guard` 包装器可以串联，用于叠加不同作用域的规则。
- 如果排在 `ip_guard` 之前的包装器会写数据（如 `http_redirect`），被拒绝的连接是否真的“零字节”取决于该包装器。请让 `ip_guard` 紧跟必要的无输出包装器（如 `proxy_protocol`）之后，并置于 `tls` 之前。

## 自动刷新

设置 `refresh_interval` 后，插件会周期性检查列表文件的 inode、修改时间和大小，有变化时重新解析并原子替换内存中的前缀集合。

- 建议用“写临时文件后 `rename`”的方式更新列表，避免读到写了一半的文件。
- 如果新文件无法读取或解析，会保留上一次成功加载的列表，并在 Caddy 日志中记录错误。
- 只有列表内容会热刷新；`mode`、`ports`、`domains` 等配置变更仍需要重载 Caddy。
- 刷新间隔可以设置得比较小，但每次轮询都会对每个文件执行一次 `stat`。

## 调试

拒绝日志位于 `debug` 级别，包含 `remote_ip`、`local_port`、`domain`、`reason` 等字段。在全局选项中开启 `debug` 即可看到：

```caddyfile
{
	debug
}
```

## 开发与测试

```bash
go test -race ./...
go vet ./...
go build ./...
```

测试覆盖了：

- 列表解析、IPv4/IPv6、IPv4-mapped 地址
- 端口区间、域名与通配符匹配
- TLS ClientHello（含 SNI、分片）和 HTTP Host 嗅探
- 被拒绝 TLS 连接收到零字节
- 域名作用域下的 HTTP 往返与原始字节重放
- UDP 丢弃/放行、端口作用域
- TCP 与 HTTP/3 UDP 的回环地址放行
- Caddyfile 解析、自动刷新

## 限制

- 只支持 Caddy HTTP 应用的 TCP 监听器/UDP packet connection；其他 Caddy 服务器可能不适用。
- 域名作用域在 TLS 层依赖 SNI，无法避免 SNI/Host 不一致问题；请按上文开启 `strict_sni_host on` 或隔离监听端口。
- HTTP/3 无法按域名过滤；参见上文。
- 不读取 `X-Forwarded-For`；请使用 PROXY protocol。
- Caddy 自动 HTTPS 内部生成的独立重定向服务器不会继承服务器级包装器；请按上文显式配置 HTTP 站点或关闭自动重定向。
- HTTP 域名嗅探只支持 HTTP/1.0 和 HTTP/1.1，不支持 `h2c` 明文的域名区分。
- 没有内置的指标/计数导出；拒绝统计依赖 Caddy 日志或外部日志处理。

## 许可证

本项目采用 [Mozilla Public License 2.0](LICENSE)（MPL-2.0）许可证。
