# Relay v1 transport

P02 implements real target WSS multiplexing, the native SSH gateway, the WSS
SSH gateway, and target-local inner SSH authentication. Shell, exec and SFTP
channels are explicitly rejected in this slice; P03/P04 own those handlers.
This is local/private candidate implementation, not a production deployment.

## P09 changes (2026-11-05)

This section is current; the P02 text below is kept as design and evidence
history and is superseded where it conflicts.

- `/v1/target` is the only WSS upgrade. The retired `/v1/controller` helper
  ingress answers 403 like any other unknown path. Other public HTTPS routes are
  `GET /ssh/known_hosts` (platform public keys only; 503 without a host CA),
  `GET /win`, `GET /mac` and `/releases/*` (503 without a verified release
  directory).
- After ACCEPT the relay sends HELPERKEYS (frame type 15) before any other
  frame, and again after every helper key change. It carries SHA-256
  fingerprints only, plus names when `target.show_helpers` is on. See
  [identity](identity.md) for the registration v3, ACCEPT and ticket v3 layouts.
- The SSH gateway accepts any user name and only public keys that are currently
  registered and enabled. Every `direct-tcpip` request is checked separately:
  the host must be an online session ID (`share-your-terminal-` or the legacy `syt-` plus 10 lowercase base32
  characters, uppercase normalized) and the port must be 22. Unknown, offline
  and malformed IDs get the same refusal. Disabling or deleting a key closes
  that fingerprint's gateway connections at commit; the target closes its inner
  connections independently when it receives the new list.
- Inside, the target accepts only public keys in its current list (any user
  name) and presents its platform-signed host certificate (one or both names for the same session
  ID, no expiry). Per-session gateway and login keys no longer exist.

## Framing and ownership

`/v1/target` requires verified TLS, GET Upgrade, no Origin/query and exactly
`syt.relay.v1`; compression is disabled. A binary message contains one frame:
version u8=1, type u8, flags u16=0, stream ID u64 and payload length u32, all
multi-byte integers big-endian. Total message size is at most 65,552 bytes;
DATA payload is at most 65,536 and control payload at most 16,384 bytes.
Typed lengths and RESET enums are checked before state changes. Protocol,
authentication policy, oversized input and internal admission failures use
1002, 1008, 1009 and 1011 respectively, without input-bearing close reasons.
Only a fully proven and authorized same-tuple owner conflict uses 1013 with an
empty reason; it does not displace the online owner.

After HELLO/CHALLENGE/AUTH/ACCEPT, only the declared mux stream and heartbeat
messages are accepted. METADATA/STATUS dispatch remains owned by P02 T007.
Stream IDs increase monotonically within one target transport. OPEN is generated
only by the relay; its u64 connection number carries no destination address.
The target reserves memory and bounded accept/control backlog before queuing
OPEN_OK. The writer must select OPEN_OK before scheduling that stream's bytes.
No inner SSH bytes are relayed before the acknowledgement.

Every stream has a 256 KiB send ring, a 256 KiB receive ring and 256 KiB initial
credit in each direction. DATA beyond remaining credit, zero/overflowing WINDOW,
invalid state transitions and ID reuse close the transport. Reading bytes into
the next layer earns WINDOW credit; merely receiving DATA does not. One bounded
writer uses round-robin stream scheduling and at most eight queued controls
before considering stream work. WINDOW is coalesced per stream. FIN is scheduled
only after that stream's outgoing DATA drains, while PONG/WINDOW/RESET/stop stay
responsive. FIN preserves received bytes before EOF. Both FINs plus drain release
the stream exactly once; RESET immediately discards buffers. Websocket loss makes
all streams unknown. No bytes or operations are resumed or replayed.

Fully retired IDs at or below the high-water mark discard late DATA/WINDOW/FIN/
RESET; unknown future IDs and retired OPEN_OK are errors. Cancellation has a
separate bounded control-handshake state: a canceled pending OPEN releases its
DATA buffers immediately, but retains its ID until one expected OPEN_OK or RESET.
Pending OPEN plus canceled-awaiting-ack records cannot exceed eight per route.
Such records are not fully retired; arbitrary/repeated OPEN_OK is still rejected.
OPEN precedes its cancellation RESET in the same FIFO. The target queues the
acknowledgement before application dispatch, so cancellation cannot strand the
peer's expected response. This clarification preserves the existing wire schema.

## Configuration and resource accounting

The effective P01 configuration controls heartbeat (default 20 seconds), transport
failure detection (90 seconds), unauthenticated handshake (15 seconds), pending
handshakes (64), routes (256), invitations (1,024), per-route streams (8), gateway
channels per connection (16), source attempt rates and aggregate buffer budget
(256 MiB). These are implementation defaults, not individually user-confirmed
requirements. Explicit overrides are consumed; old P02 proposed 15/45/10-second
and 32-handshake values are not applied. None is a business lifetime, idle expiry
or consent-renewal policy. The target uses the smaller of its configured admission
limit and the relay's advertised limit when negotiating stream admission.

Fixed v1 maxima are 512 aggregate mux streams, eight pending OPEN handshakes per
route, 32 control frames per connection and the wire/credit sizes above. Configured
per-route limits above 512 are explicitly refused before startup. This pinned SSH
implementation needs at least 46 MiB relay / 34 MiB target buffer budget for one
complete path; lower settings are explicitly unsupported, never silently raised.

Admission reserves before allocating. Each mux reserves 32 maximum control frames
plus four maximum frame-sized transient codec buffers; each stream reserves two
256 KiB rings. A pinned `x/crypto/ssh v0.57.0` transport additionally reserves 32 MiB
for its bounded KEX pending packets (64 × 256 KiB), incoming packet/request/channel
queues (16 entries each) and packet scratch space. Each accepted gateway channel
reserves 12 MiB for bounded SSH request/message queues, receive windows and the two
32 KiB copy buffers. Inner SSH transport reservations share the target's mux pool.
Unused reservations are returned on handshake failure, channel completion, RESET
or transport shutdown. Aggregate byte admission can refuse earlier than stream
counts. These conservative payload reservations are not a measurement or limit of
whole-process heap: Go object overhead, stacks, TLS and socket buffers are separate.

The production HTTP server explicitly disables HTTP/2 and bounds sockets from ConnState New, before TLS/headers,
and shares pending admission with SSH/target authentication. Active HTTP requests
release their pre-header handshake slot; idle sockets reacquire it. Close/hijack
releases socket ownership. Non-upgraded sockets also have a finite socket cap and
HTTP read/write/header timeouts. Hijacking clears those HTTP deadlines; authenticated
WSS lifetime is governed only by network failure detection and explicit shutdown.
Native listener cancellation or listener failure closes and joins its own accepted
SSH handlers without requiring shutdown of the independent WSS service.

## SSH boundaries

(P02 history; superseded by the P09 section above.) Native configured
`server.ssh_listen` and the since-retired `/v1/controller` WSS helper ingress
shared one SSH ServerConfig and authorization handler.

In P02 only `tunnel` and the independent route-bound gateway public key were candidates.
PublicKeyCallback returns candidate Permissions without allocating or updating
route/stream authorization; only successful `ssh.NewServerConn` signature
verification commits authentication. Every `direct-tcpip` request rechecks online
route and generation, exact lowercase hexadecimal route name and logical port 22.
There is no DNS lookup or arbitrary outbound Dial. Session, agent, X11, reverse,
unknown channels and all global forwarding requests are rejected.

The target uses its process-local host signer and accepts only `support` with its
independent login key, behind live `lifecycle.Session` admission. Gateway, route,
infrastructure, invitation and management identities cannot substitute for it.
All inner channel/global capabilities remain explicitly unsupported in this slice.

## Evidence and limits

The owned tests execute real TLS and SSH handshakes for native and WSS gateways,
wrong keys, unsigned probes, arbitrary routes/ports, reverse capabilities, framing,
credit, cancellation, acknowledgement ordering, fair FIN/drain, RESET, quota and
listener ownership. `TestP02HTTPTimeoutDoesNotExpireWSS` covers slow HTTP bodies and
an authenticated upgraded connection that outlives the HTTP budget.

Run the packet's race command and `make verify`; native Windows results are separate
from cross-compilation. Long-session, execution/SFTP, final artifact and other
platform evidence remain assigned to later phases. No complete filesystem audit,
zero residue or total malicious-endpoint protection is claimed.


## Recovery ownership

The existing mux now publishes its first sanitized terminal cause before cancellation
and Done. Local close is CANCELLED; network failure permits transport retry while
identity, protocol and local resource failures pause. Stream outcomes remain
OPERATION_UNKNOWN independently. Heartbeat and owned network timers consume an
injected lifecycle.Clock, defaulting to the real monotonic clock. Reconnection
starts fresh AUTH, stream IDs and inner SSH authentication without renewing consent.
See [target recovery](recovery.md) for exact classifications, capacity reclamation,
CLI actions and the distinction between simulated lifetime and real long-session evidence.

## P02 已认证状态与单一流量边界

目标在 ACCEPT 后发送一次 METADATA，再每两秒发送 STATUS。完整字段/权限/过期投影见 [管理 DTO](admin-dto.md)。relay-stream 数与目标真实执行 channel 数严格分离；P06 承担生产执行 channel census。

流量只统计 target WSS mux 的合法 DATA 负载，目标下载为 rx、目标上传为 tx。接收成功进入活动流缓冲及完整 frame 写成功分别各计一次，排除 control、WSS/TLS 和外层 SSH 开销。目标不能覆盖 counters/display_id。退役流丢弃数据不计；失败的部分 frame 不计，缓冲已接收不代表应用消费。累计值在保留 route 的重连中继续，回收/平台重启后重新开始；饱和上限不会终止授权。管理 JSON 用十进制字符串保留 uint64 精度。

活动 DATA writer 与 WebSocket close 握手并发时，底层库可能先向 writer 返回普通 closed 错误，再向 reader 返回确定的协议/策略原因。Mux 在 Done 前 join 并用该确定 reader 原因细化暂时网络分类；明确的本机或调用者取消不会被覆盖。已有流仍是 OPERATION_UNKNOWN，绝不因连接可重试而重放。

心跳 owner 在既有 mux 锁内先登记本次 PONG 的故障检测 timer，再将 PING 放入 writer 队列。writer 的单次写入有独立 timer；完成写入并释放该 timer 不得让探测尚无 deadline。注入时钟验收以此登记顺序为 barrier，保持有效 heartbeat/failure 配置，不引入业务到期。
