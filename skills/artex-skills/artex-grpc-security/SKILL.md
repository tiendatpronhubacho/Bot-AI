---
name: artex-grpc-security
description: "审阅 gRPC/protobuf、gRPC-Web、Connect 和网关转码的逐方法权限、metadata 与数据边界；用于 proto、网关配置、请求记录及受控测试。Review gRPC method authorization and gateway consistency, including mid-task protocol discoveries."
---

# gRPC 权限与协议评估

## 输入和范围

使用已有 `.proto`、descriptor、服务端代码、网关配置、客户端记录或测试账号。区分原生 gRPC、gRPC-Web、JSON 转码和 Connect，以及 unary/streaming；端口或 HTTP/2 支持本身不足以确认协议。

动态验证限隔离靶场或明确范围内测试账号对已知合成对象的少量非破坏调用。不探测未知服务、不推测调用具有副作用的方法，不做压力、流量耗尽或 Rapid Reset 测试。

## 分析顺序

1. 从提供的 proto/descriptor、注册配置和日志列出 `service/method`、输入输出、流类型与实际入口。反射开放仅帮助描述服务，不自动构成漏洞；反射关闭也不代表已实现授权。
2. 沿 TLS/客户端身份、会话 metadata、拦截器、handler 到业务服务追踪身份和权限。核对所有方法是否覆盖、服务间调用怎样传递身份，以及每个对象/租户约束的位置。
3. 审阅入口代理如何删除或重建身份 metadata，后端信任哪些字段，是否只接受可信调用通道。metadata 名称、`-bin` 后缀或双重编码不自动产生绕过，需要真实解析路径和权限差异证据。
4. 对同一业务能力对应原生方法、REST 转码路径、gRPC-Web/Connect。核对字段缺省值、presence/oneof、枚举、数值精度、路径与 body 绑定、重复字段处理和错误映射；不同协议表现不同不等于权限不同。
5. Streaming 额外记录身份绑定时点、每条消息的对象权限与会话失效策略。只审查代码或使用有限的本地合成消息，不通过长连接耗尽资源。

## 受控验证与判定

建立 `入口 × 方法 × 测试身份 × 对象` 表，记录使用的合法消息契约。

- 正对照：已授权测试身份读取自己的无害标记，确认消息编码及业务前提成立。
- 负对照：无会话、另一测试身份或不存在的合成对象，结果应符合明确的产品策略。
- 比较实际 `grpc-status`、响应消息和业务结果；HTTP 200 是传输层现象，不代表业务成功。记录 trailers，避免只看响应头或原始字节长度。
- `UNAUTHENTICATED (16)`、`PERMISSION_DENIED (7)` 表示该次调用的拒绝；`UNIMPLEMENTED (12)`、`INVALID_ARGUMENT (3)` 等不能证明授权正确。一次拒绝不代表全部方法受保护。
- 即使 `OK (0)` 也须核验响应对象标记及预期公开性。转码差异只有导致真实违反策略的数据访问或测试状态变化，才能确认权限问题。

结果包括方法/入口、身份来源、预期策略、实际消息、正负对照和最小代码定位。只读验证不足以判断写权限时标明未验证，不调用真实删除、支付、管理或执行方法。

## 工具和中途调用

先用 `artex_capabilities` 确认工具；有已注册协议客户端才执行适用调用，缺少时继续 proto/配置/记录分析。知识查询用 `artex_search` 与 `artex_record`，遵循实时 schema；旧 CVE 条目或版本匹配仅是线索。

任何阶段发现 gRPC、protobuf、Envoy 转码或 Connect 证据可加载本技能。需要代码审计时通过原生 `skill` 加载 `artex-code-audit`；遇到 NestJS 等实现线索按已注册专项切换。真实收到技能正文才算调用，不把目录存在或路由提示当执行证据。不安装额外服务或申请账号。

## 来源

参考 `uphiago/recon-skills` 提交 `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0` 的 `redteam/hunt-grpc/SKILL.md`，仅改写方法/权限/协议评估，未纳入 DoS、数据提取与载荷。官方状态语义：`https://grpc.io/docs/guides/status-codes/`。
