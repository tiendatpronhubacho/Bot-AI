---
name: artex-nestjs-security
description: "审阅 NestJS Guard、Reflector 元数据、DTO/ValidationPipe、序列化与微服务权限一致性；用于源码、配置、请求响应及受控测试。Review NestJS authorization and validation boundaries, including NestJS evidence discovered during another task."
---

# NestJS 安全评估

## 输入和范围

以现有 NestJS 源码、依赖锁文件、模块配置、DTO、路由文档、请求响应或测试账号为输入。区分 Express/Fastify 适配器、HTTP/GraphQL/WebSocket/微服务传输。Swagger 或 `x-powered-by` 只提供线索，不能单独确认完整技术栈和实际鉴权。

动态检查限隔离靶场，或明确范围内测试账号与合成对象的非破坏验证。没有运行环境时提供代码路径和条件，不声称已经验证线上行为。

## 分析顺序

1. 从 bootstrap 与模块注册追踪全局、controller、handler 的 Guard。记录 `APP_GUARD`、`useGlobalGuards`、依赖注入及适用传输；不能只在方法上搜索 `@UseGuards` 后就判定没有认证。
2. 读取 Guard 实现，确认 `Reflector` 取值目标、覆盖/合并方式、缺少 metadata 时的分支，以及公共入口标记的实际语义。`@Public` 等自定义装饰器只有被 Guard 消费时才改变权限。
3. 检查认证身份如何传至服务层，以及资源和租户权限在哪里落实。具有角色不等于能访问任意对象；共享服务应保留调用身份或使用显式授权结果。
4. 审阅 DTO 与 `ValidationPipe` 的实际配置：whitelist、forbidNonWhitelisted、transform、字段装饰器、嵌套验证、可选字段和 create/update DTO 差异。类型转换取决于实际元数据与转换配置；`transform: true` 不是所有字段隐式转换的统一保证。
5. 追踪数据库对象到响应的完整路径，检查投影、映射、序列化策略、`@Exclude/@Expose` 和实例类型。没有 `ClassSerializerInterceptor` 不必然泄露全部字段，启用它也不保证只输出 `@Expose` 字段。
6. 对同一业务能力逐传输核对身份、Guard、异常映射和资源权限。HTTP 有 Guard 不证明 TCP/gRPC/WS 同样受控；方法上没有 Guard 也不证明存在漏洞，需追踪全局和服务层防护。

## 受控验证与判定

建立 `传输 × handler × 身份/角色 × 测试对象 × 允许字段` 小型矩阵，每次改变一个条件。

- 正对照：测试账号访问其允许对象并得到已知无害标记；保证请求与环境可用。
- 负对照：另一测试身份、无会话、无权限对象或明确不允许的合成字段，应按产品策略被拒绝或忽略。
- DTO 检查比较验证错误、实际保存的字段和业务效果；接受字段或返回 2xx 不等于字段已保存，更不等于权限已变化。
- 序列化检查以实际返回的敏感字段为依据；仅返回字段名、空值、脱敏值应分别记录。
- 只在专用测试对象上验证变更，并读取最终状态；不要改角色、真实租户归属、凭据或生产权限。

输出触发条件、完整代码调用链、预期与观察、控制实验及修复位置。单个装饰器、框架默认值、状态码或传输连接成功不能独立证明漏洞。

## 工具和中途调用

使用现有 `artex_capabilities` 确认工具；源码分析可加载 `artex-code-audit`。组件线索用 `artex_search` 和返回 `source/id` 对应的 `artex_record` 核查资料，遵循实时参数 schema。无需安装外部 MCP 或申请新账号。

中途出现 NestJS、Guard、DTO 或跨传输权限线索即可按需加载本技能。遇到 gRPC 方法或浏览器证据时，通过原生 `skill` 加载已注册的对应专项；真实收到正文才算调用。工具缺失就记录限制，继续资料分析。

## 来源

评估流程参考 `uphiago/recon-skills` 提交 `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0` 的 `redteam/hunt-nestjs/SKILL.md`，改写了对 Guard、ValidationPipe 和序列化默认值的过度推断。官方核对入口：`https://docs.nestjs.com/security/authorization`、`https://docs.nestjs.com/techniques/validation`。按实际 NestJS 与相关库版本核验。
