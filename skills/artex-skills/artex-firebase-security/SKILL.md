---
name: artex-firebase-security
description: "审查 Firebase/Firestore/Realtime Database/Storage 的 Security Rules、身份和租户隔离；适用于项目源码、规则、配置、日志与 Emulator 或明确范围测试。Review Firebase Security Rules, Firestore/RTDB/Storage authorization, and tenant boundaries; not ordinary Firebase setup."
---

# Firebase 规则与数据边界检查

优先审查用户提供的 `firebase.json`、规则文件、索引、客户端与服务端代码。动态验证在已有 Emulator、隔离项目或明确范围内的测试身份下执行。先调用 `artex_capabilities`，确认实际 shell/bash、Node/Python 与 Emulator 是否可用；依赖缺失时继续静态审查并标明未验证，不自动下载或连接发现的线上项目。

## 确定实际授权路径

分别识别 Firestore、Realtime Database、Cloud Storage、Authentication 和服务端 Admin SDK。记录客户端身份如何取得、数据路径如何构造、租户标识和所有者字段由谁控制。

Firebase Web 配置与客户端 API key 可公开分发；出现 key 本身不等于凭据泄露或可越权。Admin SDK/服务端身份可能绕过 Security Rules，必须另查 IAM 和应用层授权；不能用 Admin SDK 访问成功证明客户端规则失效。App Check、用户认证和数据授权分别检查，任一存在都不能替代其他边界。

## 建立最小身份与操作矩阵

使用无登录、测试用户 A、测试用户 B、其他测试租户，以及明确授予管理权限的测试身份。对象只使用自建标记数据。按产品分别列出读取单条、查询/列举、创建、更新、删除和文件上传/下载的预期权限。

每个拒绝用例都配一个同路径同操作的允许用例，确认环境与规则已加载。记录使用的项目 ID、规则版本哈希和 Emulator 连接状态，防止误打生产或测到旧规则。测试 seed 可在规则关闭的测试上下文中写入，但正式权限断言必须回到正常客户端规则路径。

## 规则审查与验证重点

- **Firestore**：区分现有 `resource.data` 与待写 `request.resource.data`；检查 owner/tenant 是否在创建时绑定身份、更新时禁止越权改绑。检查允许修改的字段、嵌套对象、批量写入的关联约束，不能仅验证请求中带有 uid。
- **Firestore 查询**：规则不是结果过滤器。使用与实际客户端一致的查询约束比较允许与拒绝行为；宽泛查询被拒绝不能直接证明单条读取也受保护，`get` 与 `list` 分别检查。
- **Realtime Database**：检查路径层级、父规则对后代的影响、`.read/.write` 与 `.validate` 的不同职责。用客户端实际更新形式检查局部更新和完整替换，不从规则文本中出现 auth 就认定正确。
- **Storage**：检查对象路径归属、上传与下载权限是否对称，审查大小/类型校验与客户端 metadata 的可信度。下载 URL 的 token 是否被设计为 bearer 访问需按产品预期单独评估。
- **身份变化**：检查匿名用户与正式账号、custom claims、账号撤权/租户迁移的预期行为。记录令牌是否刷新与服务端会话状态；旧 claims 仍在有效令牌内不能未经需求核对就定为漏洞。

已有 `@firebase/rules-unit-testing` 时可使用 `initializeTestEnvironment`、`authenticatedContext`、`unauthenticatedContext`、`assertSucceeds` 和 `assertFails` 建立上述矩阵；以实际安装版本 API 为准。每组结束清理测试数据和环境，不用真实业务数据充当测试样本。

## 结论与反例

规则审阅中的可疑分支先标为静态风险。只有受控客户端身份违反已明确的访问策略，并取得合成标记或产生被禁止的临时对象状态，才认定动态验证成立。网络错误、缺索引、语法错误和服务未启动均不算安全拒绝通过。

交付矩阵、规则/代码位置、正反对照、脱敏回执和未验证条件，不输出令牌或完整凭据。

## 阶段切换

出现服务端函数授权问题时原生加载 `artex-code-audit`；转为 API 发现时加载 `artex-api-recon`。新阶段需要实际加载对应技能。CVE或组件资料使用 `artex_search`、`artex_record`，不把历史记录直接当作当前项目漏洞。

## 技术依据

参考 Firebase 官方 Security Rules Unit Testing、Rules and Authentication 与 Firestore 查询规则文档。本文按规则边界组织测试，不依赖额外账号或外部测试服务。
