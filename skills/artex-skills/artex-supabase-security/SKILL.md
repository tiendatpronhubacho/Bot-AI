---
name: artex-supabase-security
description: "审阅 Supabase/PostgREST 的 RLS、RPC、Storage、Auth 与租户隔离；用于迁移SQL、配置、请求响应和测试账号。Review Supabase row-level security and access boundaries when Supabase evidence appears initially or mid-task."
---

# Supabase 权限评估

## 输入和范围

使用现有 SQL migration、RLS policy、数据库权限、函数定义、应用代码、项目配置、脱敏请求响应或明确提供的测试账号。先记录预期的匿名、已登录、租户成员与后台服务权限。

动态验证使用隔离靶场，或当前授权范围内已准备的测试账号和合成对象。不要因为发现项目 URL、客户端 key 或开放注册就新建账号、遍历真实表数据或访问其他项目。

## 分析顺序

1. 区分公开客户端配置和服务器秘密：项目 URL、anon/publishable key 通常用于客户端；service_role/secret key 是不同权限类型。公开配置本身不证明泄露或越权，不把服务器高权 key 当普通用户测试身份。
2. 将暴露 schema、表权限、RLS 开关和 policy 组合审阅。分别检查 SELECT/INSERT/UPDATE/DELETE 的角色和条件；一张表开启 RLS 不代表所有访问路径安全。
3. 对 UPDATE 区分现有行可见性 `USING` 与新行约束 `WITH CHECK`，连同 SELECT policy 一起分析。缺显式 `WITH CHECK` 不自动等于允许任意新值，需核对实际策略回退与组合。记录 permissive/restrictive policy 的组合结果。
4. 追踪租户字段、成员表和 JWT claims 的可信来源与刷新周期。客户端可编辑的用户资料不能未经校验成为授权依据；正常会话延迟刷新与真实越权应分开。
5. 审阅 RPC 的执行权限、参数、返回投影、`SECURITY INVOKER/DEFINER`、函数所有者、`search_path` 及函数内部权限检查。RPC 不必然绕过 RLS，结论取决于执行身份和实现。
6. Storage 分别核对 bucket 公开属性、对象读取、列举、上传及修改策略；公开下载设计不等于允许列举或写入。Auth 注册、邮箱验证、会话与应用租户成员关系也应分开。

## 受控验证与判定

按 `入口 × 测试身份 × 租户/对象 × 操作` 建立矩阵，只选择已有合成记录。

- 正对照确认 A 能看到 A 的标记对象，B 能看到 B 的标记对象。
- 负对照确认 A 无法取得 B 的非公开标记。空数组可能是 RLS 正常过滤；错误、0 行更新和返回空体不能按状态码单独判断。
- 静态 policy 疑点须结合调用身份与实际结果；特别区分使用高权服务器 key 的预期绕过和普通客户端访问。
- 验证写入仅使用已授权的专用对象和无害字段，保存前后快照，随后由测试夹具恢复。不要为证明问题修改真实租户、角色或认证数据。
- 若对象本来设计为公开，记录为预期行为；只有观察到违反已声明权限的非公开对象访问或测试状态变化，才确认越权。

输出策略/函数位置、实际调用角色、最小证据和未验证条件。开放注册、能上传测试文件或返回 200 不自动意味着高危漏洞；严重程度以实际权限边界和数据敏感性确定。

## 工具和中途调用

先用 `artex_capabilities` 确认本地工具，SQL/代码分析可加载 `artex-code-audit`。组件或 CVE 线索通过 `artex_search` 和 `artex_record` 查询；只使用实时 schema 中的参数，不把静态条目当实测。缺测试身份时继续配置与响应分析，不要求额外服务账号。

任务中途从 JS、APK、配置或 API 响应发现 Supabase 时按需加载本技能。出现独立协议或其他框架线索时，用原生 `skill` 加载已注册的相应专项，返回正文后才记录已调用。

## 来源

参考 `uphiago/recon-skills` 提交 `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0` 的 `redteam/hunt-supabase/SKILL.md`，剔除“同开发者共享同一缺陷”“状态码即跨租户”和批量数据读取的推断/步骤。官方核对：`https://supabase.com/docs/guides/database/postgres/row-level-security`。
