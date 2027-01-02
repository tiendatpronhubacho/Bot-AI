---
name: frontend-html-builder
description: "高颜值单文件HTML与前端网页制作专家：打造离线可打开的单文件HTML应用、交互式数据看板/仪表盘、精美简历页、产品落地页、演示网页与小工具，并用无头Chromium真实渲染截图验收排版与交互（html、css、javascript、frontend、webpage、dashboard、landing page、resume）。当任务涉及制作网页、HTML页面或前端界面时调用。"
---

# 高颜值单文件 HTML 与前端构建验收规范

目标：交付**离线双击即用、视觉精致、交互真实可用、经过浏览器截图验收**的单文件 `.html` 产物。

## 一、核心工程原则

1. **真正自包含（零失效外链）**：
   - Telegram 下载到本地打开时可能无外网或受限：所有 CSS、JavaScript、SVG 图标、图表与初始数据全部内联在单个 `.html` 文件中，**不要依赖失效的第三方 CDN**（除非用户明确要求外链框架）。
   - 字体栈优先美观与中文兼容：`font-family: "Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;`。
2. **现代克制的视觉设计**：
   - 使用 CSS 变量统一定义配色、间距、圆角、阴影与层次；保证正文与按钮文字 WCAG 高对比度，留足呼吸感与对齐网格。
   - 默认做好响应式布局（兼顾桌面 `1440px` 与手机 `390px` 视口），简历/报告类页面同时编写 `@media print` 打印样式。
   - 图表/可视化用干净的原生 `<svg>` 或 `<canvas>` 绘制，支持悬停提示（tooltip）、筛选切换、搜索排序等真实交互——绝不放置点不动或 `alert('TODO')` 的假按钮。
   - 动态内容插入 DOM 时做好 HTML 转义（`textContent` / 转义函数），防止 XSS。

## 二、强制本地校验与无头浏览器截图验收

交付前必须在 `/user/workspace/` 完成以下验证：

1. **内联脚本语法检查**：提取 `<script>` 内容并用 `node --check /tmp/inline_check.js` 确认零语法错误。
2. **真实浏览器渲染截图**：使用容器内置的无头 Chromium 在桌面端（必要时加移动端）渲染截图：
   ```bash
   /usr/local/bin/deepseeknb-chromium --headless --no-sandbox --disable-gpu      --window-size=1440,900 --virtual-time-budget=3000      --screenshot=/tmp/preview_desktop.png file:///user/workspace/index.html
   ```
   核对截图非空白、无文字溢出/遮挡/错位、卡片与图表完整渲染；若发现排版问题立即修正并重拍确认。

## 三、交付方式

- 将最终单文件 `.html` 保存到 `/user/workspace/` 并通过 `telegram_send_file` 发送；必要时附带桌面渲染预览图（`telegram_send_photo`）让用户直接在聊天里看到效果。
- 简短说明页面包含的核心功能、交互点与本地打开方式。
