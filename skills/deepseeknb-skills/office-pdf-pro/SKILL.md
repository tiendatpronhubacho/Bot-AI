---
name: office-pdf-pro
description: "PDF全能处理与版式排版：PDF合并拆分、页面提取旋转、PDF表格提取、文档转PDF与视觉校验（pdf、pypdf、pdfplumber、pymupdf、reportlab、libreoffice、pdftoppm、qpdf）。涉及PDF创建、编辑、转换或排版时调用。"
---

# PDF 全能处理与中文文档排版规范

本技能在当前用户隔离容器内直接运行，依赖均已预装（`/opt/python/bin/python3`、`libreoffice`、`pdftoppm`、`pdftotext`、`pandoc`、`qpdf`、`chromium` 与中文字体 `Noto Sans CJK SC`），无需下载 sidecar 或联网安装依赖。

> 若任务仅涉及 `.docx` / `.pptx` / `.xlsx` 原生编辑，可配合内置 `office-docx`、`office-pptx`、`office-xlsx`；涉及 PDF 创建/合并/拆分/提取/转换、中文版式美化或视觉验收时直接按本技能执行。

## 一、读取、提取与结构操作

- **提取文字与布局**：优先用 `pymupdf`（`import pymupdf`）或 `pdftotext -layout input.pdf -`；需要精准提取表格时用 `pdfplumber`（`page.extract_tables()`）并输出结构化 CSV/Markdown/Excel。
- **扫描件判断**：若前几页可提取文字几乎为空，说明是扫描版 PDF，不要硬抽空文本，应转用 `image-ocr-toolkit`（`pdftoppm -png -r 250` + `tesseract -l chi_sim+eng`）。
- **合并、拆分、提取、旋转、加解密**：用 `pypdf`（`PdfReader` / `PdfWriter`）或 `qpdf`；始终写入新文件，不覆盖用户原文件。

```python
from pypdf import PdfReader, PdfWriter

writer = PdfWriter()
for path in ["a.pdf", "b.pdf"]:
    reader = PdfReader(path)
    for page in reader.pages:
        writer.add_page(page)
with open("/user/workspace/merged.pdf", "wb") as f:
    writer.write(f)
```

## 二、高质量中文 PDF 生成（杜绝中文乱码方块）

1. **富排版 / 现代报告 / 简历 / 仪表盘导出 PDF（推荐）**：
   先生成干净的自包含 HTML（显式指定 `font-family: "Noto Sans CJK SC", sans-serif;` 与 `@page { size: A4; margin: 18mm; }`、`page-break-inside: avoid`），再用无头 Chromium 直接打印成 PDF：
   ```bash
   /usr/local/bin/deepseeknb-chromium --headless --no-sandbox --disable-gpu      --print-to-pdf=/user/workspace/report.pdf --no-pdf-header-footer      file:///user/workspace/report.html
   ```
2. **编程生成结构化 PDF（ReportLab）**：
   必须先注册中文字体 `/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc`，绝不可用默认 `Helvetica` 写中文：
   ```python
   from reportlab.pdfbase import pdfmetrics
   from reportlab.pdfbase.ttfonts import TTFont
   pdfmetrics.registerFont(TTFont("NotoCJK", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", subfontIndex=0))
   ```
3. **Office / Markdown 转 PDF**：
   - `.docx` / `.pptx` / `.xlsx` 转 PDF：`libreoffice --headless --convert-to pdf --outdir /user/workspace input.docx`
   - Markdown 转 DOCX/PDF：`pandoc input.md -o /user/workspace/out.docx`（或先转 HTML 再由 Chromium 转 PDF）。
   - 生成 `.docx` / `.pptx` 时，显式为中文 run 设置 `Noto Sans CJK SC`（Word 同步设置 `w:eastAsia`），表格设置合理列宽与页边距。

## 三、交付前强制核验

1. 用 `qpdf --check /user/workspace/out.pdf` 或 `pymupdf` 核对文件非空、页数正确、`%PDF-` 头完整。
2. 对新生成或重点排版的 PDF，用 `pdftoppm -png -r 150 -f 1 -l 3 /user/workspace/out.pdf /tmp/pdf_preview` 渲染关键页并确认无中文方块、无表格溢出、无大面积空白或重叠。
3. 所有产物放在 `/user/workspace/`，通过 `telegram_send_file` 发送最终 PDF（如需预览图可用 `telegram_send_photo`），并如实汇报页数、文件大小与验收结果。
