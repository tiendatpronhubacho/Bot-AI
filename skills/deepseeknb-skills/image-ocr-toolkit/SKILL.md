---
name: image-ocr-toolkit
description: "图像OCR文字识别与图片编辑：识图提字、图片文字识别、扫描件OCR提取、图片压缩瘦身、裁剪缩放、加水印、多图拼图与PNG/JPG/WebP格式转换（ocr、tesseract、pillow、watermark、collage）。涉及识图提字、扫描件识别或图片编辑时调用。"
---

# 图片 OCR 识别与图像处理规范

容器已预装 `tesseract`（语言包：`chi_sim`、`eng`、`osd`）、`pdftoppm`、`pymupdf`、`Pillow`（`PIL`）与中文字体 `/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc`。

## 一、高精度中英文 OCR 流水线

1. **先预处理再识别（大幅提升准确率）**：
   用 `Pillow` 修正 EXIF 方向（`ImageOps.exif_transpose`），转为灰度图并自动增强对比度（`ImageOps.autocontrast`）；若截图较小（宽 < 1200px），用 `Image.Resampling.LANCZOS` 放大 2 倍后再跑 Tesseract：
   ```bash
   tesseract /tmp/prep.png /tmp/ocr_out -l chi_sim+eng --oem 3 --psm 6
   ```
   - 整页文档/多栏排版用 `--psm 3`；单块正文/表格用 `--psm 6`；单行文字用 `--psm 7`。
   - 若工具集有 `file_ocr`（可通过 `tool_search` 按需调用），也可直接辅助校验；纯图像复杂手写/公式时结合自身视觉能力交叉核对，不要盲信乱码。
2. **扫描版 PDF 批量 OCR**：
   - 先用 `pymupdf` 确认总页数与是否已含文字层；仅对无文字层页面用 `pdftoppm -png -r 250 -f <start> -l <end> input.pdf /tmp/page` 渲染（长文档分批处理，避免超时）。
   - 逐页 OCR 后按页码整理输出为干净 Markdown/TXT（去除多余断行但保留段落与表格结构），存入 `/user/workspace/`。

## 二、常见图像处理（Pillow）

- **EXIF 方向与透明通道安全**：处理前调用 `ImageOps.exif_transpose(img)`；保存为 JPEG 前若为 `RGBA`/`P` 模式先铺白底转 `RGB`。
- **压缩到目标体积**：优先控制最大边长并二分调节 JPEG/WebP `quality`（如 88→50）+ `optimize=True`，在画质与体积间取得最佳平衡。
- **添加中文水印（支持半透明与斜向平铺）**：
  加载 `ImageFont.truetype("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", size, index=0)`，在 `RGBA` 透明层绘制文字后 `Image.alpha_composite` 合成。
- **多图拼图 / 网格拼接 / 裁切 / 格式转换（PNG/JPG/WebP/ICO）**：统一对齐缩放比例与留白间距，保证画面整洁不变形。

## 三、核验与交付

1. 图像处理后输出前后分辨率、格式与文件体积对比，确认无损坏、无黑底透明异常、无中文水印乱码。
2. OCR 长文本既在回复中给出核心摘要/正文，也保存完整 `.txt` / `.md` 文件到 `/user/workspace/`；图片产物通过 `telegram_send_photo`（需原图无压缩或文档时用 `telegram_send_file`）交付。
