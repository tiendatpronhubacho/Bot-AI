---
name: data-analysis-charts
description: "数据分析与统计图表可视化：CSV/TSV/JSON数据清洗、统计汇总、同比环比与相关性分析，绘制高清折线图、柱状图、饼图、散点图与热力图（pandas、numpy、matplotlib、csv、chart、visualization、statistics）。涉及数据分析、统计计算或绘制图表时调用。"
---

# 数据分析与中文图表可视化规范

使用容器预装的 `/opt/python/bin/python3`（`pandas`、`numpy`、`matplotlib`、`openpyxl`、`xlrd`）与中文字体 `Noto Sans CJK SC`，确保统计严谨、中文零乱码、图表可直接用于汇报。

## 一、稳健数据读取与清洗

1. **自动兼容编码与格式**：
   - CSV/TSV 依次尝试 `utf-8-sig`、`utf-8`、`gb18030`，自动检查分隔符与表头空白；`.xlsx` 用 `openpyxl`，旧 `.xls` 用 `xlrd`。
2. **先体检再分析**：
   - 打印行列数、字段类型、缺失值占比、重复行、时间范围与异常极值；做金额/百分比/日期解析前先清理千分位逗号、`%`、`¥`/`$` 等符号。
   - 明确说明缺失值与异常值的处理方式（剔除/填充/单列说明），绝不静默丢数据或编造数字。
3. **有洞察的指标计算**：
   - 按业务场景给出核心 KPI、分组聚合（Top-N / 占比 / 累计占比）、趋势变化（环比 MoM / 同比 YoY）、分布特征（均值/中位数/P90/标准差）或相关性。

## 二、高清中文图表标准模板（杜绝方块乱码与重叠）

每次使用 `matplotlib` 必须执行以下头部配置：

```python
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

font_manager.fontManager.addfont("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
plt.rcParams["font.sans-serif"] = ["Noto Sans CJK SC", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 200
```

**专业视觉规范**：
- 选对图表类型：时间趋势用折线图、分类对比用横向/纵向柱状图、结构占比（<=6类）用环形图或堆叠柱图、双变量关系用散点图、矩阵相关用热力图。
- 版式整洁：使用清晰主标题 + 单位/时间副标题；隐藏上/右边框（`spines['top'/'right'].set_visible(False)`）；浅灰虚线网格；关键数值直接标注在柱顶或折线端点；长分类名用横向条形图或适当旋转标签；始终使用 `bbox_inches="tight", pad_inches=0.25` 保存，防止文字裁切。
- 色彩克制：使用高对比专业配色（如深蓝 `#1f4e79`、青绿 `#2a9d8f`、暖橙 `#e76f51`、灰 `#8d99ae`），重点项高亮、背景干净纯白。

## 三、交付标准

1. 每张图表保存为高分辨率 PNG 至 `/user/workspace/`，核验文件非空且尺寸正常；通过 `telegram_send_photo` 直接展示给用户。
2. 如用户需要明细数据或完整报告，可附带导出带格式汇总的 `.xlsx` 或内嵌图表的单文件 `.html` 报告，通过 `telegram_send_file` 发送。
3. 最终回复按「核心结论 → 关键指标数据 → 异常与建议」给出简明中文分析，所有数字严格与脚本输出一致。
