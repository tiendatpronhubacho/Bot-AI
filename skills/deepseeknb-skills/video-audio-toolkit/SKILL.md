---
name: video-audio-toolkit
description: "音视频与字幕全能工具箱：在线视频下载、提取视频字幕做内容总结、视频剪辑裁剪、视频压缩转码、提取音频MP3/WAV、音视频合并、制作GIF动图与关键帧抽帧（yt-dlp、ffmpeg、ffprobe、mp4、mp3、gif、subtitle）。当任务涉及视频、音频、字幕或动图处理时调用。"
---

# 音视频与字幕处理规范

容器内已预装 `/opt/python/bin/yt-dlp`、`/usr/bin/ffmpeg`、`/usr/bin/ffprobe` 与中文字体 `Noto Sans CJK SC`，请直接在 `/user/workspace` 下执行操作。

## 一、在线视频解析、字幕提取与下载（yt-dlp）

- **做视频内容总结时优先抽字幕（省时省流量）**：
  先检查元信息与可用字幕，不盲目下载几百 MB 视频：
  ```bash
  yt-dlp --no-playlist --skip-download --write-subs --write-auto-subs     --sub-langs "zh-Hans,zh-CN,zh,en.*" --convert-subs srt     -o "/user/workspace/%(id)s.%(ext)s" "<URL>"
  ```
  解析 `.srt`/`.vtt` 时清洗时间戳与重复行后再提炼结构化摘要；若无可用字幕，再按需仅提取音频或告知用户限制。
- **下载视频/音频（强制控制体积与格式）**：
  Telegram 发送大文件耗时且受限，默认优先选择 `mp4` 兼容流并限制清晰度/体积（如 `<= 720p` 或 `filesize<80M`）：
  ```bash
  yt-dlp --no-playlist -f "bv*[height<=720][ext=mp4]+ba[ext=m4a]/b[height<=720][ext=mp4]/b"     --merge-output-format mp4 -o "/user/workspace/%(title).60s-%(id)s.%(ext)s" "<URL>"
  ```
  - 仅下载音频：`yt-dlp --no-playlist -x --audio-format mp3 --audio-quality 2 -o "/user/workspace/%(title).60s.%(ext)s" "<URL>"`
  - 若站点需要登录 Cookie、受地区封锁或遇到反爬验证，如实向用户说明原因，不伪造结果。

## 二、本地音视频剪辑、压缩、提取与转 GIF（ffmpeg）

操作前先用 `ffprobe -v error -show_format -show_streams -of json input` 检查时长、分辨率、编码和体积。

- **无损快速裁剪片段**：
  `ffmpeg -y -ss 00:01:10 -to 00:02:00 -i in.mp4 -c copy /user/workspace/clip.mp4`（若首帧花屏则改用 `-c:v libx264 -crf 23 -c:a aac` 精确重编码）。
- **压缩视频（保持清晰且兼容手机播放）**：
  `ffmpeg -y -i in.mp4 -vf "scale='min(1280,iw)':-2" -c:v libx264 -preset medium -crf 26 -pix_fmt yuv420p -c:a aac -b:a 128k -movflags +faststart /user/workspace/compressed.mp4`
- **提取音频**：
  `ffmpeg -y -i in.mp4 -vn -c:a libmp3lame -q:a 2 /user/workspace/audio.mp3`
- **高质量 GIF（双步调色板，控制宽与帧率）**：
  `ffmpeg -y -ss 00:00:05 -t 6 -i in.mp4 -vf "fps=12,scale=480:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse" /user/workspace/out.gif`
- **视频抽帧截图**：
  `ffmpeg -y -i in.mp4 -vf "fps=1/10,scale=1280:-2" -frames:v 8 /user/workspace/frame_%02d.jpg`
- **烧录中文字幕**：使用 `subtitles=sub.srt:force_style='FontName=Noto Sans CJK SC'`，确保中文不乱码。

## 三、核验与交付

1. 产出后必用 `ffprobe` 校验时长、分辨率、音频轨及文件大小（bytes/MB）均正常非零。
2. 始终保留原文件，新产物写入 `/user/workspace/` 并用 `telegram_send_file`（视频/音频/GIF）或 `telegram_send_photo`（抽帧截图）交付，同时汇报原始与处理后的关键参数对比。
