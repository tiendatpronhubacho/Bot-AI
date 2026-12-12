import os
import json
import zipfile
import difflib
import shutil
import requests
import asyncio
import threading
from flask import Flask
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile
from aiogram.filters import Command

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY")

bot = Bot(token=TELEGRAM_TOKEN)
dp = Dispatcher()

# --- FLASK SERVER ---
app = Flask(__name__)

@app.route('/')
def health_check():
    return "Bot is alive", 200

def run_flask():
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, use_reloader=False)

SYSTEM_PROMPT = """You are an expert iOS reverse engineer and developer.
The user will provide source code. Analyze it and fix the bugs/errors requested.
You MUST output the ENTIRE modified file, not just the changed parts.
For EACH modified file, wrap the content in this exact format:
<<<FILE: relative/path/to/filename.ext>>>
(full corrected code here)
<<<END FILE>>>
Only output the modified files using this format. Do not add any conversational text outside the file blocks."""

@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    await message.reply(f"🤖 **TienDat Code Analyzer**\n\n"
                        f"💰 Điểm: ∞\n"
                        f"⚡ Auto-Model & Safe Tokens.\n"
                        f"📁 Gửi file .zip kèm caption (VD: 'Fix lỗi sandbox_escape.m').")

@dp.message(F.document)
async def handle_document(message: types.Message):
    file_info = await bot.get_file(message.document.file_id)
    zip_path = f"temp_{message.from_user.id}.zip"
    await bot.download_file(file_info.file_path, zip_path)

    orig_dir = f"orig_{message.from_user.id}"
    fix_dir = f"fix_{message.from_user.id}"
    shutil.rmtree(orig_dir, ignore_errors=True)
    shutil.rmtree(fix_dir, ignore_errors=True)
    os.makedirs(orig_dir, exist_ok=True)
    shutil.copytree(orig_dir, fix_dir, dirs_exist_ok=True)

    if not zipfile.is_zipfile(zip_path):
        await message.reply("❌ File không phải định dạng .zip.")
        return

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(orig_dir)
    shutil.copytree(orig_dir, fix_dir, dirs_exist_ok=True)

    await message.reply("⏳ Đang lọc source code và phân tích, vui lòng đợi...")

    # Lọc file
    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage'}
    ALLOWED_EXTS = {'.c', '.m', '.swift', '.h', '.cpp', '.hpp', '.plist'}
    MAX_CHARS = 25000 # Giảm nhẹ để vừa context
    caption_text = message.caption or "Fix bug"

    valid_files = []
    for root, dirs, files in os.walk(orig_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for file in files:
            if file.endswith(tuple(ALLOWED_EXTS)):
                valid_files.append(os.path.join(root, file))

    def sort_priority(filepath):
        filename = os.path.basename(filepath)
        if filename.lower() in caption_text.lower():
            return 0
        return 1
    valid_files.sort(key=sort_priority)

    code_contents = ""
    for filepath in valid_files:
        rel_path = os.path.relpath(filepath, orig_dir)
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
            if len(code_contents) + len(content) > MAX_CHARS:
                code_contents += f"\n--- FILE BỊ BỎ QUA: {rel_path} ---\n"
                continue
            code_contents += f"\n--- FILE: {rel_path} ---\n{content}\n"
        except Exception:
            pass

    if not code_contents:
        await message.reply("❌ Không tìm thấy file code trong zip.")
        return

    prompt = f"Yêu cầu: {caption_text}\n\nSource code:\n{code_contents}"
    headers = {"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"}
    
    # --- TỰ ĐỘNG LẤY MODEL TỪ API GROQ ---
    models_to_try = []
    try:
        res = requests.get("https://api.groq.com/openai/v1/models", headers=headers, timeout=10)
        available = res.json().get("data", [])
        # Ưu tiên các model có OTPM cao hoặc 8B/Scout
        priority_keywords = ["llama-3.1-8b", "llama-3.3-70b-versatile", "llama-3.2", "gpt-oss", "mixtral", "gemma"]
        for m in available:
            mid = m["id"]
            if any(x in mid for x in ["whisper", "tts", "guard", "prompt-guard", "qwen"]):
                continue
            if any(kw in mid for kw in priority_keywords):
                models_to_try.append(mid)
    except Exception:
        pass

    if not models_to_try:
        models_to_try = ["llama-3.1-8b-instant", "llama-3.3-70b-versatile", "gemma2-9b-it"]

    ai_reply = None
    last_error = ""

    for model_name in models_to_try:
        payload = {
            "model": model_name,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
            "temperature": 0.1,
            "max_tokens": 800 # <--- GIẢM XUỐNG ĐỂ LÁCH LIMIT OTPM CỦA FREE TIER
        }
        try:
            res = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=payload, timeout=180)
            data = res.json()
            
            if "error" in data:
                last_error = data["error"].get("message", str(data["error"]))
                print(f"Model {model_name} lỗi: {last_error}")
                continue
                
            if "choices" in data:
                ai_reply = data["choices"][0]["message"]["content"]
                print(f"Đã xử lý thành công bằng model: {model_name}")
                break
        except Exception as e:
            last_error = str(e)
            print(f"Model {model_name} lỗi kết nối: {last_error}")
            continue

    if not ai_reply:
        await message.reply(f"❌ Tất cả model đều thất bại. Lỗi cuối cùng:\n`{last_error}`")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    # Xử lý file AI trả về
    diff_text = ""
    if "<<<FILE:" in ai_reply:
        parts = ai_reply.split("<<<FILE:")
        for part in parts[1:]:
            try:
                header, content = part.split(">>>", 1)
                file_path = header.strip()
                code = content.split("<<<END FILE>>>")[0].strip()
                
                target_path = os.path.join(fix_dir, file_path)
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with open(target_path, 'w') as f:
                    f.write(code + "\n")

                orig_path = os.path.join(orig_dir, file_path)
                if os.path.exists(orig_path):
                    with open(orig_path, 'r') as f1, open(target_path, 'r') as f2:
                        diff = difflib.unified_diff(f1.readlines(), f2.readlines(), fromfile=f"a/{file_path}", tofile=f"b/{file_path}")
                        diff_text += "".join(diff) + "\n"
            except Exception as e:
                print(f"Lỗi parse file: {e}")

    if not diff_text:
        await message.reply("⚠️ AI không tìm thấy lỗi hoặc không trả về định dạng hợp lệ.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    fixed_zip_name = f"TIENDAT-FIXED-{message.from_user.id}"
    shutil.make_archive(fixed_zip_name, 'zip', fix_dir)
    diff_file_name = f"TIENDAT-FIX-{message.from_user.id}.diff"
    with open(diff_file_name, 'w') as f:
        f.write(diff_text)

    await message.reply(f"✅ **Đã vá xong.**")
    await bot.send_document(message.chat.id, FSInputFile(diff_file_name), caption="📝 File thay đổi (.diff)")
    await bot.send_document(message.chat.id, FSInputFile(f"{fixed_zip_name}.zip"), caption="📦 Source code đã fix (.zip)")

    os.remove(zip_path)
    os.remove(diff_file_name)
    os.remove(f"{fixed_zip_name}.zip")
    shutil.rmtree(orig_dir, ignore_errors=True)
    shutil.rmtree(fix_dir, ignore_errors=True)

async def main():
    print("Xóa webhook cũ...")
    await bot.delete_webhook(drop_pending_updates=True)
    print("Bot đang chạy với Groq API...")
    await dp.start_polling(bot)

if __name__ == "__main__":
    threading.run_flask = run_flask
    threading.Thread(target=run_flask, daemon=True).start()
    asyncio.run(main())