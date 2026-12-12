import os
import json
import zipfile
import difflib
import shutil
import requests
import asyncio
import threading
import re
from flask import Flask
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile
from aiogram.filters import Command

# --- CẤU HÌNH ---
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")

if not TELEGRAM_TOKEN or not GEMINI_API_KEY:
    raise ValueError("Thiếu biến môi trường TELEGRAM_TOKEN hoặc GEMINI_API_KEY")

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
    await message.reply(f"🤖 **TienDat Code Analyzer (Gemini Pro)**\n\n"
                        f"💰 Điểm: ∞ (Vô hạn)\n"
                        f"⚡ Model: Tự động ưu tiên bản Pro.\n"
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
        os.remove(zip_path)
        return

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(orig_dir)
    shutil.copytree(orig_dir, fix_dir, dirs_exist_ok=True)

    await message.reply("⏳ Đang lọc source code và gửi cho Gemini phân tích...")

    # Lọc file
    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage'}
    ALLOWED_EXTS = {'.c', '.m', '.swift', '.h', '.cpp', '.hpp', '.plist'}
    MAX_CHARS = 200000 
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
        await message.reply("❌ Không tìm thấy file code nào.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    prompt = f"{SYSTEM_PROMPT}\n\nYêu cầu: {caption_text}\n\nSource code:\n{code_contents}"
    
    # --- TỰ ĐỘNG TÌM MODEL TỐT NHẤT (PRO > FLASH) ---
    model_name = "gemini-3.8-flash" # Fallback mặc định
    try:
        res_models = requests.get(f"https://generativelanguage.googleapis.com/v1beta/models?key={GEMINI_API_KEY}", timeout=10)
        if res_models.status_code == 200:
            models = res_models.json().get("models", [])
            available_models = []
            for m in models:
                m_id = m["name"].split("/")[-1]
                # Chỉ lấy các model gemini có hỗ trợ generateContent
                if "gemini" in m_id and "generateContent" in m.get("supportedGenerationMethods", []):
                    available_models.append(m_id)
            
            if available_models:
                # Hàm rút trích số version để so sánh (vd: gemini-3.8-pro -> 3.8)
                def get_version(m_id):
                    match = re.search(r'gemini-(\d+(?:\.\d+)?)', m_id)
                    return float(match.group(1)) if match else 0.0
                
                # Sắp xếp ưu tiên: Pro trước, Flash sau. Cùng loại thì bản mới hơn đứng trước.
                def sort_models(m_id):
                    is_pro = "pro" in m_id
                    is_flash = "flash" in m_id
                    version = get_version(m_id)
                    # Trả về tuple: (Ưu tiên 1: Pro, Ưu tiên 2: Version)
                    return (is_pro, version)
                
                available_models.sort(key=sort_models, reverse=True)
                model_name = available_models[0]
                print(f"Đã chọn model tự động: {model_name}")
    except Exception as e:
        print(f"Lỗi khi tìm model: {e}")

    # Gọi API
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={GEMINI_API_KEY}"
    payload = {
        "contents": [{
            "parts": [{"text": prompt}]
        }],
        "generationConfig": {
            "temperature": 0.1,
            "maxOutputTokens": 8192
        }
    }

    try:
        res = requests.post(url, json=payload, timeout=180)
        
        if res.status_code != 200:
            await message.reply(f"❌ Lỗi HTTP {res.status_code} từ {model_name}:\n```{res.text[:300]}```")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        data = res.json()
        
        if "error" in data:
            await message.reply(f"❌ Lỗi Gemini API:\n`{data['error'].get('message', str(data['error']))}`")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        try:
            ai_reply = data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError):
            await message.reply(f"❌ Không thể đọc kết quả từ Gemini:\n```{str(data)[:300]}```")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return

    except Exception as e:
        await message.reply(f"❌ Lỗi kết nối: {str(e)}")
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

    await message.reply(f"✅ **Đã vá xong bằng {model_name}.**")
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
    print("Bot đang chạy với Google Gemini Auto (Pro > Flash)...")
    await dp.start_polling(bot)

if __name__ == "__main__":
    threading.Thread(target=run_flask, daemon=True).start()
    asyncio.run(main())