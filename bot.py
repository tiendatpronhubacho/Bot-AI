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

# ==========================================
# 1. CẤU HÌNH BIẾN MÔI TRƯỜNG
# ==========================================
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN")
API_URL = os.environ.get("OMNIROUTE_URL", "https://api.groq.com/openai/v1/chat/completions")
API_KEY = os.environ.get("OMNIROUTE_KEY") or os.environ.get("GROQ_API_KEY")
API_MODEL = os.environ.get("OMNIROUTE_MODEL", "llama-3.3-70b-versatile")

if not TELEGRAM_TOKEN:
    raise ValueError("Thiếu TELEGRAM_TOKEN")
if not API_KEY:
    raise ValueError("Thiếu OMNIROUTE_KEY hoặc GROQ_API_KEY")

bot = Bot(token=TELEGRAM_TOKEN)
dp = Dispatcher()

# ==========================================
# 2. FLASK SERVER (GIỮ RENDER LUÔN THỨC)
# ==========================================
app = Flask(__name__)

@app.route('/')
def health_check():
    return "Bot is alive", 200

def run_flask():
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, use_reloader=False)

# ==========================================
# 3. SYSTEM PROMPT (ÉP AI TRẢ VỀ ĐÚNG FORMAT)
# ==========================================
SYSTEM_PROMPT = """You are an expert iOS reverse engineer and developer.
The user will provide source code. Analyze it and fix the bugs/errors requested.
You MUST output the ENTIRE modified file, not just the changed parts.
For EACH modified file, wrap the content in this exact format:
<<<FILE: relative/path/to/filename.ext>>>
(full corrected code here)
<<<END FILE>>>
Only output the modified files using this format. Do not add any conversational text outside the file blocks."""

# ==========================================
# 4. TELEGRAM BOT HANDLERS
# ==========================================
@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    api_host = API_URL.split('/')[2] if "http" in API_URL else "Unknown"
    await message.reply(f"🤖 **TienDat Code Analyzer**\n\n"
                        f"💰 Điểm: ∞ (Vô hạn)\n"
                        f"⚡ API: {api_host}\n"
                        f"📁 Gửi file .zip kèm caption (VD: 'Fix lỗi sandbox_escape.m').")

@dp.message(F.document)
async def handle_document(message: types.Message):
    # Tải file
    file_info = await bot.get_file(message.document.file_id)
    zip_path = f"temp_{message.from_user.id}.zip"
    await bot.download_file(file_info.file_path, zip_path)

    orig_dir = f"orig_{message.from_user.id}"
    fix_dir = f"fix_{message.from_user.id}"
    
    # Dọn dẹp thư mục cũ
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

    await message.reply("⏳ Đang lọc source code và phân tích, vui lòng đợi...")

    # --- BỘ LỌC CODE ---
    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage'}
    ALLOWED_EXTS = {'.c', '.m', '.swift', '.h', '.cpp', '.hpp', '.plist'}
    MAX_CHARS = 25000 # Giới hạn an toàn để không bị quá tải token
    caption_text = message.caption or "Fix bug"

    valid_files = []
    for root, dirs, files in os.walk(orig_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for file in files:
            if file.endswith(tuple(ALLOWED_EXTS)):
                valid_files.append(os.path.join(root, file))

    # Ưu tiên file được gọi tên trong caption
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
                code_contents += f"\n--- FILE BỊ BỎ QUA (Quá giới hạn): {rel_path} ---\n"
                continue
                
            code_contents += f"\n--- FILE: {rel_path} ---\n{content}\n"
        except Exception:
            pass

    if not code_contents:
        await message.reply("❌ Không tìm thấy file code nào trong file zip.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    # --- GỌI API (OMNIROUTE HOẶC GROQ) ---
    prompt = f"Yêu cầu: {caption_text}\n\nSource code:\n{code_contents}"
    headers = {
        "Authorization": f"Bearer {API_KEY}", 
        "Content-Type": "application/json"
    }
    payload = {
        "model": API_MODEL,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
        "temperature": 0.1,
        "max_tokens": 4096
    }

    try:
        res = requests.post(API_URL, headers=headers, json=payload, timeout=180)
        
        # 1. Kiểm tra HTTP Status (Tránh lỗi 502 khi server Render đang ngủ)
        if res.status_code != 200:
            await message.reply(f"❌ Lỗi HTTP {res.status_code} từ API (Server có thể đang ngủ).\n```{res.text[:300]}```")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        # 2. Kiểm tra JSON hợp lệ
        try:
            data = res.json()
        except Exception:
            await message.reply(f"❌ Server không trả về JSON (Có thể do OmniRoute đang bảo trì):\n```{res.text[:300]}```")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return

        # 3. Kiểm tra lỗi từ API
        if "error" in data:
            error_msg = data["error"].get("message", str(data["error"]))
            await message.reply(f"❌ Lỗi từ API:\n`{error_msg}`")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        if "choices" not in data:
            await message.reply(f"❌ Lỗi không xác định từ API:\n`{str(data)[:300]}`")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        ai_reply = data["choices"][0]["message"]["content"]
    except Exception as e:
        await message.reply(f"❌ Lỗi kết nối mạng: {str(e)}")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    # --- XỬ LÝ KẾT QUẢ ---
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

    # Dọn dẹp
    os.remove(zip_path)
    os.remove(diff_file_name)
    os.remove(f"{fixed_zip_name}.zip")
    shutil.rmtree(orig_dir, ignore_errors=True)
    shutil.rmtree(fix_dir, ignore_errors=True)

# ==========================================
# 5. KHỞI CHẠY
# ==========================================
async def main():
    print("Xóa webhook cũ...")
    await bot.delete_webhook(drop_pending_updates=True)
    print(f"Bot đang chạy với API: {API_URL}")
    await dp.start_polling(bot)

if __name__ == "__main__":
    threading.Thread(target=run_flask, daemon=True).start()
    asyncio.run(main())