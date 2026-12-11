import os
import json
import zipfile
import difflib
import shutil
import requests
import asyncio
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile
from aiogram.filters import Command

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN")
OPENROUTER_KEY = os.environ.get("OPENROUTER_KEY")

bot = Bot(token=TELEGRAM_TOKEN)
dp = Dispatcher()

# --- HỆ THỐNG ĐIỂM ---
DB_FILE = "users_db.json"
def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE, "r") as f: return json.load(f)
    return {}

def save_db(db):
    with open(DB_FILE, "w") as f: json.dump(db, f)

# --- SYSTEM PROMPT: Ép AI xuất ra đúng định dạng để Bot bóc tách ---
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
    db = load_db()
    user_id = str(message.from_user.id)
    if user_id not in db:
        db[user_id] = {"points": 500} # Tặng 500 điểm test
        save_db(db)
    
    await message.reply(f"🤖 **TienDat Code Analyzer (God-Tier)**\n\n"
                        f"💰 Điểm: {db[user_id]['points']}\n"
                        f"📁 Gửi file .zip kèm caption yêu cầu (VD: 'Fix lỗi sandbox_escape.m').\n"
                        f"Tôi sẽ trả lại file .zip đã fix và file .diff.")

@dp.message(F.document)
async def handle_document(message: types.Message):
    db = load_db()
    user_id = str(message.from_user.id)
    
    if db.get(user_id, {}).get("points", 0) < 10:
        await message.reply("❌ Không đủ điểm (Cần 10 điểm).")
        return

    file_info = await bot.get_file(message.document.file_id)
    zip_path = f"temp_{user_id}.zip"
    await bot.download_file(file_info.file_path, zip_path)

    # Chuẩn bị thư mục
    orig_dir = f"orig_{user_id}"
    fix_dir = f"fix_{user_id}"
    os.makedirs(orig_dir, exist_ok=True)
    shutil.copytree(orig_dir, fix_dir, dirs_exist_ok=True) # Backup

    if not zipfile.is_zipfile(zip_path):
        await message.reply("❌ File không phải định dạng .zip.")
        return

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(orig_dir)
    
    # Copy sang thư mục fix
    shutil.copytree(orig_dir, fix_dir, dirs_exist_ok=True)

    await message.reply("⏳ Đang phân tích và vá lỗi, vui lòng đợi (có thể mất 1-2 phút)...")

    # Thu thập code
    code_contents = ""
    for root, _, files in os.walk(orig_dir):
        for file in files:
            if file.endswith(('.c', '.m', '.swift', '.h', '.cpp')):
                rel_path = os.path.relpath(os.path.join(root, file), orig_dir)
                with open(os.path.join(root, file), 'r', errors='ignore') as f:
                    code_contents += f"\n--- FILE: {rel_path} ---\n{f.read()}\n"

    if len(code_contents) > 100000:
        await message.reply("❌ Source code quá lớn, vượt quá giới hạn xử lý.")
        return

    # Gọi AI (Dùng Qwen 2.5 Coder 32B)
    prompt = f"Yêu cầu: {message.caption or 'Fix bug'}\n\nSource code:\n{code_contents}"
    headers = {"Authorization": f"Bearer {OPENROUTER_KEY}", "Content-Type": "application/json"}
    payload = {
        "model": "qwen/qwen-2.5-coder-32b-instruct",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.1,
        "max_tokens": 8000
    }

    try:
        res = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers, json=payload, timeout=180)
        data = res.json()
        ai_reply = data["choices"][0]["message"]["content"]
    except Exception as e:
        await message.reply(f"❌ Lỗi API: {str(e)}")
        return

    # Bóc tách code từ AI và ghi đè vào thư mục fix
    diff_text = ""
    if "<<<FILE:" in ai_reply:
        parts = ai_reply.split("<<<FILE:")
        for part in parts[1:]:
            try:
                header, content = part.split(">>>", 1)
                file_path = header.strip()
                code = content.split("<<<END FILE>>>")[0].strip()
                
                # Ghi file mới
                target_path = os.path.join(fix_dir, file_path)
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with open(target_path, 'w') as f:
                    f.write(code + "\n")

                # Tạo Diff
                orig_path = os.path.join(orig_dir, file_path)
                if os.path.exists(orig_path):
                    with open(orig_path, 'r') as f1, open(target_path, 'r') as f2:
                        diff = difflib.unified_diff(
                            f1.readlines(), f2.readlines(),
                            fromfile=f"a/{file_path}", tofile=f"b/{file_path}"
                        )
                        diff_text += "".join(diff) + "\n"
            except Exception as e:
                print(f"Lỗi parse file: {e}")

    if not diff_text:
        await message.reply("⚠️ AI không tìm thấy lỗi hoặc không trả về định dạng hợp lệ.")
        return

    # Đóng gói file
    fixed_zip_name = f"TIENDAT-FIXED-{user_id}"
    shutil.make_archive(fixed_zip_name, 'zip', fix_dir)
    
    diff_file_name = f"TIENDAT-FIX-{user_id}.diff"
    with open(diff_file_name, 'w') as f:
        f.write(diff_text)

    # Trừ điểm
    db[user_id]["points"] -= 10
    save_db(db)

    # Gửi kết quả
    await message.reply(f"✅ **Đã vá xong.** Điểm còn lại: {db[user_id]['points']}")
    await bot.send_document(message.chat.id, FSInputFile(diff_file_name), caption="📝 File thay đổi (.diff)")
    await bot.send_document(message.chat.id, FSInputFile(f"{fixed_zip_name}.zip"), caption="📦 Source code đã fix (.zip)")

    # Dọn dẹp
    os.remove(zip_path)
    os.remove(diff_file_name)
    os.remove(f"{fixed_zip_name}.zip")
    shutil.rmtree(orig_dir, ignore_errors=True)
    shutil.rmtree(fix_dir, ignore_errors=True)

async def main():
    print("Bot đang chạy...")
    await dp.start_polling(bot)

if __name__ == "__main__":
    asyncio.run(main())