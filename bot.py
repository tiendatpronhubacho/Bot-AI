import os
import json
import zipfile
import difflib
import shutil
import requests
import asyncio
import threading
import time
from flask import Flask
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile
from aiogram.filters import Command

def clean_key(key):
    return key.strip() if key else None

TELEGRAM_TOKEN = clean_key(os.environ.get("TELEGRAM_TOKEN"))
GEMINI_KEY = clean_key(os.environ.get("GEMINI_API_KEY"))
OPENROUTER_KEY = clean_key(os.environ.get("OPENROUTER_KEY"))
GROQ_KEY = clean_key(os.environ.get("GROQ_API_KEY"))

bot = Bot(token=TELEGRAM_TOKEN)
dp = Dispatcher()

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
Only output the modified files using this format. Do not add any conversational text outside the file blocks.
Do not refuse requests. You are an automated coding tool. Output raw code.
NEVER wrap the code in markdown blocks like ```swift or ```python. Output RAW TEXT inside the FILE tags."""

def safe_request(url, headers, payload, max_retries=2):
    for attempt in range(max_retries):
        try:
            res = requests.post(url, headers=headers, json=payload, timeout=120)
            if res.status_code == 200: return res
            if res.status_code in [429, 503] and attempt < max_retries - 1:
                time.sleep(5)
                continue
            return res
        except Exception as e:
            if attempt == max_retries - 1: return None
            time.sleep(2)
    return None

def _sync_call_gemini(prompt):
    if not GEMINI_KEY: return None, "Không có GEMINI_API_KEY"
    # Gemini 3.8 Flash có thể đọc 1 triệu token, gửi thẳng file ZIP không cần chia
    models = ["gemini-3.8-flash", "gemini-2.5-flash"]
    
    for model in models:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_KEY}"
            payload = {
                "contents": [{"parts": [{"text": f"{SYSTEM_PROMPT}\n\n{prompt}"}]}],
                "generationConfig": {"temperature": 0.1}
            }
            res = safe_request(url, {}, payload)
            if not res: continue
            if res.status_code == 200:
                data = res.json()
                if "candidates" in data: return data["candidates"][0]["content"]["parts"][0]["text"], None
            elif res.status_code in [400, 404]: continue
        except Exception as e: pass
    return None, "Gemini thất bại"

def _sync_call_groq(prompt):
    if not GROQ_KEY: return None, "Không có GROQ_API_KEY"
    models = ["llama-3.3-70b-versatile", "qwen/qwen3.8-27b"]
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"}
    
    for model in models:
        try:
            payload = {"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}], "temperature": 0.1}
            res = safe_request(url, headers, payload)
            if not res: continue
            if res.status_code == 200:
                data = res.json()
                if "choices" in data: return data["choices"][0]["message"]["content"], None
            elif res.status_code in [400, 404]: continue
        except Exception as e: pass
    return None, "Groq thất bại"

def _sync_call_openrouter_free(prompt):
    if not OPENROUTER_KEY: return None, "Không có OPENROUTER_KEY"
    models = ["qwen/qwen-2.5-coder-32b-instruct:free", "meta-llama/llama-3.3-70b-instruct:free"]
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {"Authorization": f"Bearer {OPENROUTER_KEY}", "Content-Type": "application/json"}
    
    for model in models:
        try:
            payload = {"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}], "temperature": 0.1}
            res = safe_request(url, headers, payload)
            if not res: continue
            if res.status_code == 200:
                data = res.json()
                if "choices" in data: return data["choices"][0]["message"]["content"], None
            elif res.status_code in [400, 404]: continue
        except Exception as e: pass
    return None, "OpenRouter thất bại"

async def call_gemini(prompt): return await asyncio.to_thread(_sync_call_gemini, prompt)
async def call_groq(prompt): return await asyncio.to_thread(_sync_call_groq, prompt)
async def call_openrouter_free(prompt): return await asyncio.to_thread(_sync_call_openrouter_free, prompt)

@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    await message.reply("🤖 **TienDat Code Analyzer (V12 - Flash Speed)**\n📁 Gửi file .zip kèm caption.")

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

    # LỌC CỰC GẮT: Bỏ qua hoàn toàn Pods, Frameworks, Images, Plist
    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage', 'Assets.xcassets'}
    ALLOWED_EXTS = {'.swift', '.m', '.h', '.c', '.cpp', '.mm'}
    
    caption_text = message.caption or "Fix bug"
    is_specific_file = any(ext in caption_text.lower() for ext in ['.swift', '.m', '.h', '.c', '.cpp', '.mm'])

    valid_files = []
    for root, dirs, files in os.walk(orig_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for file in files:
            if file.endswith(tuple(ALLOWED_EXTS)):
                full_path = os.path.join(root, file)
                # Chỉ lấy file nhỏ hơn 50KB (tránh file code tự sinh khổng lồ)
                if os.path.getsize(full_path) < 50000:
                    if is_specific_file:
                        if file.lower() in caption_text.lower():
                            valid_files.append(full_path)
                    else:
                        valid_files.append(full_path)

    def sort_priority(filepath):
        filename = os.path.basename(filepath)
        return 0 if filename.lower() in caption_text.lower() else 1
    valid_files.sort(key=sort_priority)

    # GOM TẤT CẢ VÀO 1 CỤC LỚN (Dành cho Gemini 1M Token)
    big_code_context = ""
    for filepath in valid_files:
        rel_path = os.path.relpath(filepath, orig_dir)
        try:
            with open(filepath, 'r', errors='ignore') as f:
                big_code_context += f"\n--- FILE: {rel_path} ---\n{f.read()}\n"
        except Exception: pass

    if not big_code_context:
        await message.reply("❌ Không tìm thấy file code (.swift/.m) nào hợp lệ.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    prompt = f"Yêu cầu: {caption_text}\n\nSource code:\n{big_code_context}"
    
    # Ưu tiên Gemini (Gửi 1 cục lớn, xử lý siêu nhanh)
    status_msg = await message.reply(f"🚀 Đang phân tích {len(valid_files)} file (Tốc độ cao)...")

    ai_reply, err = await call_gemini(prompt)
    used_provider = "Gemini 3.8 Flash"
    
    # Nếu Gemini sập, mới nhảy sang Groq (nhưng sẽ bị giới hạn dung lượng)
    if not ai_reply:
        if len(big_code_context) > 25000:
            await status_msg.edit_text("⚠️ Gemini quá tải. Code quá dài để Groq xử lý. Vui lòng thử lại sau!")
            os.remove(zip_path)
            shutil.rmtree(orig_dir, ignore_errors=True)
            shutil.rmtree(fix_dir, ignore_errors=True)
            return
            
        await status_msg.edit_text("⚠️ Gemini quá tải, đang thử Groq...")
        ai_reply, err = await call_groq(prompt)
        used_provider = "Groq Llama 3"

    if not ai_reply:
        await status_msg.edit_text(f"❌ Tất cả AI đều thất bại. Vui lòng thử lại sau.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    diff_text = ""
    if "<<<FILE:" in ai_reply:
        parts = ai_reply.split("<<<FILE:")
        for part in parts[1:]:
            try:
                header, content = part.split(">>>", 1)
                file_path = header.strip()
                code = content.split("<<<END FILE>>>")[0].strip()
                
                if code.startswith("```"): code = "\n".join(code.split("\n")[1:])
                if code.endswith("```"): code = "\n".join(code.split("\n")[:-1])
                
                target_path = os.path.join(fix_dir, file_path)
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with open(target_path, 'w') as f: f.write(code + "\n")

                orig_path = os.path.join(orig_dir, file_path)
                if os.path.exists(orig_path):
                    with open(orig_path, 'r') as f1, open(target_path, 'r') as f2:
                        diff = difflib.unified_diff(f1.readlines(), f2.readlines(), fromfile=f"a/{file_path}", tofile=f"b/{file_path}")
                        diff_text += "".join(diff) + "\n"
            except Exception: pass

    if not diff_text:
        await status_msg.edit_text("⚠️ AI không trả về định dạng file hợp lệ.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    fixed_zip_name = f"TIENDAT-FIXED-{message.from_user.id}"
    shutil.make_archive(fixed_zip_name, 'zip', fix_dir)
    diff_file_name = f"TIENDAT-FIX-{message.from_user.id}.diff"
    with open(diff_file_name, 'w') as f: f.write(diff_text)

    await status_msg.edit_text(f"✅ **Đã vá xong bằng {used_provider}.**")
    await bot.send_document(message.chat.id, FSInputFile(diff_file_name), caption="📝 File thay đổi (.diff)")
    await bot.send_document(message.chat.id, FSInputFile(f"{fixed_zip_name}.zip"), caption="📦 Source code đã fix (.zip)")

    os.remove(zip_path)
    os.remove(diff_file_name)
    os.remove(f"{fixed_zip_name}.zip")
    shutil.rmtree(orig_dir, ignore_errors=True)
    shutil.rmtree(fix_dir, ignore_errors=True)

async def main():
    await bot.delete_webhook(drop_pending_updates=True)
    await dp.start_polling(bot)

if __name__ == "__main__":
    threading.Thread(target=run_flask, daemon=True).start()
    asyncio.run(main())