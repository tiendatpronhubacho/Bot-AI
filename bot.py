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

# --- CƠ CHẾ RETRY NẾU BỊ QUÁ TẢI (429/503) ---
def safe_request(url, headers, payload, max_retries=2):
    for attempt in range(max_retries):
        try:
            res = requests.post(url, headers=headers, json=payload, timeout=120)
            if res.status_code == 200:
                return res
            if res.status_code in [429, 503] and attempt < max_retries - 1:
                time.sleep(5) # Đợi 5s nếu bị rate limit
                continue
            return res
        except Exception as e:
            if attempt == max_retries - 1:
                raise e
            time.sleep(2)
    return None

def _sync_call_groq(prompt):
    if not GROQ_KEY: return None, "Không có GROQ_API_KEY"
    models = ["llama-3.3-70b-versatile", "qwen/qwen3.8-27b", "llama-3.1-8b-instant"]
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"}
    
    for model in models:
        try:
            payload = {
                "model": model,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
                "temperature": 0.1
            }
            res = safe_request(url, headers, payload)
            if not res: continue
            
            if res.status_code == 200:
                data = res.json()
                if "choices" in data: return data["choices"][0]["message"]["content"], None
            elif res.status_code == 413:
                return None, "File quá lớn (413 Payload Too Large)"
            elif res.status_code in [400, 404]:
                continue
            else:
                return None, f"HTTP {res.status_code}: {res.text[:100]}"
        except Exception as e:
            return None, str(e)
    return None, "Tất cả model Groq đều thất bại"

def _sync_call_gemini(prompt):
    if not GEMINI_KEY: return None, "Không có GEMINI_API_KEY"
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
            elif res.status_code in [400, 404]:
                continue
            else:
                return None, f"HTTP {res.status_code}: {res.text[:100]}"
        except Exception as e:
            return None, str(e)
    return None, "Tất cả model Gemini đều thất bại"

def _sync_call_openrouter_free(prompt):
    if not OPENROUTER_KEY: return None, "Không có OPENROUTER_KEY"
    models = [
        "qwen/qwen-2.5-coder-32b-instruct:free", 
        "meta-llama/llama-3.3-70b-instruct:free",
        "google/gemma-4-31b-it:free"
    ]
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {"Authorization": f"Bearer {OPENROUTER_KEY}", "Content-Type": "application/json"}
    
    for model in models:
        try:
            payload = {
                "model": model,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
                "temperature": 0.1
            }
            res = safe_request(url, headers, payload)
            if not res: continue
            
            if res.status_code == 200:
                data = res.json()
                if "choices" in data: return data["choices"][0]["message"]["content"], None
            elif res.status_code in [400, 404]:
                continue
            else:
                return None, f"HTTP {res.status_code}: {res.text[:100]}"
        except Exception as e:
            return None, str(e)
    return None, "Tất cả model OpenRouter đều thất bại"

async def call_groq(prompt): return await asyncio.to_thread(_sync_call_groq, prompt)
async def call_gemini(prompt): return await asyncio.to_thread(_sync_call_gemini, prompt)
async def call_openrouter_free(prompt): return await asyncio.to_thread(_sync_call_openrouter_free, prompt)

@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    keys = []
    if GROQ_KEY: keys.append("Groq")
    if GEMINI_KEY: keys.append("Gemini")
    if OPENROUTER_KEY: keys.append("OpenRouter")
    await message.reply(f"🤖 **TienDat Code Analyzer (V9 - Chunking)**\n\n🔑 API: {', '.join(keys)}\n📁 Gửi file .zip kèm caption.")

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

    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage'}
    ALLOWED_EXTS = {'.c', '.m', '.swift', '.h', '.cpp', '.hpp', '.plist'}
    
    # CHUNKING SETTINGS
    CHUNK_SIZE = 12000 # Kích thước mỗi lần gửi cho AI
    MAX_FILE_SIZE = 30000 
    
    caption_text = message.caption or "Fix bug"

    valid_files = []
    for root, dirs, files in os.walk(orig_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for file in files:
            if file.endswith(tuple(ALLOWED_EXTS)):
                full_path = os.path.join(root, file)
                if os.path.getsize(full_path) < MAX_FILE_SIZE:
                    valid_files.append(full_path)

    def sort_priority(filepath):
        filename = os.path.basename(filepath)
        if filename.lower() in caption_text.lower(): return 0
        return 1
    valid_files.sort(key=sort_priority)

    # --- TẠO CÁC CHUNKS (PHÂN MẢNH) ---
    chunks = []
    current_chunk = ""
    
    for filepath in valid_files:
        rel_path = os.path.relpath(filepath, orig_dir)
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
            
            file_block = f"\n--- FILE: {rel_path} ---\n{content}\n"
            
            if len(current_chunk) + len(file_block) > CHUNK_SIZE:
                if current_chunk:
                    chunks.append(current_chunk)
                current_chunk = file_block
            else:
                current_chunk += file_block
        except Exception:
            pass
            
    if current_chunk:
        chunks.append(current_chunk)

    if not chunks:
        await message.reply("❌ Không tìm thấy file code nào hợp lệ.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    await message.reply(f"⏳ Đang phân tích {len(chunks)} phần (chunks). Vui lòng đợi...")

    providers = []
    if GROQ_KEY: providers.append(("Groq", call_groq))
    if GEMINI_KEY: providers.append(("Gemini", call_gemini))
    if OPENROUTER_KEY: providers.append(("OpenRouter", call_openrouter_free))

    diff_text = ""
    used_provider = ""
    failed_chunks = 0

    # --- XỬ LÝ TỪNG CHUNK ---
    for i, chunk in enumerate(chunks):
        prompt = f"Yêu cầu: {caption_text}\n\nSource code phần {i+1}/{len(chunks)}:\n{chunk}"
        
        ai_reply = None
        error_logs = []
        
        for provider_name, provider_func in providers:
            reply, err = await provider_func(prompt)
            if reply:
                ai_reply = reply
                used_provider = provider_name
                break
            else:
                error_logs.append(f"{provider_name}: {err}")
        
        if not ai_reply:
            failed_chunks += 1
            continue
            
        # Xử lý kết quả từ AI
        if "<<<FILE:" in ai_reply:
            parts = ai_reply.split("<<<FILE:")
            for part in parts[1:]:
                try:
                    header, content = part.split(">>>", 1)
                    file_path = header.strip()
                    code = content.split("<<<END FILE>>>")[0].strip()
                    
                    if code.startswith("```"):
                        code = "\n".join(code.split("\n")[1:])
                    if code.endswith("```"):
                        code = "\n".join(code.split("\n")[:-1])
                    
                    target_path = os.path.join(fix_dir, file_path)
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    with open(target_path, 'w') as f:
                        f.write(code + "\n")

                    orig_path = os.path.join(orig_dir, file_path)
                    if os.path.exists(orig_path):
                        with open(orig_path, 'r') as f1, open(target_path, 'r') as f2:
                            diff = difflib.unified_diff(f1.readlines(), f2.readlines(), fromfile=f"a/{file_path}", tofile=f"b/{file_path}")
                            diff_text += "".join(diff) + "\n"
                except Exception:
                    pass
        
        # Đợi 3 giây giữa các chunk để tránh lỗi 429 Rate Limit
        if i < len(chunks) - 1:
            await asyncio.sleep(3)

    if not diff_text:
        await message.reply(f"❌ Không có file nào được fix. (Lỗi {failed_chunks}/{len(chunks)} phần)")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    fixed_zip_name = f"TIENDAT-FIXED-{message.from_user.id}"
    shutil.make_archive(fixed_zip_name, 'zip', fix_dir)
    diff_file_name = f"TIENDAT-FIX-{message.from_user.id}.diff"
    with open(diff_file_name, 'w') as f:
        f.write(diff_text)

    status_msg = f"✅ **Đã vá xong bằng {used_provider}.**"
    if failed_chunks > 0:
        status_msg += f"\n⚠️ Có {failed_chunks}/{len(chunks)} phần bị lỗi do quá tải, hãy thử lại sau."

    await message.reply(status_msg)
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