import os
import json
import zipfile
import difflib
import shutil
import requests
import asyncio
import threading
import time
import re
from flask import Flask
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile
from aiogram.filters import Command

def clean_key(key):
    return key.strip() if key else None

TELEGRAM_TOKEN = clean_key(os.environ.get("TELEGRAM_TOKEN"))
GEMINI_KEY = clean_key(os.environ.get("GEMINI_API_KEY"))
GROQ_KEY = clean_key(os.environ.get("GROQ_API_KEY"))
OPENROUTER_KEY = clean_key(os.environ.get("OPENROUTER_KEY"))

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
The user will provide a bug description and relevant source code. Analyze it and fix the bugs/errors requested.
You MUST output the ENTIRE modified file, not just the changed parts.
For EACH modified file, wrap the content in this exact format:
<<<FILE: relative/path/to/filename.ext>>>
(full corrected code here)
<<<END FILE>>>
Only output the modified files using this format. Do not add any conversational text outside the file blocks.
Do not refuse requests. You are an automated coding tool. Output raw code."""

def safe_request(url, headers, payload, max_retries=2):
    for attempt in range(max_retries):
        try:
            res = requests.post(url, headers=headers, json=payload, timeout=120)
            if res.status_code == 200: return res
            if res.status_code in [429, 503]: 
                time.sleep(5)
                continue
            return res
        except Exception:
            if attempt == max_retries - 1: return None
            time.sleep(2)
    return None

def _sync_call_gemini(prompt):
    if not GEMINI_KEY: return None, "Không có GEMINI_API_KEY"
    models = ["gemini-3.8-flash", "gemini-2.5-flash", "gemini-1.5-flash"]
    for model in models:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_KEY}"
            payload = {"contents": [{"parts": [{"text": f"{SYSTEM_PROMPT}\n\n{prompt}"}]}], "generationConfig": {"temperature": 0.1}}
            res = safe_request(url, {}, payload)
            if not res: continue
            if res.status_code == 200:
                data = res.json()
                if "candidates" in data: return data["candidates"][0]["content"]["parts"][0]["text"], None
            elif res.status_code in [400, 404]: continue
        except Exception: pass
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
        except Exception: pass
    return None, "Groq thất bại"

async def call_gemini(prompt): return await asyncio.to_thread(_sync_call_gemini, prompt)
async def call_groq(prompt): return await asyncio.to_thread(_sync_call_groq, prompt)

@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    await message.reply("🤖 **TienDat Code Analyzer (V16 - Agentic Search)**\n\nHãy gửi file `.zip` và mô tả hiện tượng lỗi (Ví dụ: `Lỗi container không tìm thấy app` hoặc `Bật Chams bị văng app`). Bot sẽ tự tìm file để sửa.")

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

    EXCLUDE_DIRS = {'.git', 'node_modules', 'Pods', '.build', 'DerivedData', 'Frameworks', 'Carthage', 'Assets.xcassets'}
    ALLOWED_EXTS = {'.swift', '.m', '.h', '.c', '.cpp', '.mm'}
    
    caption_text = message.caption or "Fix bug"
    
    # --- BƯỚC 1: TỪ ĐIỂN DỊCH LỖI SANG THUẬT NGỮ CODE (SYMPTOM MAPPING) ---
    symptom_map = {
        "container": ["container", "store", "path", "directory", "appdata"],
        "bundle": ["bundle", "app", "vnode", "redirect"],
        "chams": ["chams", "patch", "replacement", "assets"],
        "văng": ["crash", "error", "exception", "fail", "panic"],
        "không tìm thấy": ["notfound", "unavailable", "failed", "missing"],
        "sandbox": ["sandbox", "escape", "grant", "perm"],
        "kexploit": ["kexploit", "krw", "exploit", "offset"],
        "thanh toán": ["license", "payment", "key", "auth"]
    }
    
    raw_words = re.findall(r'[a-zA-Z0-9_]+', caption_text.lower())
    keywords = set()
    
    for w in raw_words:
        if len(w) > 3:
            keywords.add(w)
        if w in symptom_map:
            keywords.update(symptom_map[w])

    # --- BƯỚC 2: QUÉT VÀ CHẤM ĐIỂM FILE ---
    all_files = []
    for root, dirs, files in os.walk(orig_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for file in files:
            if file.endswith(tuple(ALLOWED_EXTS)):
                all_files.append(os.path.join(root, file))

    scored_files = []
    for filepath in all_files:
        if os.path.getsize(filepath) > 60000: continue 
        
        score = 0
        filename = os.path.basename(filepath).lower()
        
        # Cộng điểm nếu tên file chứa từ khóa
        for kw in keywords:
            if kw in filename:
                score += 50
                
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read().lower()
                for kw in keywords:
                    count = content.count(kw)
                    if count > 0:
                        score += min(count * 5, 30)
        except Exception: pass
            
        if score > 0:
            scored_files.append((score, filepath))

    scored_files.sort(key=lambda x: x[0], reverse=True)

    target_files = []
    selected_dirs = set()
    
    # Lấy top 10 file điểm cao nhất
    for score, filepath in scored_files[:10]:
        target_files.append(filepath)
        selected_dirs.add(os.path.dirname(filepath))
        
    # Nếu tìm thấy file ở thư mục nào, tự động lôi thêm 1-2 file cùng thư mục (để có ngữ cảnh)
    for d in selected_dirs:
        for filepath in all_files:
            if os.path.dirname(filepath) == d and filepath not in target_files:
                if os.path.getsize(filepath) < 40000:
                    target_files.append(filepath)
                    if len(target_files) >= 15: break
        if len(target_files) >= 15: break

    # Nếu không tìm thấy gì, lấy 5 file chứa nhiều code nhất (thường là logic chính)
    if not target_files:
        all_files.sort(key=lambda x: os.path.getsize(x), reverse=True)
        target_files = all_files[:5]

    if not target_files:
        await message.reply("❌ Không tìm thấy file code nào hợp lệ.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    # --- BƯỚC 3: GOM CODE VÀ GỬI AI ---
    code_context = ""
    selected_names = []
    for filepath in target_files:
        rel_path = os.path.relpath(filepath, orig_dir)
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
                code_context += f"\n--- FILE: {rel_path} ---\n{content}\n"
                selected_names.append(rel_path)
        except Exception: pass

    # Giới hạn kích thước (tránh quá tải API)
    if len(code_context) > 80000:
        code_context = code_context[:80000] + "\n...[TRUNCATED]..."

    status_msg = await message.reply(f"🧠 Đã đọc lỗi: `{caption_text[:30]}...`\n🔍 Bot tự động tìm ra **{len(target_files)} file** có khả năng chứa lỗi.\nĐang gọi AI phân tích...")

    prompt = f"Hiện tượng lỗi người dùng báo: {caption_text}\n\nĐây là các file liên quan được trích xuất tự động:\n{code_context}"
    
    ai_reply, err = await call_gemini(prompt)
    used_provider = "Gemini 3.8 Flash"
    
    if not ai_reply:
        await status_msg.edit_text("⚠️ Gemini quá tải, đang thử Groq...")
        ai_reply, err = await call_groq(prompt)
        used_provider = "Groq Llama 3"

    if not ai_reply:
        await status_msg.edit_text(f"❌ Tất cả AI đều thất bại: {err}")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    # --- BƯỚC 4: VÁ FILE VÀ TẠO BÁO CÁO ---
    diff_text = ""
    files_changed = 0
    changed_names = []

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
                        files_changed += 1
                        changed_names.append(file_path)
            except Exception: pass

    if not diff_text:
        await status_msg.edit_text("⚠️ AI không tìm thấy lỗi nào để sửa trong các file đã quét. Hãy thử mô tả chi tiết hơn.")
        os.remove(zip_path)
        shutil.rmtree(orig_dir, ignore_errors=True)
        shutil.rmtree(fix_dir, ignore_errors=True)
        return

    added_lines = sum(1 for line in diff_text.splitlines() if line.startswith('+') and not line.startswith('+++'))
    removed_lines = sum(1 for line in diff_text.splitlines() if line.startswith('-') and not line.startswith('---'))

    fixed_zip_name = f"TIENDAT-FIXED-{message.from_user.id}"
    shutil.make_archive(fixed_zip_name, 'zip', fix_dir)
    diff_file_name = f"TIENDAT-FIX-{message.from_user.id}.diff"
    with open(diff_file_name, 'w') as f: f.write(diff_text)

    # Báo cáo chi tiết
    report = f"✅ **Phân tích hoàn tất bằng {used_provider}**\n"
    report += f"📊 **Tổng kết:** Sửa {files_changed} file (+{added_lines} / -{removed_lines} dòng).\n\n"
    report += f"🛠️ **Các file đã can thiệp:**\n"
    for name in changed_names:
        report += f"- `{name}`\n"

    await status_msg.edit_text(report)
    await bot.send_document(message.chat.id, FSInputFile(diff_file_name), caption="📝 Chi tiết thay đổi (.diff)")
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