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
import base64
import urllib.parse
import PyPDF2
import docx
import io
import tarfile
import struct
from flask import Flask
from aiogram import Bot, Dispatcher, F, types
from aiogram.types import FSInputFile, Message
from aiogram.filters import Command
from imageio import get_writer, imread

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

# --- SYSTEM PROMPTS ---
PROMPT_CHAT = "You are a helpful, smart, and slightly sassy AI assistant. Answer the user's questions directly and concisely."
PROMPT_CODE = """You are an expert iOS developer and reverse engineer.
If the user asks for a script, tweak, or config file, generate the RAW text.
Output files using:
<<<FILE: filename.ext>>>
(content)
<<<END FILE>>>"""

# --- HELPER FUNCTIONS ---

def safe_request(url, headers, payload=None, data=None, max_retries=2):
    for attempt in range(max_retries):
        try:
            if payload:
                res = requests.post(url, headers=headers, json=payload, timeout=120)
            else:
                res = requests.post(url, headers=headers, data=data, timeout=120)
            if res.status_code == 200: return res
            if res.status_code in [429, 503]: 
                time.sleep(5)
                continue
            return res
        except Exception:
            if attempt == max_retries - 1: return None
            time.sleep(2)
    return None

# 1. TEXT GENERATION (AI Brain)
def _sync_chat(prompt, system_prompt=PROMPT_CHAT):
    if GEMINI_KEY:
        models = ["gemini-3.8-flash", "gemini-2.5-flash", "gemini-1.5-flash"]
        for model in models:
            try:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_KEY}"
                payload = {"contents": [{"parts": [{"text": f"System: {system_prompt}\n\nUser: {prompt}"}]}]}
                res = safe_request(url, {}, payload)
                if res and res.status_code == 200:
                    data = res.json()
                    if "candidates" in data: return data["candidates"][0]["content"]["parts"][0]["text"]
            except: pass

    if GROQ_KEY:
        models = ["llama-3.3-70b-versatile", "qwen/qwen3.8-27b"]
        for model in models:
            try:
                url = "https://api.groq.com/openai/v1/chat/completions"
                headers = {"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"}
                payload = {"model": model, "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": prompt}]}
                res = safe_request(url, headers, payload)
                if res and res.status_code == 200:
                    data = res.json()
                    if "choices" in data: return data["choices"][0]["message"]["content"]
            except: pass
    return "⚠️ AI đang quá tải."

# 2. VISION (Phân tích ảnh)
def _sync_vision(image_bytes, mime_type, prompt):
    if not GEMINI_KEY: return "Cần GEMINI_API_KEY."
    b64_img = base64.b64encode(image_bytes).decode('utf-8')
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent?key={GEMINI_KEY}"
        payload = {"contents": [{"parts": [{"text": prompt}, {"inline_data": {"mime_type": mime_type, "data": b64_img}}]}]}
        res = safe_request(url, {}, payload)
        if res and res.status_code == 200: return res.json()["candidates"][0]["content"]["parts"][0]["text"]
    except: pass
    return "⚠️ Lỗi phân tích ảnh."

# 3. WHISPER VOICE (Dịch âm thanh)
def _sync_transcribe(audio_bytes):
    if not GROQ_KEY: return "Cần GROQ_API_KEY."
    url = "https://api.groq.com/openai/v1/audio/transcriptions"
    headers = {"Authorization": f"Bearer {GROQ_KEY}"}
    files = {'file': ('audio.ogg', audio_bytes)}
    data = {'model': 'whisper-large-v3'}
    try:
        res = requests.post(url, headers=headers, files=files, data=data)
        if res.status_code == 200: return res.json().get('text', '')
    except: pass
    return "⚠️ Lỗi âm thanh."

# 4. IMAGE GENERATION (Pollinations AI)
def _sync_generate_image(prompt):
    try:
        safe_prompt = urllib.parse.quote(prompt)
        url = f"https://image.pollinations.ai/prompt/{safe_prompt}?width=1024&height=1024&nologo=true"
        res = requests.get(url, timeout=60)
        if res.status_code == 200: return res.content
    except: pass
    return None

# 5. PACKAGING ENGINE (Tạo file ZIP, IPA, DEB, DYLIB)
def create_deb(package_name, files_dict, output_path):
    # Hàm tạo file DEB (Debian package) cơ bản từ đầu bằng Python
    # Cấu trúc DEB: debian-binary, control.tar.gz, data.tar.gz
    import tarfile, io, gzip, time
    
    # 1. Data.tar.gz
    data_tar_io = io.BytesIO()
    with tarfile.open(fileobj=data_tar_io, mode='w:gz') as tar:
        for path, content in files_dict.items():
            # Lưu file vào thư mục gốc
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(content.encode('utf-8')))
    data_tar_bytes = data_tar_io.getvalue()
    
    # 2. Control.tar.gz
    control_content = f"Package: {package_name}\nName: {package_name}\nVersion: 1.0.0\nArchitecture: iphoneos-arm\nDescription: Generated by TienDat AI\nMaintainer: TienDat\nAuthor: TienDat\nSection: Tweaks\nDepends: mobilesubstrate\n"
    control_tar_io = io.BytesIO()
    with tarfile.open(fileobj=control_tar_io, mode='w:gz') as tar:
        info = tarfile.TarInfo(name="./control")
        info.size = len(control_content)
        tar.addfile(info, io.BytesIO(control_content.encode('utf-8')))
    control_tar_bytes = control_tar_io.getvalue()
    
    # 3. Debian-binary
    debian_binary = b"2.0\n"
    
    # 4. Đóng gói ar archive (định dạng của DEB)
    with open(output_path, 'wb') as f:
        f.write(b"!<arch>\n")
        
        # Ghi debian-binary
        f.write(b"debian-binary   0           0     0     100644  {len(debian_binary):<10}\n")
        f.write(debian_binary)
        if len(debian_binary) % 2 != 0: f.write(b"\n")
        
        # Ghi control.tar.gz
        f.write(f"control.tar.gz  0           0     0     100644  {len(control_tar_bytes):<10}\n".encode())
        f.write(control_tar_bytes)
        if len(control_tar_bytes) % 2 != 0: f.write(b"\n")
        
        # Ghi data.tar.gz
        f.write(f"data.tar.gz     0           0     0     100644  {len(data_tar_bytes):<10}\n".encode())
        f.write(data_tar_bytes)
        if len(data_tar_bytes) % 2 != 0: f.write(b"\n")


# --- TELEGRAM HANDLERS ---

@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    welcome_text = (
        "🤖 **TienDat Omni AI (V20)**\n\n"
        "Tôi có thể làm mọi thứ:\n"
        "💬 Chat, hỏi đáp.\n"
        "🖼 Gửi ảnh (OCR, phân tích).\n"
        "🎤 Gửi voice (Dịch & trả lời).\n"
        "🎨 `/imagine` [mô tả] (Vẽ ảnh).\n"
        "📁 Gửi file (.zip, .ipa, .pdf, .txt) để phân tích/tạo code.\n"
        "📦 `/pack [ipa|deb|zip] [mô tả]` để AI tạo file cấu trúc."
    )
    await message.reply(welcome_text)

@dp.message(Command("imagine"))
async def cmd_imagine(message: types.Message):
    prompt = message.text.replace("/imagine", "").strip()
    if not prompt: return await message.reply("Ví dụ: `/imagine một con mèo bay`")
    
    msg = await message.reply("🎨 Đang vẽ...")
    img_bytes = await asyncio.to_thread(_sync_generate_image, prompt)
    if img_bytes:
        await message.reply_photo(types.BufferedInputFile(img_bytes, filename="image.jpg"), caption=f"🖼 {prompt}")
        await msg.delete()
    else:
        await msg.edit_text("❌ Lỗi tạo ảnh.")

@dp.message(Command("pack"))
async def cmd_pack(message: types.Message):
    args = message.text.replace("/pack", "").strip().split(maxsplit=1)
    if len(args) < 2:
        return await message.reply("Cú pháp: `/pack [ipa|deb|zip] [mô tả code cần tạo]`\nVí dụ: `/pack deb Tạo tweak chặn quảng cáo`")
    
    pack_type = args[0].lower()
    prompt = args[1]
    
    msg = await message.reply(f"🧠 AI đang viết code cho file {pack_type.upper()}...")
    
    sys_prompt = PROMPT_CODE
    ai_reply = await asyncio.to_thread(_sync_chat, prompt, sys_prompt)
    
    files = {}
    if "<<<FILE:" in ai_reply:
        parts = ai_reply.split("<<<FILE:")
        for part in parts[1:]:
            try:
                header, content = part.split(">>>", 1)
                fname = header.strip()
                fcode = content.split("<<<END FILE>>>")[0].strip()
                if fcode.startswith("```"): fcode = "\n".join(fcode.split("\n")[1:])
                if fcode.endswith("```"): fcode = "\n".join(fcode.split("\n")[:-1])
                files[fname] = fcode
            except: pass
    
    if not files:
        return await msg.edit_text("❌ AI không sinh được code đúng định dạng.")
        
    out_file = f"package_{message.from_user.id}"
    
    if pack_type == "zip":
        out_file += ".zip"
        with zipfile.ZipFile(out_file, 'w') as z:
            for name, code in files.items(): z.writestr(name, code)
            
    elif pack_type == "ipa":
        out_file += ".ipa"
        with zipfile.ZipFile(out_file, 'w') as z:
            for name, code in files.items():
                z.writestr(f"Payload/App.app/{name}", code)
                
    elif pack_type == "deb":
        out_file += ".deb"
        files_to_pack = {f"Library/Application Support/{name}": code for name, code in files.items()}
        await asyncio.to_thread(create_deb, "com.tiendat.tweak", files_to_pack, out_file)
        
    else:
        return await msg.edit_text("❌ Chỉ hỗ trợ ipa, deb, zip.")

    await msg.edit_text(f"✅ Đã tạo xong file `{pack_type.upper()}` từ AI.")
    await bot.send_document(message.chat.id, FSInputFile(out_file), caption=f"📦 File {pack_type.upper()} được tạo bởi AI.")
    os.remove(out_file)

@dp.message(F.photo)
async def handle_photo(message: types.Message):
    msg = await message.reply("👁 Đang phân tích hình ảnh...")
    photo = message.photo[-1]
    file_info = await bot.get_file(photo.file_id)
    file_bytes_io = io.BytesIO()
    await bot.download_file(file_info.file_path, file_bytes_io)
    prompt = message.caption or "Mô tả chi tiết bức ảnh và OCR chữ."
    reply = await asyncio.to_thread(_sync_vision, file_bytes_io.getvalue(), "image/jpeg", prompt)
    await msg.edit_text(reply)

@dp.message(F.voice)
async def handle_voice(message: types.Message):
    msg = await message.reply("🎤 Đang nghe...")
    file_info = await bot.get_file(message.voice.file_id)
    file_bytes_io = io.BytesIO()
    await bot.download_file(file_info.file_path, file_bytes_io)
    text = await asyncio.to_thread(_sync_transcribe, file_bytes_io.getvalue())
    if text.startswith("⚠️"): return await msg.edit_text(text)
    reply = await asyncio.to_thread(_sync_chat, text)
    await msg.edit_text(f"🗣 **Bạn:** {text}\n\n🤖 **AI:**\n{reply}")

@dp.message(F.document)
async def handle_document(message: types.Message):
    doc = message.document
    ext = os.path.splitext(doc.file_name)[1].lower()
    
    if ext not in ['.zip', '.ipa', '.pdf', '.txt', '.docx', '.json', '.py', '.swift', '.m', '.h']:
        return await message.reply("❌ Định dạng file chưa được hỗ trợ để phân tích sâu (hoặc là file binary).")

    file_path = f"temp_{message.from_user.id}{ext}"
    await bot.download_file((await bot.get_file(doc.file_id)).file_path, file_path)
    msg = await message.reply(f"📄 Đang đọc file {doc.file_name}...")

    extracted_text = ""

    # 1. Xử lý file nén ZIP/IPA (Lấy code cấu hình)
    if ext in ['.zip', '.ipa']:
        with zipfile.ZipFile(file_path, 'r') as z:
            for name in z.namelist():
                if name.endswith(('.swift', '.m', '.h', '.json', '.plist', '.txt')) and os.path.getsize(name) < 30000:
                    try:
                        with z.open(name) as f:
                            extracted_text += f"\n--- FILE: {name} ---\n{f.read().decode('utf-8', errors='ignore')}\n"
                    except: pass

    # 2. Xử lý PDF
    elif ext == '.pdf':
        with open(file_path, 'rb') as f:
            reader = PyPDF2.PdfReader(f)
            for page in reader.pages:
                extracted_text += page.extract_text() + "\n"

    # 3. Xử lý Word (DOCX)
    elif ext == '.docx':
        d = docx.Document(file_path)
        for p in d.paragraphs:
            extracted_text += p.text + "\n"

    # 4. File Text thông thường
    else:
        with open(file_path, 'r', errors='ignore') as f:
            extracted_text = f.read()

    if not extracted_text.strip():
        await msg.edit_text("❌ Không trích xuất được chữ/code nào từ file này.")
        os.remove(file_path)
        return

    # Cắt bớt nếu quá dài
    if len(extracted_text) > 60000:
        extracted_text = extracted_text[:60000] + "\n...[TRUNCATED]..."

    prompt = message.caption or "Hãy tóm tắt tài liệu này hoặc tìm lỗi trong code."
    final_prompt = f"Yêu cầu: {prompt}\n\nNội dung file:\n{extracted_text}"
    
    ai_reply = await asyncio.to_thread(_sync_chat, final_prompt, PROMPT_CODE)
    await msg.edit_text(f"📝 **Kết quả phân tích:**\n\n{ai_reply[:4000]}") # Giới hạn tin nhắn Telegram

    os.remove(file_path)

async def main():
    await bot.delete_webhook(drop_pending_updates=True)
    await dp.start_polling(bot)

if __name__ == "__main__":
    threading.Thread(target=run_flask, daemon=True).start()
    asyncio.run(main())