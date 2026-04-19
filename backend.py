from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from auth import AuthSystem
from file_manager import FileManager
from security import SecurityScanner
import os
import shutil

app = FastAPI()

# Data stores
auth = AuthSystem()
fm = FileManager()

# Static files
os.makedirs("static", exist_ok=True)
os.makedirs("uploads_temp", exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")

# Serve index.html directly
@app.get("/", response_class=HTMLResponse)
async def get_index():
    with open("static/index.html", "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())

@app.post("/register")
async def register(username: str = Form(...), password: str = Form(...)):
    if not SecurityScanner.validate_input(username, "Username")[0]:
        return JSONResponse({"success": False, "message": "Username too long."})
    success, msg = auth.register(username, password)
    return {"success": success, "message": msg}

@app.post("/login")
async def login(username: str = Form(...), password: str = Form(...)):
    success, result = auth.login(username, password)
    if success:
        return {"success": True, "two_fa_required": result['two_fa_enabled'], "username": username}
    return {"success": False, "message": result}

@app.post("/verify-2fa")
async def verify_2fa(username: str = Form(...), code: str = Form(...), password: str = Form("")):
    import sqlite3
    import pyotp
    with sqlite3.connect(auth.db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT two_fa_secret FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        if row and row[0]:
            totp = pyotp.TOTP(row[0])
            if totp.verify(code):
                return {"success": True, "username": username}
    return {"success": False, "message": "Invalid 2FA code."}

@app.post("/enable-2fa")
async def enable_2fa(username: str = Form(...)):
    secret, uri = auth.enable_2fa(username)
    return {"success": True, "secret": secret, "uri": uri}

@app.get("/files/{username}")
async def list_files(username: str):
    files = fm.list_files(username)
    file_list = []
    for f in files:
        file_list.append({
            "id": f[0], "filename": f[1], "owner": f[2],
            "size": f[3], "created_at": f[4], "permission": f[5]
        })
    return file_list

@app.post("/upload")
async def upload_file(username: str = Form(...), file: UploadFile = File(...)):
    temp_path = os.path.join("uploads_temp", file.filename)
    with open(temp_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    safe, msg = SecurityScanner.scan_file(temp_path)
    if safe:
        fm.upload_file(temp_path, username)
        os.remove(temp_path)
        return {"success": True, "message": "File uploaded securely."}
    else:
        os.remove(temp_path)
        return {"success": False, "message": msg}

@app.get("/download/{file_id}/{username}")
async def download_file(file_id: int, username: str):
    temp_download_dir = "downloads_temp"
    os.makedirs(temp_download_dir, exist_ok=True)
    success, msg = fm.download_file(file_id, username, temp_download_dir)
    if success:
        filename = msg.split(" to ")[-1].split("/")[-1].split("\\")[-1]
        file_path = os.path.join(temp_download_dir, filename)
        return FileResponse(file_path, filename=filename)
    else:
        raise HTTPException(status_code=403, detail=msg)

@app.get("/read/{file_id}/{username}")
async def read_file(file_id: int, username: str):
    """Decrypt and return file contents for in-browser viewing."""
    temp_read_dir = "reads_temp"
    os.makedirs(temp_read_dir, exist_ok=True)
    success, msg = fm.download_file(file_id, username, temp_read_dir)
    if success:
        filename = msg.split(" to ")[-1].split("/")[-1].split("\\")[-1]
        file_path = os.path.join(temp_read_dir, filename)
        
        ext = os.path.splitext(filename)[1].lower()
        text_extensions = {
            '.txt', '.py', '.js', '.html', '.css', '.json', '.md', '.csv',
            '.xml', '.yaml', '.yml', '.ini', '.cfg', '.conf', '.log', '.sh',
            '.bat', '.c', '.cpp', '.h', '.java', '.rb', '.go', '.rs', '.toml',
            '.env', '.sql', '.r', '.m', '.swift', '.kt', '.ts', '.jsx', '.tsx',
            '.vue', '.php', '.pl', '.lua'
        }
        preview_extensions = {
            '.pdf', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.svg', '.webp'
        }
        
        if ext in preview_extensions:
            # Viewable file — return a preview URL
            size = os.path.getsize(file_path)
            return {
                "success": True,
                "filename": filename,
                "content": None,
                "binary": True,
                "previewable": True,
                "preview_url": f"/preview/{file_id}/{username}",
                "is_image": ext in {'.png', '.jpg', '.jpeg', '.gif', '.bmp', '.svg', '.webp'},
                "size": f"{size / 1024:.1f} KB"
            }
        elif ext not in text_extensions:
            # Non-viewable binary file
            size = os.path.getsize(file_path)
            os.remove(file_path)
            return {
                "success": True,
                "filename": filename,
                "content": None,
                "binary": True,
                "previewable": False,
                "size": f"{size / 1024:.1f} KB"
            }
        
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            os.remove(file_path)
            return {"success": True, "filename": filename, "content": content, "binary": False}
        except Exception as e:
            return {"success": False, "message": f"Cannot read file: {str(e)}"}
    else:
        return {"success": False, "message": msg}

@app.get("/preview/{file_id}/{username}")
async def preview_file(file_id: int, username: str):
    """Serve a decrypted file directly for in-browser preview (PDF/images)."""
    temp_preview_dir = "preview_temp"
    os.makedirs(temp_preview_dir, exist_ok=True)
    success, msg = fm.download_file(file_id, username, temp_preview_dir)
    if success:
        filename = msg.split(" to ")[-1].split("/")[-1].split("\\")[-1]
        file_path = os.path.join(temp_preview_dir, filename)
        return FileResponse(file_path, filename=filename)
    else:
        raise HTTPException(status_code=403, detail=msg)

@app.get("/metadata/{file_id}/{username}")
async def get_metadata(file_id: int, username: str):
    """Return detailed metadata for a file."""
    import sqlite3
    with sqlite3.connect(fm.db_path) as conn:
        cursor = conn.cursor()
        # Check permission first
        cursor.execute("""
            SELECT f.id, f.filename, f.owner_username, f.encrypted_filename, f.size, f.created_at
            FROM files f
            JOIN permissions p ON f.id = p.file_id
            WHERE f.id = ? AND (p.username = ? OR f.owner_username = ?)
        """, (file_id, username, username))
        row = cursor.fetchone()
        if not row:
            return {"success": False, "message": "Access denied or file not found."}
        
        # Get all permissions for this file
        cursor.execute("SELECT username, permission_type FROM permissions WHERE file_id = ?", (file_id,))
        perms = cursor.fetchall()
        
        return {
            "success": True,
            "metadata": {
                "id": row[0],
                "filename": row[1],
                "owner": row[2],
                "encrypted_name": row[3],
                "size_bytes": row[4],
                "size_readable": f"{row[4] / 1024:.1f} KB" if row[4] else "0 KB",
                "created_at": row[5],
                "encryption": "AES (Fernet)",
                "permissions": [{"user": p[0], "type": p[1]} for p in perms]
            }
        }

@app.post("/share")
async def share_file(file_id: int = Form(...), owner: str = Form(...), target: str = Form(...), permission: str = Form("read")):
    success, msg = fm.share_file(file_id, owner, target, permission)
    return {"success": success, "message": msg}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
