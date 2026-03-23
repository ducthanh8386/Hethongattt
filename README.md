# 🔐 Secure Vault — Web App

Password manager & file vault với AES-256-GCM, bcrypt, audit log.

## Cấu trúc thư mục

```
securevault/
├── app.py               # Flask backend
├── requirements.txt     # Dependencies
├── render.yaml          # Render.com config
├── instance/            # Database (tự tạo)
├── encrypted_files/     # File mã hóa (tự tạo)
└── templates/
    ├── base.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── passwords.html
    ├── files.html
    └── audit.html
```

---

## 🚀 Deploy lên Render.com (miễn phí)

### Bước 1 — Đẩy code lên GitHub
```bash
git init
git add .
git commit -m "init secure vault"
git remote add origin https://github.com/<bạn>/<repo>.git
git push -u origin main
```

### Bước 2 — Tạo service trên Render
1. Vào https://render.com → **New > Web Service**
2. Kết nối GitHub repo vừa tạo
3. Render tự đọc `render.yaml` và cấu hình
4. Nhấn **Deploy** → đợi ~2 phút

### Bước 3 — Thêm Persistent Disk (quan trọng!)
Trong dashboard Render:
- **Disks** → Add Disk
- Mount path: `/opt/render/project/src/instance`
- Size: 1 GB (miễn phí tier)

> Nếu không có disk, database sẽ mất mỗi khi redeploy!

### Bước 4 — Cài SECRET_KEY
Render đã tự sinh `SECRET_KEY` từ `render.yaml` (`generateValue: true`).
Kiểm tra trong **Environment** tab.

---

## 💻 Chạy local

```bash
pip install -r requirements.txt
python app.py
# Mở http://localhost:5000
```

---

## 🔒 Tính năng bảo mật

| Thành phần       | Chi tiết                                      |
|-----------------|-----------------------------------------------|
| Mã hóa dữ liệu  | AES-256-GCM (AEAD — xác thực toàn vẹn)       |
| Hash mật khẩu   | bcrypt rounds=12                              |
| Sinh khóa       | PBKDF2-HMAC-SHA256, 310,000 iterations        |
| Toàn vẹn file   | SHA-256 hash check trước khi giải mã          |
| Session          | Flask secure session, timeout 30 phút        |
| Audit log        | Ghi mọi hành động (Thông tư 50 compliant)    |
| Multi-user       | Mỗi user vault độc lập, key riêng            |
| Export/Import    | Re-encrypt khi import sang tài khoản khác    |

---

## ⚠️ Lưu ý production

- Đổi `SECRET_KEY` thành giá trị random mạnh (>= 32 bytes)
- Bật HTTPS (Render tự cấp SSL miễn phí)
- Backup thư mục `instance/` và `encrypted_files/` thường xuyên
- Không commit `vault.db` lên git — thêm vào `.gitignore`

## .gitignore gợi ý

```
instance/
encrypted_files/
*.db
__pycache__/
*.pyc
.env
vault_error.log
```
