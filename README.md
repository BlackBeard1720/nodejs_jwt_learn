# Học JWT với Node.js thuần

Đây là đoạn mã minh họa cách tạo và xác thực JSON Web Token (JWT) bằng Node.js thuần, không sử dụng thư viện JWT bên ngoài.

## Yêu cầu

- Node.js phiên bản 20 trở lên
- OpenSSL

Node.js 20+ là bắt buộc để có thể sử dụng tùy chọn `--env-file` khi chạy chương trình.

Kiểm tra phiên bản Node.js:

```bash
node --version
```

## Tạo JWT secret

Chạy lệnh sau để tạo một secret ngẫu nhiên:

```bash
openssl rand -base64 32
```

Tạo file `.env` tại thư mục gốc của dự án, sau đó lưu secret vừa tạo:

```env
JWT_SECRET=your_generated_secret
```

Thay `your_generated_secret` bằng kết quả nhận được từ lệnh OpenSSL.

## Chạy chương trình

Tại thư mục gốc của dự án, chạy:

```bash
node --env-file=.env index.js
```

Node.js sẽ đọc biến `JWT_SECRET` từ file `.env` và thực thi mã trong `index.js`.
