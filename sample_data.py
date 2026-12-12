SAMPLE_CASES = {
    "-- Chọn tình huống mẫu để kiểm tra nhanh --": {
        "loai": "tin_nhan",
        "noi_dung": "",
        "mo_ta": ""
    },
    "🚨 [Tin nhắn - Nguy hiểm] Giả mạo ngân hàng thông báo khóa tài khoản & yêu cầu OTP": {
        "loai": "tin_nhan",
        "noi_dung": (
            "THONG BAO: Tai khoan ngan hang cua Quy khach tam ngung hoat dong do phat hien "
            "dang nhap bat thuong. Vui long truy cap http://xacminh-baomat-bank.xyz/otp "
            "va nhap ma OTP trong 15 phut de tranh bi khoa vinh vien."
        ),
        "mo_ta": "Kịch bản giả mạo thông báo khẩn cấp, kèm đường link tên miền lạ và dụ nhập mã OTP."
    },
    "⚠️ [Tin nhắn - Nghi ngờ] Mời chào nâng hạn mức thẻ tín dụng & hoàn tiền": {
        "loai": "tin_nhan",
        "noi_dung": (
            "Chuc mung Quy khach du dieu kien nang han muc the tin dung len 100.000.000 VND "
            "va nhan uu dai hoan tien 15%. Soan tin DK gui 8xxx hoac lien he Zalo tu van vien de ho tro."
        ),
        "mo_ta": "Kịch bản quảng bá ưu đãi tài chính bất thường, cần đối chiếu kênh chính thức của ngân hàng."
    },
    "✅ [Tin nhắn - An toàn] Thông báo biến động số dư giao dịch thông thường": {
        "loai": "tin_nhan",
        "noi_dung": (
            "Tai khoan thanh toan cua Quy khach vua phat sinh giao dich -120.000 VND "
            "tai Cua hang Tien loi. So du hien tai: 3.450.000 VND. Cam on Quy khach da su dung dich vu."
        ),
        "mo_ta": "Tin nhắn thông báo giao dịch hợp lệ, không chứa liên kết lạ hay yêu cầu cung cấp mật khẩu/OTP."
    },
    "🚨 [Đường link - Nguy hiểm] Website giả mạo trang đăng nhập ngân hàng": {
        "loai": "link",
        "noi_dung": "http://dangnhap-internetbanking-vietnam.top/verify-otp-session",
        "mo_ta": "Đường dẫn sử dụng giao thức HTTP không mã hóa, tên miền phụ dài bất thường và đuôi .top."
    },
    "⚠️ [Đường link - Nghi ngờ] Liên kết rút gọn không rõ đích đến": {
        "loai": "link",
        "noi_dung": "https://bit.ly/nhan-qua-tri-an-khach-hang-2026",
        "mo_ta": "Sử dụng dịch vụ rút gọn URL che giấu tên miền gốc, dễ bị lợi dụng chuyển hướng sang trang giả mạo."
    },
    "✅ [Đường link - An toàn] Cổng thông tin điện tử Ngân hàng Nhà nước": {
        "loai": "link",
        "noi_dung": "https://www.sbv.gov.vn",
        "mo_ta": "Tên miền chính thức thuộc cơ quan quản lý nhà nước (.gov.vn), sử dụng giao thức HTTPS."
    }
}