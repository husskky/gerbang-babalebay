# Gerbang Kosan Babalebay

Firmware ESP32 untuk kontrol akses gerbang parkir menggunakan RFID RC522, servo, dan Firebase Realtime Database. Dashboard pengelola ada di `dashboard/index.html`.

## Firmware

1. Pasang [PlatformIO](https://platformio.org/) dan buka proyek ini.
2. Salin `include/secrets.example.h` menjadi `include/secrets.h`.
3. Isi SSID/password Wi-Fi, Firebase API key, dan URL database di `include/secrets.h`.
4. Build dan upload ke board ESP32 yang dikonfigurasi di `platformio.ini`.

`include/secrets.h` sengaja tidak dilacak Git. Jangan commit kredensial Wi-Fi atau token.

## Firebase dan dashboard

- Atur Firebase Authentication dan Realtime Database sesuai kebutuhan aplikasi.
- Terapkan aturan database dari `dashboard/database.rules.json` setelah meninjau izin aksesnya.
- Buka `dashboard/index.html` melalui hosting web dan masuk menggunakan akun pengelola Firebase Authentication.
- API key web Firebase pada dashboard adalah identifier proyek; keamanan data harus ditegakkan lewat Authentication dan Realtime Database Rules.

## Catatan keamanan

Firmware prototipe memakai `WiFiClientSecure::setInsecure()`, sehingga sertifikat TLS server tidak diverifikasi. Gunakan verifikasi sertifikat sebelum pemakaian produksi.

