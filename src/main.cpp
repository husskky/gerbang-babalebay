/*
  KONTROL AKSES GERBANG PARKIR - KOSAN BABALEBAY (KELOMPOK 5)
  Tahap 3.3: program, integrasi IoT, dan penanganan kesalahan

  Alur: RC522 -> ESP32 (cek UID di cache lokal) -> servo/LED/buzzer
        -> log ke antrean (LittleFS) -> kirim ke Firebase RTDB via HTTPS REST
  Local-first: keputusan buka/tolak TIDAK menunggu internet.
*/
#include <Arduino.h>
#include <SPI.h>
#include <MFRC522.h>
#include <ESP32Servo.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <LittleFS.h>
#include <Preferences.h>
#include <vector>
#include <time.h>
#include "esp_system.h"
#include "secrets.h"

// ---------- PIN ----------
#define SS_PIN     5
#define RST_PIN    22
#define SCK_PIN    18
#define MISO_PIN   19
#define MOSI_PIN   23
#define SERVO_PIN  13
#define LED_HIJAU  25
#define LED_MERAH  26
#define BUZZER_PIN 27

// ---------- KONFIGURASI ----------
const bool BUZZER_AKTIF_HIGH = true;
const int  SERVO_TUTUP = 0;
const int  SERVO_BUKA  = 90;
const unsigned long DURASI_BUKA_MS    = 5000;
const unsigned long COOLDOWN_MS       = 1500;   // cegah baca ganda
const unsigned long SYNC_INTERVAL_MS  = 30000;  // sinkron daftar kartu
const unsigned long HEARTBEAT_MS      = 30000;  // status "online" dashboard
const unsigned long WIFI_RETRY_MS     = 10000;
const size_t        QUEUE_MAX_BYTES   = 40000;  // batas antrean log offline
const char*         ID_PERANGKAT      = "gate1";

// ---------- OBJEK & STATE ----------
MFRC522 rfid(SS_PIN, RST_PIN);
Servo palang;
Preferences prefs;
JsonDocument users;            // cache: { "UID": {nama,kamar,plat,aktif} }
String idToken, refreshToken;
unsigned long tokenExp = 0;
bool netOk = true;             // false jika request terakhir gagal
bool wifiSebelumnya = false;
bool perluSinkron = true, perluHeartbeat = true;
unsigned long lastSync = 0, lastHb = 0, lastWifiTry = 0, lastScan = 0;
String lastUid = "";

// ---------- UTILITAS ----------
void buzzerSet(bool on) { digitalWrite(BUZZER_PIN, (on == BUZZER_AKTIF_HIGH) ? HIGH : LOW); }

void bip(int n, int ms) {
  for (int i = 0; i < n; i++) {
    buzzerSet(true); delay(ms); buzzerSet(false);
    if (i < n - 1) delay(150);
  }
}

String uidToString() {
  String s = "";
  for (byte i = 0; i < rfid.uid.size; i++) {
    if (rfid.uid.uidByte[i] < 0x10) s += "0";
    s += String(rfid.uid.uidByte[i], HEX);
  }
  s.toUpperCase();
  return s;
}

bool waktuValid() { return time(nullptr) > 1700000000; }

String waktuStr() {
  if (!waktuValid()) return "waktu belum sinkron";
  time_t t = time(nullptr);
  struct tm tmw;
  localtime_r(&t, &tmw);
  char b[24];
  strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%S", &tmw);
  return String(b);
}

const char* alasanReset() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON:  return "Power ON";
    case ESP_RST_SW:       return "Software reset";
    case ESP_RST_PANIC:    return "PANIC";
    case ESP_RST_BROWNOUT: return "BROWNOUT";
    case ESP_RST_WDT: case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: return "Watchdog";
    default: return "Lainnya";
  }
}

// ---------- HTTPS & FIREBASE ----------
int httpsRequest(const char* method, const String& url, const String& body, String& resp,
                 const char* ctype = "application/json") {
  if (WiFi.status() != WL_CONNECTED) { netOk = false; return -1; }
  WiFiClientSecure client;
  client.setInsecure();  // prototipe: sertifikat tidak diverifikasi (dicatat sebagai keterbatasan)
  HTTPClient http;
  http.setConnectTimeout(4000);
  http.setTimeout(4000);
  if (!http.begin(client, url)) { netOk = false; return -2; }
  http.addHeader("Content-Type", ctype);
  int code = http.sendRequest(method, body);
  if (code > 0) resp = http.getString();
  http.end();
  netOk = (code > 0);
  return code;
}

bool ensureToken() {
  if (idToken.length() && millis() < tokenExp) return true;
  String resp;
  JsonDocument d;
  // 1) coba refresh token yang tersimpan
  if (refreshToken.length()) {
    String url = String("https://securetoken.googleapis.com/v1/token?key=") + API_KEY;
    String body = "grant_type=refresh_token&refresh_token=" + refreshToken;
    int code = httpsRequest("POST", url, body, resp, "application/x-www-form-urlencoded");
    if (code == 200 && !deserializeJson(d, resp)) {
      idToken = d["id_token"].as<String>();
      refreshToken = d["refresh_token"].as<String>();
      tokenExp = millis() + (atol(d["expires_in"] | "3600") - 120) * 1000UL;
      prefs.putString("rt", refreshToken);
      Serial.println(F("[AUTH] token diperbarui"));
      return true;
    }
    if (code <= 0) return false;  // masalah jaringan, jangan buat akun baru
  }
  // 2) daftar akun anonim baru (hanya jika belum punya refresh token)
  String url = String("https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=") + API_KEY;
  int code = httpsRequest("POST", url, "{\"returnSecureToken\":true}", resp);
  if (code == 200 && !deserializeJson(d, resp)) {
    idToken = d["idToken"].as<String>();
    refreshToken = d["refreshToken"].as<String>();
    tokenExp = millis() + (atol(d["expiresIn"] | "3600") - 120) * 1000UL;
    prefs.putString("rt", refreshToken);
    Serial.println(F("[AUTH] login anonim berhasil"));
    return true;
  }
  Serial.printf("[AUTH] gagal (HTTP %d)\n", code);
  Serial.println(resp);  // isi pesan error dari Firebase (untuk diagnosis)
  return false;
}

int dbRequest(const char* method, const String& path, const String& body, String& resp) {
  if (!ensureToken()) return -3;
  String url = String(DB_URL) + path + ".json?auth=" + idToken;
  int code = httpsRequest(method, url, body, resp);
  if (code == 401) idToken = "";  // token ditolak, minta ulang di request berikutnya
  return code;
}

// ---------- CACHE DAFTAR KARTU ----------
void loadUsersCache() {
  users.clear();
  if (!LittleFS.exists("/users.json")) { Serial.println(F("[CACHE] belum ada cache")); return; }
  File f = LittleFS.open("/users.json", "r");
  DeserializationError e = deserializeJson(users, f);
  f.close();
  if (e) users.clear();
  Serial.printf("[CACHE] %d kartu dimuat dari flash\n", (int)users.size());
}

bool syncUsers() {
  String resp;
  int code = dbRequest("GET", "/users", "", resp);
  if (code != 200) { Serial.printf("[SYNC] gagal (HTTP %d), pakai cache lokal\n", code); return false; }
  if (resp == "null") resp = "{}";
  JsonDocument tmp;
  if (deserializeJson(tmp, resp)) { Serial.println(F("[SYNC] JSON tidak valid")); return false; }
  users = tmp;
  File f = LittleFS.open("/users.json", "w");
  serializeJson(users, f);
  f.close();
  Serial.printf("[SYNC] OK, %d kartu disimpan ke cache\n", (int)users.size());
  return true;
}

// ---------- ANTREAN LOG ----------
void enqueueLog(const String& line) {
  File f = LittleFS.open("/queue.jsonl", "a");
  if (!f) return;
  if (f.size() > QUEUE_MAX_BYTES) { Serial.println(F("[QUEUE] penuh, log dibuang")); f.close(); return; }
  f.println(line);
  f.close();
}

void flushQueue(int maxItems) {
  if (!LittleFS.exists("/queue.jsonl") || WiFi.status() != WL_CONNECTED) return;
  std::vector<String> lines;
  File f = LittleFS.open("/queue.jsonl", "r");
  while (f.available()) {
    String l = f.readStringUntil('\n');
    l.trim();
    if (l.length()) lines.push_back(l);
  }
  f.close();
  int sent = 0;
  size_t i = 0;
  for (; i < lines.size() && sent < maxItems; i++) {
    String resp;
    int code = dbRequest("POST", "/access_logs", lines[i], resp);
    Serial.printf("[LOG] POST /access_logs -> HTTP %d\n", code);
    if (code == 200) sent++; else break;
  }
  if (i >= lines.size()) LittleFS.open("/queue.jsonl", "w").close();  // kosongkan antrean
  else {
    File w = LittleFS.open("/queue.jsonl", "w");
    for (size_t k = i; k < lines.size(); k++) w.println(lines[k]);
    w.close();
  }
  Serial.printf("[QUEUE] terkirim %d, tersisa %u\n", sent, (unsigned)(lines.size() - i));
}

int jumlahAntrean() {
  if (!LittleFS.exists("/queue.jsonl")) return 0;
  File f = LittleFS.open("/queue.jsonl", "r");
  int n = 0;
  while (f.available()) { if (f.readStringUntil('\n').length() > 1) n++; }
  f.close();
  return n;
}

void kirimHeartbeat() {
  JsonDocument d;
  d["last_seen"][".sv"] = "timestamp";
  d["ip"] = WiFi.localIP().toString();
  d["rssi"] = WiFi.RSSI();
  d["uptime_s"] = (uint32_t)(millis() / 1000);
  d["antrean"] = jumlahAntrean();
  d["reset"] = alasanReset();
  String body, resp;
  serializeJson(d, body);
  int code = dbRequest("PATCH", String("/devices/") + ID_PERANGKAT, body, resp);
  Serial.printf("[HB] heartbeat -> HTTP %d\n", code);
}

// ---------- KEPUTUSAN AKSES ----------
struct Hasil { bool valid; String nama, kamar, ket; };

Hasil cekUid(const String& uid) {
  Hasil h;
  JsonObject o = users[uid].as<JsonObject>();
  if (o.isNull()) {
    h.valid = false; h.nama = "Tidak Dikenal"; h.kamar = "-"; h.ket = "Kartu Tidak Terdaftar";
    return h;
  }
  h.nama = String((const char*)(o["nama"] | "-"));
  h.kamar = String((const char*)(o["kamar"] | "-"));
  if (o["aktif"] | false) { h.valid = true;  h.ket = "Penghuni Terdaftar"; }
  else                    { h.valid = false; h.ket = "Kartu Dinonaktifkan"; }
  return h;
}

String buatLog(const String& uid, const Hasil& h) {
  JsonDocument d;
  d["uid"] = uid;
  d["nama"] = h.nama;
  d["kamar"] = h.kamar;
  d["status"] = h.valid ? "DITERIMA" : "DITOLAK";
  d["keterangan"] = h.ket;
  d["waktu"] = waktuStr();
  d["ts"] = waktuValid() ? (uint32_t)time(nullptr) : 0;
  d["jaringan"] = (WiFi.status() == WL_CONNECTED && netOk) ? "online" : "offline";
  String s;
  serializeJson(d, s);
  return s;
}

void tanganiKartu(const String& uid) {
  unsigned long t0 = millis();
  Hasil h = cekUid(uid);
  Serial.printf("[RFID] UID=%s | %s | kamar %s | %s\n", uid.c_str(), h.nama.c_str(), h.kamar.c_str(),
                h.valid ? "DITERIMA" : "DITOLAK");
  String logJson = buatLog(uid, h);

  if (h.valid) {
    palang.write(SERVO_BUKA);
    digitalWrite(LED_HIJAU, HIGH);
    Serial.printf("[RESPON] servo mulai buka %lu ms setelah kartu terbaca\n", millis() - t0);
    bip(1, 300);
    unsigned long mulai = millis();
    while (millis() - mulai < DURASI_BUKA_MS) delay(10);
    palang.write(SERVO_TUTUP);
    delay(400);
    digitalWrite(LED_HIJAU, LOW);
  } else {
    digitalWrite(LED_MERAH, HIGH);
    bip(3, 400);
    delay(200);
    digitalWrite(LED_MERAH, LOW);
  }

  // Log disimpan dulu ke antrean (aman jika offline), lalu dikirim jika jaringan ada.
  enqueueLog(logJson);
  if (netOk) flushQueue(5);
  else Serial.printf("[QUEUE] offline, %d log menunggu dikirim\n", jumlahAntrean());
}

// ---------- SETUP & LOOP ----------
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println(F("\n\nGERBANG KOSAN BABALEBAY - TAHAP 3.3"));
  Serial.printf("Alasan boot: %s\n", alasanReset());

  pinMode(LED_HIJAU, OUTPUT);
  pinMode(LED_MERAH, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(LED_HIJAU, LOW);
  digitalWrite(LED_MERAH, LOW);
  buzzerSet(false);

  ESP32PWM::allocateTimer(0);
  palang.setPeriodHertz(50);
  palang.attach(SERVO_PIN, 500, 2400);
  palang.write(SERVO_TUTUP);

  SPI.begin(SCK_PIN, MISO_PIN, MOSI_PIN, SS_PIN);
  rfid.PCD_Init();
  byte v = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  Serial.printf("RC522 versi chip: 0x%02X %s\n", v, (v == 0x00 || v == 0xFF) ? "(TIDAK TERDETEKSI!)" : "");

  if (!LittleFS.begin(true)) Serial.println(F("[FS] LittleFS gagal"));
  LittleFS.open("/queue.jsonl", "a", true).close();  // buat file kosong jika belum ada
  LittleFS.open("/users.json", "a", true).close();
  prefs.begin("gerbang", false);
  refreshToken = prefs.getString("rt", "");
  loadUsersCache();

  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  configTime(7 * 3600, 0, "pool.ntp.org", "time.google.com");  // WIB (UTC+7)
  Serial.print(F("[WIFI] menyambung"));
  for (int i = 0; i < 20 && WiFi.status() != WL_CONNECTED; i++) { delay(500); Serial.print('.'); }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) Serial.println(F("[WIFI] belum tersambung, mode offline (cache lokal)"));

  Serial.println(F("Siap. Perintah serial: u = daftar cache, q = jumlah antrean, s = sinkron sekarang"));
}

void loop() {
  unsigned long now = millis();

  // --- Wi-Fi: pantau dan sambung ulang ---
  bool wifiOn = (WiFi.status() == WL_CONNECTED);
  if (wifiOn && !wifiSebelumnya) {
    Serial.printf("[WIFI] tersambung, IP %s, RSSI %d dBm\n", WiFi.localIP().toString().c_str(), WiFi.RSSI());
    perluSinkron = true;
    perluHeartbeat = true;
    netOk = true;
  }
  if (!wifiOn && wifiSebelumnya) Serial.println(F("[WIFI] TERPUTUS - gerbang tetap berjalan dari cache lokal"));
  wifiSebelumnya = wifiOn;
  if (!wifiOn && now - lastWifiTry > WIFI_RETRY_MS) {
    lastWifiTry = now;
    Serial.println(F("[WIFI] mencoba menyambung ulang..."));
    WiFi.disconnect();
    WiFi.begin(WIFI_SSID, WIFI_PASS);
  }

  // --- Tugas jaringan berkala ---
  if (wifiOn) {
    if (perluSinkron || now - lastSync > SYNC_INTERVAL_MS) {
      perluSinkron = false; lastSync = now;
      syncUsers();
      flushQueue(10);
    }
    if (perluHeartbeat || now - lastHb > HEARTBEAT_MS) {
      perluHeartbeat = false; lastHb = now;
      kirimHeartbeat();
    }
  }

  // --- Baca kartu ---
  if (rfid.PICC_IsNewCardPresent() && rfid.PICC_ReadCardSerial()) {
    String uid = uidToString();
    rfid.PICC_HaltA();
    rfid.PCD_StopCrypto1();
    if (uid != lastUid || millis() - lastScan > COOLDOWN_MS) {
      tanganiKartu(uid);
      lastUid = uid;
      lastScan = millis();
    }
  }

  // --- Perintah serial (untuk pengujian/bukti) ---
  if (Serial.available()) {
    char c = Serial.read();
    if (c == 'u') {
      Serial.printf("[CACHE] %d kartu:\n", (int)users.size());
      for (JsonPair kv : users.as<JsonObject>())
        Serial.printf("  %s | %s | aktif=%d\n", kv.key().c_str(),
                      (const char*)(kv.value()["nama"] | "-"), (int)(kv.value()["aktif"] | false));
    } else if (c == 'q') {
      Serial.printf("[QUEUE] %d log menunggu\n", jumlahAntrean());
    } else if (c == 's') {
      perluSinkron = true;
    }
  }
  delay(20);
}
