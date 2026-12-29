<?php
// =====================================================================
// koneksi.php  --  Pengaturan + koneksi database
// File ini di-include oleh index.php. Hasilnya: variabel $db siap dipakai,
// ditambah beberapa PENGATURAN KEAMANAN (di bagian tengah).
// =====================================================================

// ---------------- Pengaturan database ----------------
$file_env = __DIR__ . '/../.env';
$env     = is_file($file_env) ? parse_ini_file($file_env, false, INI_SCANNER_RAW) : [];
$host    = getenv('DB_HOST') ?: 'localhost';
$user    = getenv('DB_USER') ?: ($env['DB_USER_LOKAL'] ?? 'root');   // Laragon: root tanpa password
$pass    = getenv('DB_PASS') ?: ($env['DB_PASS_LOKAL'] ?? '');
$nama_db = 'db_crm_pelanggan';

// ---------------- Pengaturan keamanan ----------------

// Kunci rahasia untuk "menandatangani" token JWT.
// Siapa pun yang tahu kunci ini bisa membuat token palsu, jadi:
//   - pilih teks panjang dan acak,
//   - di aplikasi sungguhan simpan di environment variable, jangan di kode.
$jwt_secret = getenv('JWT_SECRET') ?: ($env['JWT_SECRET'] ?? '');
if ($jwt_secret === '') {
    http_response_code(500);
    echo json_encode(['status' => 'error', 'pesan' => 'JWT_SECRET belum diatur di .env']);
    exit;
}

// Token berlaku berapa detik? 3600 = 1 jam.
$jwt_berlaku = 3600;

// RATE LIMITING (pembatasan jumlah request):
$batas_login = 5;     // maksimal 5x salah login per username per menit
$batas_umum  = 120;   // maksimal 120 request per IP per menit

try {
    $db = new PDO("mysql:host=$host;dbname=$nama_db;charset=utf8mb4", $user, $pass);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['status' => 'error', 'pesan' => 'Tidak bisa terhubung ke database']);
    exit;
}
