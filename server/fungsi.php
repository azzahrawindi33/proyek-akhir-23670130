<?php
// =====================================================================
// fungsi.php  --  Fungsi bantu: log, kirim jawaban, keamanan
// =====================================================================

// Nama pengguna yang sedang mengakses. Diisi saat login / token diperiksa,
// lalu ikut dicatat di log supaya kita tahu "siapa melakukan apa".
$username_log = null;

// ---------------------------------------------------------------------
// catat_log() : menyimpan satu baris ke tabel log_api (LOGGING DI DATABASE)
// ---------------------------------------------------------------------
function catat_log($status, $pesan = '')
{
    global $db, $username_log;

    $waktu  = date('Y-m-d H:i:s');
    $method = $_SERVER['REQUEST_METHOD'];
    $path   = $_SERVER['REQUEST_URI'];
    $ip     = $_SERVER['REMOTE_ADDR'];

    $sql  = "INSERT INTO log_api (waktu, method, path, status, ip, username, pesan, durasi_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    $stmt = $db->prepare($sql);
    $stmt->execute([$waktu, $method, $path, $status, $ip, $username_log, $pesan,
        (int)round((microtime(true) - $_SERVER['REQUEST_TIME_FLOAT']) * 1000)]);
}

// ---------------------------------------------------------------------
// kirim() : mengirim jawaban JSON, mencatat log, lalu berhenti
// ---------------------------------------------------------------------
function kirim($data, $status = 200)
{
    $pesan = isset($data['pesan']) ? $data['pesan'] : 'OK';
    catat_log($status, $pesan);

    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data, JSON_PRETTY_PRINT);
    exit;
}

// ---------------------------------------------------------------------
// ambil_token() : membaca token dari header
//     Authorization: Bearer eyJhbGciOi...
// Mengembalikan teks token, atau null jika header tidak ada / bentuknya salah.
// ---------------------------------------------------------------------
function ambil_token()
{
    $header = '';
    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $header = $_SERVER['HTTP_AUTHORIZATION'];
    } elseif (isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        $header = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];     // dipakai pada beberapa konfigurasi Apache
    }

    // Bentuk yang benar: "Bearer <token>"
    if (preg_match('/^Bearer\s+(\S+)$/', $header, $cocok)) {
        return $cocok[1];
    }
    return null;
}

// ---------------------------------------------------------------------
// wajib_login() : AUTENTIKASI -> "Siapa kamu?"
//   Memeriksa token. Jika tidak sah -> 401 dan berhenti.
//   Jika sah, mengembalikan data pengguna dari token.
// ---------------------------------------------------------------------
function wajib_login()
{
    global $jwt_secret, $username_log;

    $token   = ambil_token();
    $payload = $token ? cek_token($token, $jwt_secret) : null;

    if (!$payload) {
        header('WWW-Authenticate: Bearer');   // petunjuk standar: "pakai token Bearer"
        kirim(['status' => 'error', 'pesan' => 'Token tidak ada, tidak valid, atau sudah kedaluwarsa'], 401);
    }

    $username_log = $payload['username'];     // supaya tercatat di log
    return $payload;
}

// ---------------------------------------------------------------------
// wajib_admin() : OTORISASI -> "Bolehkah kamu melakukan ini?"
//   Pengguna sudah dikenali (login), tetapi rolenya harus 'admin'.
//   Jika bukan -> 403 Forbidden.
// ---------------------------------------------------------------------
function wajib_admin($pengguna)
{
    if ($pengguna['role'] != 'admin') {
        kirim(['status' => 'error', 'pesan' => 'Akses ditolak: hanya admin yang boleh'], 403);
    }
}

// Admin atau sales boleh menambah dan mengubah data pelanggan
function wajib_staf($pengguna)
{
    if (!in_array($pengguna['role'], ['admin', 'sales'], true)) {
        kirim(['status' => 'error', 'pesan' => 'Akses ditolak: hanya admin atau sales'], 403);
    }
}

// ---------------------------------------------------------------------
// ambil_api_luar() : memanggil API pihak ketiga dari SERVER (cURL)
//   Timeout 5 detik, hasil disimpan di cache, panggilan dicatat di log.
//   Mengembalikan [data, sumber_data]; data null jika gagal tanpa cache.
// ---------------------------------------------------------------------
function ambil_api_luar($url, $umur_cache = 86400)
{
    global $db, $username_log;

    $file  = sys_get_temp_dir() . '/crm_' . md5($url) . '.json';
    $cache = is_file($file) ? json_decode(file_get_contents($file), true) : null;
    if ($cache !== null && time() - filemtime($file) < $umur_cache) {
        return [$cache, 'cache'];
    }

    // Nominatim membatasi 1 permintaan per detik
    if (strpos($url, 'nominatim') !== false) sleep(1);

    $mulai = microtime(true);
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT        => 5,
        CURLOPT_USERAGENT      => 'CRM-Pelanggan-23670130/1.0 (tugas kuliah)',
    ]);
    $isi    = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $data   = ($isi !== false && $status == 200) ? json_decode($isi, true) : null;

    $db->prepare("INSERT INTO log_api (waktu, method, path, status, ip, username, pesan, durasi_ms)
                  VALUES (?, 'API', ?, ?, ?, ?, ?, ?)")
       ->execute([date('Y-m-d H:i:s'), $url, $status, $_SERVER['REMOTE_ADDR'], $username_log,
                  $data === null ? 'API luar gagal' : 'API luar berhasil', (int)round((microtime(true) - $mulai) * 1000)]);

    if ($data !== null) {
        file_put_contents($file, json_encode($data));
        return [$data, 'langsung'];
    }
    return [$cache, 'cache cadangan'];                    // bisa null
}

// ---------------------------------------------------------------------
// batasi_request() : RATE LIMITING umum per IP
//   Menghitung jumlah request dari IP ini dalam 1 menit terakhir (dari tabel log_api).
//   Jika sudah terlalu banyak -> 429 Too Many Requests.
// ---------------------------------------------------------------------
function batasi_request()
{
    global $db, $batas_umum;

    $semenit_lalu = date('Y-m-d H:i:s', time() - 60);
    $stmt = $db->prepare("SELECT COUNT(*) FROM log_api WHERE ip = ? AND waktu >= ? AND method <> 'API'");
    $stmt->execute([$_SERVER['REMOTE_ADDR'], $semenit_lalu]);
    $jumlah = $stmt->fetchColumn();

    if ($jumlah >= $batas_umum) {
        header('Retry-After: 60');            // beri tahu client: coba lagi 60 detik lagi
        kirim(['status' => 'error', 'pesan' => 'Terlalu banyak request. Coba lagi 1 menit lagi'], 429);
    }
}
