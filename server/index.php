<?php
// =====================================================================
// index.php  --  API Pelanggan + Autentikasi JWT (UTS)
//
// Semua alamat masuk ke file ini berkat .htaccess. Alurnya:
//   1. Baca alamat (URL) dan jenis request (GET/POST/PUT/DELETE)
//   2. Tentukan mau ke mana (routing)
//   3. Jalankan query database
//   4. Kirim jawaban JSON  (+ catat ke tabel log_api)
//
// Daftar endpoint:
//   POST   /login      -> login, mendapat token JWT          (publik)
//   GET    /me         -> lihat data akun yang sedang login  (perlu token)
//   GET    /pelanggan  -> ambil semua pelanggan              (perlu token)
//   GET    /pelanggan/3 -> ambil pelanggan dengan id 3       (perlu token)
//   POST   /pelanggan  -> tambah pelanggan baru                (token + role admin)
//   PUT    /pelanggan/3 -> ubah data pelanggan id 3          (token + role admin)
//   DELETE /pelanggan/3 -> hapus pelanggan id 3              (token + role admin)
//   GET    /log        -> lihat 20 catatan log terakhir      (token + role admin)
//
// =====================================================================

require 'koneksi.php';   // menghasilkan variabel $db (koneksi database) + pengaturan keamanan
require 'jwt.php';       // fungsi buat_token() dan cek_token()
require 'fungsi.php';    // fungsi kirim(), catat_log(), wajib_login(), wajib_admin(), ...

// ---------------------------------------------------------------------
// Izin untuk client web (browser) yang alamatnya berbeda dari server ini.
// Tanpa ini browser akan memblokir permintaan (aturan CORS).
// ---------------------------------------------------------------------
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');   // izinkan header Authorization
header('Access-Control-Expose-Headers: Retry-After');                  // supaya browser boleh membaca Retry-After (429)

// Browser kadang bertanya dulu "boleh tidak?" dengan method OPTIONS. Jawab saja "boleh".
if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ---------------------------------------------------------------------
// LANGKAH 1: membaca alamat
// Contoh alamat: /api-pelanggan-auth/server/pelanggan/3
// Kita buang folder server-nya, sisanya "pelanggan/3" dipecah jadi ['pelanggan', '3'].
// ---------------------------------------------------------------------
$path   = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);   // tanpa ?query
$folder = dirname($_SERVER['SCRIPT_NAME']);                   // folder tempat index.php
if ($folder != '/' && strpos($path, $folder) === 0) {
    $path = substr($path, strlen($folder));                   // buang nama folder
}
$bagian   = explode('/', trim($path, '/'));                   // pecah per tanda "/"
$resource = $bagian[0];                                       // 'pelanggan' atau 'log'
$id       = isset($bagian[1]) ? $bagian[1] : null;            // '3' (boleh kosong)

// /auth/register, /auth/login, /auth/me
if ($resource == 'auth') {
    $resource = $id ?? '';
    $id = null;
}

$method = $_SERVER['REQUEST_METHOD'];                         // GET / POST / PUT / DELETE

// Data JSON yang dikirim client (untuk POST dan PUT), diubah menjadi array PHP.
$input = json_decode(file_get_contents('php://input'), true);

// RATE LIMITING umum. Terlalu banyak request dari satu IP -> 429.
batasi_request();

// try ... catch : jika ada error database, jangan tampilkan layar error PHP,
// tapi kirim jawaban JSON yang rapi.
try {

    // =================================================================
    // POST /login  -> AUTENTIKASI (publik, tidak perlu token)
    // =================================================================
    // Swagger UI: /docs dan /docs/openapi.yaml (publik)
    if ($resource == 'docs' && $method == 'GET') {
        $yaml = ($bagian[1] ?? '') == 'openapi.yaml';
        catat_log(200, 'Dokumentasi');
        header('Content-Type: ' . ($yaml ? 'application/yaml' : 'text/html; charset=utf-8'));
        readfile(__DIR__ . '/../docs/' . ($yaml ? 'openapi.yaml' : 'index.html'));
        exit;
    }

    if ($resource == 'register' && $method == 'POST') {
        daftar($input);                               // selalu berhenti di dalam fungsi
    }

    if ($resource == 'login' && $method == 'POST') {

        // 1) Validasi input: username dan password wajib diisi (teks).
        if (!is_array($input) || empty($input['username']) || empty($input['password'])
            || !is_string($input['username']) || !is_string($input['password'])) {
            kirim(['status' => 'error', 'pesan' => 'username dan password wajib diisi'], 422);
        }
        $username = trim($input['username']);
        $username_log = $username;                      // ikut dicatat di log

        // 2) RATE LIMITING login: hitung gagal login untuk username ini dari IP ini dalam 1 menit.
        $semenit_lalu = date('Y-m-d H:i:s', time() - 60);
        $stmt = $db->prepare("SELECT COUNT(*) FROM log_api
                              WHERE ip = ? AND username = ? AND status = 401 AND waktu >= ?
                                AND path LIKE '%/login'");
        $stmt->execute([$_SERVER['REMOTE_ADDR'], $username, $semenit_lalu]);
        if ($stmt->fetchColumn() >= $batas_login) {
            header('Retry-After: 60');
            kirim(['status' => 'error', 'pesan' => 'Terlalu banyak percobaan login. Coba lagi 1 menit lagi'], 429);
        }

        // 3) Cari akun di database (prepared statement -> aman dari SQL Injection).
        $stmt = $db->prepare("SELECT id, username, password, role FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $akun = $stmt->fetch();

        // 4) Cocokkan password. password_verify membandingkan password dengan HASH di database.
        //    Pesan error SENGAJA sama untuk "username salah" dan "password salah",
        //    supaya penyerang tidak tahu username mana yang benar-benar ada.
        if (!$akun || !password_verify($input['password'], $akun['password'])) {
            kirim(['status' => 'error', 'pesan' => 'Username atau password salah'], 401);
        }

        // 5) Berhasil -> buat token JWT berisi identitas pengguna (BUKAN password!).
        $token = buat_token(
            ['sub' => (int)$akun['id'], 'username' => $akun['username'], 'role' => $akun['role']],
            $jwt_secret,
            $jwt_berlaku
        );
        kirim([
            'status'        => 'sukses',
            'pesan'         => 'Login berhasil',
            'token'         => $token,
            'tipe'          => 'Bearer',
            'berlaku_detik' => $jwt_berlaku,
            'user'          => ['username' => $akun['username'], 'role' => $akun['role']]
        ]);
    }

    // =================================================================
    // SEMUA alamat di bawah ini WAJIB membawa token yang sah.
    // wajib_login() mengembalikan data pengguna, atau langsung 401 dan berhenti.
    // =================================================================
    elseif ($resource != '') {
        $pengguna = wajib_login();
    }

    // =================================================================
    // LANGKAH 2: ROUTING  -> /me
    // =================================================================
    if ($resource == 'me' && $method == 'GET') {
        kirim(['status' => 'sukses', 'data' => [
            'id' => $pengguna['sub'], 'username' => $pengguna['username'],
            'role' => $pengguna['role'], 'token_habis_pada' => date('Y-m-d H:i:s', $pengguna['exp'])
        ]]);
    }

    // =================================================================
    // ROUTING  -> /users  (khusus admin): daftar akun dan ubah role
    // =================================================================
    elseif ($resource == 'users') {
        wajib_admin($pengguna);

        if ($method == 'GET' && $id === null) {
            $hasil = $db->query("SELECT id, nama, username, email, role FROM users ORDER BY id")->fetchAll();
            kirim(['status' => 'sukses', 'data' => $hasil]);
        }

        // PATCH /users/{id}/role
        if ($method == 'PATCH' && ctype_digit((string)$id) && ($bagian[2] ?? '') == 'role') {
            $role = is_array($input) ? ($input['role'] ?? '') : '';
            if (!in_array($role, ['admin', 'sales', 'pelanggan'], true)) {
                kirim(['status' => 'error', 'pesan' => 'Role harus admin, sales, atau pelanggan'], 422);
            }
            if ((int)$id === (int)$pengguna['sub']) {
                kirim(['status' => 'error', 'pesan' => 'Tidak bisa mengubah role akun sendiri'], 422);
            }
            $stmt = $db->prepare("SELECT id FROM users WHERE id = ?");
            $stmt->execute([$id]);
            if (!$stmt->fetch()) {
                kirim(['status' => 'error', 'pesan' => 'Akun tidak ditemukan'], 404);
            }
            $db->prepare("UPDATE users SET role = ? WHERE id = ?")->execute([$role, $id]);
            kirim(['status' => 'sukses', 'pesan' => 'Role diubah. Berlaku setelah akun itu login ulang']);
        }

        kirim(['status' => 'error', 'pesan' => 'Alamat tidak ditemukan'], 404);
    }

    // =================================================================
    // ROUTING  -> /pelanggan
    // =================================================================
    elseif ($resource == 'pelanggan') {

        // ---------- ID harus angka (jika diisi) ----------
        if ($id !== null && !ctype_digit($id)) {
            kirim(['status' => 'error', 'pesan' => 'ID harus berupa angka'], 400);
        }

        // ---------- READ: GET /pelanggan  (semua data) ----------
        if ($method == 'GET' && $id === null) {
            // Role pelanggan hanya melihat data miliknya sendiri
            $milik = $pengguna['role'] == 'pelanggan';
            daftar_data('pelanggan', ['kode_pelanggan', 'nama', 'kota', 'email'],
                ['id', 'kode_pelanggan', 'nama', 'kota'], 'id',
                $milik ? 'user_id = ?' : '1=1', $milik ? [$pengguna['sub']] : []);
        }

        // ---------- READ: GET /pelanggan/3  (satu data) ----------
        elseif ($method == 'GET') {
            $stmt = $db->prepare("SELECT * FROM pelanggan WHERE id = ?");
            $stmt->execute([$id]);
            $baris = $stmt->fetch();                  // false jika tidak ada
            if (!$baris) {
                kirim(['status' => 'error', 'pesan' => 'Pelanggan tidak ditemukan'], 404);
            }
            if ($pengguna['role'] == 'pelanggan' && (int)$baris['user_id'] !== (int)$pengguna['sub']) {
                kirim(['status' => 'error', 'pesan' => 'Akses ditolak: bukan data milik Anda'], 403);
            }
            if (($bagian[2] ?? '') == 'lokasi') {
                lokasi($baris);                       // GET /pelanggan/{id}/lokasi
            }
            kirim(['status' => 'sukses', 'data' => $baris]);
        }

        // ---------- CREATE: POST /pelanggan ----------
        elseif ($method == 'POST' && $id === null) {
            wajib_staf($pengguna);                    // OTORISASI, admin atau sales
            cek_input($input);                        // validasi data, jika tidak valid -> berhenti (422)

            // Kode pelanggan tidak boleh kembar
            $stmt = $db->prepare("SELECT id FROM pelanggan WHERE kode_pelanggan = ?");
            $stmt->execute([$input['kode_pelanggan']]);
            if ($stmt->fetch()) {
                kirim(['status' => 'error', 'pesan' => 'Kode pelanggan sudah terdaftar'], 409);
            }

            $stmt = $db->prepare("INSERT INTO pelanggan (kode_pelanggan, nama, no_hp, kota, email) VALUES (?, ?, ?, ?, ?)");
            $stmt->execute([$input['kode_pelanggan'], $input['nama'], $input['no_hp'], $input['kota'], $input['email']]);

            $idBaru = $db->lastInsertId();            // id yang baru dibuat MySQL
            kirim(['status' => 'sukses', 'pesan' => 'Data ditambahkan', 'id' => (int)$idBaru], 201);
        }

        // ---------- UPDATE: PUT /pelanggan/3 ----------
        elseif ($method == 'PUT' && $id !== null) {
            wajib_staf($pengguna);                
            cek_input($input);

            // Pastikan datanya ada dulu
            $stmt = $db->prepare("SELECT id FROM pelanggan WHERE id = ?");
            $stmt->execute([$id]);
            if (!$stmt->fetch()) {
                kirim(['status' => 'error', 'pesan' => 'Pelanggan tidak ditemukan'], 404);
            }

            // Kode baru tidak boleh dipakai pelanggan LAIN (id <> ?)
            $stmt = $db->prepare("SELECT id FROM pelanggan WHERE kode_pelanggan = ? AND id <> ?");
            $stmt->execute([$input['kode_pelanggan'], $id]);
            if ($stmt->fetch()) {
                kirim(['status' => 'error', 'pesan' => 'Kode pelanggan sudah dipakai pelanggan lain'], 409);
            }

            $stmt = $db->prepare("UPDATE pelanggan SET kode_pelanggan = ?, nama = ?, no_hp = ?, kota = ?, email = ? WHERE id = ?");
            $stmt->execute([$input['kode_pelanggan'], $input['nama'], $input['no_hp'], $input['kota'], $input['email'], $id]);
            kirim(['status' => 'sukses', 'pesan' => 'Data diubah']);
        }

        // ---------- DELETE: DELETE /pelanggan/3 ----------
        elseif ($method == 'DELETE' && $id !== null) {
            wajib_admin($pengguna);                
            $stmt = $db->prepare("DELETE FROM pelanggan WHERE id = ?");
            $stmt->execute([$id]);
            if ($stmt->rowCount() == 0) {             // tidak ada baris yang terhapus
                kirim(['status' => 'error', 'pesan' => 'Pelanggan tidak ditemukan'], 404);
            }
            kirim(['status' => 'sukses', 'pesan' => 'Data dihapus']);
        }

        // ---------- Kombinasi lain (mis. DELETE /pelanggan tanpa id) ----------
        else {
            kirim(['status' => 'error', 'pesan' => 'Method tidak diizinkan'], 405);
        }
    }

    // =================================================================
    // ROUTING  -> /interaksi  (resource kedua, berelasi ke pelanggan)
    // =================================================================
    elseif ($resource == 'interaksi') {
        interaksi($method, $id, $input, $pengguna);
    }

    // =================================================================
    // ROUTING  -> /log   (melihat catatan log dari database)
    // =================================================================
    elseif (($resource == 'logs' || $resource == 'log') && $method == 'GET') {
        wajib_admin($pengguna);                       // log hanya boleh dilihat admin
        $syarat = '1=1';
        $nilai  = [];
        if (ctype_digit((string)($_GET['status'] ?? ''))) {
            $syarat .= ' AND status = ?';
            $nilai[] = $_GET['status'];
        }
        if (is_string($_GET['username'] ?? null) && $_GET['username'] !== '') {
            $syarat .= ' AND username = ?';
            $nilai[] = $_GET['username'];
        }
        daftar_data('log_api', ['path', 'method'], ['id', 'waktu', 'status', 'durasi_ms'], '-id', $syarat, $nilai);
    }

    // =================================================================
    // ROUTING  -> /wilayah/provinsi  dan  /wilayah/kota/{id_provinsi}
    // =================================================================
    elseif ($resource == 'wilayah' && $method == 'GET') {
        wilayah($id, $bagian[2] ?? '');
    }

    // =================================================================
    // ROUTING  -> alamat kosong  (cek server hidup)
    // =================================================================
    elseif ($resource == '') {
        kirim(['status' => 'sukses', 'pesan' => 'API Pelanggan aktif']);
    }

    // Alamat lain yang tidak dikenal
    else {
        kirim(['status' => 'error', 'pesan' => 'Alamat tidak ditemukan'], 404);
    }

} catch (PDOException $e) {
    // Error database tak terduga. Detailnya TIDAK dikirim ke client (bisa membocorkan struktur tabel).
    kirim(['status' => 'error', 'pesan' => 'Terjadi kesalahan pada database'], 500);
}


// =====================================================================
// FUNGSI: cek_input()  -- VALIDASI input dari client (sisi server)
// Jika ada yang tidak valid, langsung kirim error 422 dan berhenti.
// Catatan: client boleh divalidasi juga, tetapi server TIDAK boleh percaya client.
// =====================================================================
function cek_input(&$input)
{
    // Jika body bukan JSON yang benar, $input bukan array.
    if (!is_array($input)) {
        kirim(['status' => 'error', 'pesan' => 'Kirim data dalam format JSON'], 422);
    }

    // Lima field wajib ada, berupa teks, dan tidak kosong. Spasi di ujung dibuang (trim).
    foreach (['kode_pelanggan', 'nama', 'no_hp', 'kota', 'email'] as $field) {
        if (!isset($input[$field]) || !is_string($input[$field]) || trim($input[$field]) === '') {
            kirim(['status' => 'error', 'pesan' => "Field $field wajib diisi"], 422);
        }
        $input[$field] = trim($input[$field]);
    }

    // Kode pelanggan: huruf besar/angka/strip, 3-20 karakter (mis. PLG-001).
    if (!preg_match('/^[A-Za-z0-9-]{3,20}$/', $input['kode_pelanggan'])) {
        kirim(['status' => 'error', 'pesan' => 'Kode pelanggan 3-20 karakter: huruf, angka, atau strip'], 422);
    }
    // Nama: maksimal 100 karakter.
    if (mb_strlen($input['nama']) > 100) {
        kirim(['status' => 'error', 'pesan' => 'Nama maksimal 100 karakter'], 422);
    }
    // No HP: angka 9-15 digit, boleh diawali tanda +.
    if (!preg_match('/^\+?[0-9]{9,15}$/', $input['no_hp'])) {
        kirim(['status' => 'error', 'pesan' => 'No HP harus 9-15 digit angka (boleh diawali +)'], 422);
    }
    // Kota: maksimal 60 karakter.
    if (mb_strlen($input['kota']) > 60) {
        kirim(['status' => 'error', 'pesan' => 'Kota maksimal 60 karakter'], 422);
    }
    // Email: format harus benar.
    if (!filter_var($input['email'], FILTER_VALIDATE_EMAIL) || strlen($input['email']) > 100) {
        kirim(['status' => 'error', 'pesan' => 'Format email tidak valid'], 422);
    }
}


// =====================================================================
// FUNGSI: daftar()  -- POST /auth/register
// Akun baru SELALU ber-role pelanggan; role kiriman client diabaikan.
// =====================================================================
function daftar($input)
{
    global $db, $username_log;

    $data = [];
    foreach (['nama', 'username', 'email', 'password'] as $f) {
        if (!is_array($input) || !isset($input[$f]) || !is_string($input[$f]) || trim($input[$f]) === '') {
            kirim(['status' => 'error', 'pesan' => "Field $f wajib diisi"], 422);
        }
        $data[$f] = $f == 'password' ? $input[$f] : trim($input[$f]);
    }
    if (mb_strlen($data['nama']) > 100) {
        kirim(['status' => 'error', 'pesan' => 'Nama maksimal 100 karakter'], 422);
    }
    if (!preg_match('/^[A-Za-z0-9]{4,30}$/', $data['username'])) {
        kirim(['status' => 'error', 'pesan' => 'Username 4-30 huruf atau angka'], 422);
    }
    if (!filter_var($data['email'], FILTER_VALIDATE_EMAIL) || strlen($data['email']) > 100) {
        kirim(['status' => 'error', 'pesan' => 'Format email tidak valid'], 422);
    }
    if (strlen($data['password']) < 8) {
        kirim(['status' => 'error', 'pesan' => 'Password minimal 8 karakter'], 422);
    }
    $username_log = $data['username'];

    $stmt = $db->prepare("SELECT id FROM users WHERE username = ? OR email = ?");
    $stmt->execute([$data['username'], $data['email']]);
    if ($stmt->fetch()) {
        kirim(['status' => 'error', 'pesan' => 'Username atau email sudah terdaftar'], 409);
    }

    $db->beginTransaction();
    $stmt = $db->prepare("INSERT INTO users (nama, username, email, password, role) VALUES (?, ?, ?, ?, 'pelanggan')");
    $stmt->execute([$data['nama'], $data['username'], $data['email'], password_hash($data['password'], PASSWORD_DEFAULT)]);
    $id = (int)$db->lastInsertId();
    // Buatkan juga data pelanggan milik akun ini (HP dan kota dilengkapi oleh staf)
    $stmt = $db->prepare("INSERT INTO pelanggan (user_id, kode_pelanggan, nama, no_hp, kota, email) VALUES (?, ?, ?, '-', '-', ?)");
    $stmt->execute([$id, 'REG-' . str_pad($id, 4, '0', STR_PAD_LEFT), $data['nama'], $data['email']]);
    $db->commit();

    kirim(['status' => 'sukses', 'pesan' => 'Pendaftaran berhasil, silakan login',
           'data' => ['id' => $id, 'username' => $data['username'], 'role' => 'pelanggan']], 201);
}

// =====================================================================
// daftar_data()  -- GET daftar dengan ?page= &limit= &q= &sort=
// sort=nama (naik) atau sort=-nama (turun). Nama kolom dibatasi daftar putih.
// =====================================================================
function daftar_data($tabel, $kolom_cari, $kolom_urut, $urut_awal, $syarat, $nilai)
{
    global $db;

    $page  = max(1, (int)($_GET['page'] ?? 1));
    $limit = min(100, max(1, (int)($_GET['limit'] ?? 10)));
    $q     = is_string($_GET['q'] ?? null) ? trim($_GET['q']) : '';
    $sort  = is_string($_GET['sort'] ?? null) ? $_GET['sort'] : $urut_awal;
    $arah  = substr($sort, 0, 1) == '-' ? 'DESC' : 'ASC';
    $kolom = ltrim($sort, '-');
    if (!in_array($kolom, $kolom_urut, true)) {
        kirim(['status' => 'error', 'pesan' => 'sort hanya boleh: ' . implode(', ', $kolom_urut)], 400);
    }
    if ($q !== '') {
        $syarat .= ' AND (' . implode(' OR ', array_map(fn($k) => "$k LIKE ?", $kolom_cari)) . ')';
        foreach ($kolom_cari as $k) $nilai[] = "%$q%";
    }

    $stmt = $db->prepare("SELECT COUNT(*) FROM $tabel WHERE $syarat");
    $stmt->execute($nilai);
    $total = (int)$stmt->fetchColumn();

    $lewati = ($page - 1) * $limit;                       // keduanya pasti angka
    $stmt = $db->prepare("SELECT * FROM $tabel WHERE $syarat ORDER BY $kolom $arah LIMIT $limit OFFSET $lewati");
    $stmt->execute($nilai);
    kirim(['status' => 'sukses', 'data' => $stmt->fetchAll(),
           'meta' => ['page' => $page, 'limit' => $limit, 'total' => $total]]);
}

// =====================================================================
// interaksi()  -- CRUD /interaksi
// admin: semua | sales: lihat semua, tambah, ubah miliknya
// pelanggan: hanya data dirinya, hanya boleh membuat keluhan
// =====================================================================
function interaksi($method, $id, $input, $pengguna)
{
    global $db;

    $role = $pengguna['role'];
    $uid  = (int)$pengguna['sub'];
    if ($id !== null && !ctype_digit($id)) {
        kirim(['status' => 'error', 'pesan' => 'ID harus berupa angka'], 400);
    }
    // Gabungan tabel supaya nama pelanggan ikut tampil
    $tabel = "(SELECT i.*, p.nama AS nama_pelanggan, p.user_id AS pemilik
               FROM interaksi i JOIN pelanggan p ON p.id = i.pelanggan_id) AS x";

    if ($method == 'GET' && $id === null) {
        daftar_data($tabel, ['nama_pelanggan', 'jenis', 'catatan'], ['id', 'tanggal', 'jenis', 'nama_pelanggan'], '-id',
            $role == 'pelanggan' ? 'pemilik = ?' : '1=1', $role == 'pelanggan' ? [$uid] : []);
    }

    $lama = null;
    if ($id !== null) {
        $stmt = $db->prepare("SELECT * FROM $tabel WHERE id = ?");
        $stmt->execute([$id]);
        $lama = $stmt->fetch();
        if (!$lama) {
            kirim(['status' => 'error', 'pesan' => 'Interaksi tidak ditemukan'], 404);
        }
        // Kepemilikan data
        $boleh = $role == 'admin'
            || ($method == 'GET' && ($role == 'sales' || (int)$lama['pemilik'] === $uid))
            || ($method == 'PUT' && (int)$lama['user_id'] === $uid)
            || ($method == 'DELETE' && $role == 'pelanggan' && (int)$lama['user_id'] === $uid);
        if (!$boleh) {
            kirim(['status' => 'error', 'pesan' => 'Akses ditolak: bukan hak Anda'], 403);
        }
    }

    if ($method == 'GET') {
        kirim(['status' => 'sukses', 'data' => $lama]);
    }
    if ($method == 'DELETE' && $lama) {
        $db->prepare("DELETE FROM interaksi WHERE id = ?")->execute([$id]);
        kirim(['status' => 'sukses', 'pesan' => 'Interaksi dihapus']);
    }
    if (!(($method == 'POST' && !$lama) || ($method == 'PUT' && $lama))) {
        kirim(['status' => 'error', 'pesan' => 'Method tidak diizinkan'], 405);
    }

    $jenis   = is_array($input) ? ($input['jenis'] ?? '') : '';
    $catatan = is_array($input) && is_string($input['catatan'] ?? null) ? trim($input['catatan']) : '';
    if (!in_array($jenis, ['telepon', 'email', 'kunjungan', 'keluhan'], true)) {
        kirim(['status' => 'error', 'pesan' => 'Jenis harus telepon, email, kunjungan, atau keluhan'], 422);
    }
    if ($catatan === '' || mb_strlen($catatan) > 500) {
        kirim(['status' => 'error', 'pesan' => 'Catatan wajib diisi, maksimal 500 karakter'], 422);
    }
    if ($role == 'pelanggan' && $jenis != 'keluhan') {
        kirim(['status' => 'error', 'pesan' => 'Pelanggan hanya boleh membuat keluhan'], 403);
    }

    if ($method == 'PUT') {
        $db->prepare("UPDATE interaksi SET jenis = ?, catatan = ? WHERE id = ?")->execute([$jenis, $catatan, $id]);
        kirim(['status' => 'sukses', 'pesan' => 'Interaksi diubah']);
    }

    $pid = (int)($input['pelanggan_id'] ?? 0);
    $stmt = $db->prepare("SELECT user_id FROM pelanggan WHERE id = ?");
    $stmt->execute([$pid]);
    $p = $stmt->fetch();
    if (!$p) {
        kirim(['status' => 'error', 'pesan' => 'Pelanggan tidak ditemukan'], 422);
    }
    if ($role == 'pelanggan' && (int)$p['user_id'] !== $uid) {
        kirim(['status' => 'error', 'pesan' => 'Akses ditolak: bukan data milik Anda'], 403);
    }
    $db->prepare("INSERT INTO interaksi (pelanggan_id, user_id, jenis, catatan) VALUES (?, ?, ?, ?)")
       ->execute([$pid, $uid, $jenis, $catatan]);
    kirim(['status' => 'sukses', 'pesan' => 'Interaksi ditambahkan', 'id' => (int)$db->lastInsertId()], 201);
}

// =====================================================================
// API pihak ketiga 1: API Wilayah Indonesia (emsifa)
// =====================================================================
function wilayah($jenis, $induk)
{
    $dasar = 'https://www.emsifa.com/api-wilayah-indonesia/api';
    if ($jenis == 'provinsi') {
        $url = "$dasar/provinces.json";
    } elseif ($jenis == 'kota' && ctype_digit($induk)) {
        $url = "$dasar/regencies/$induk.json";
    } else {
        kirim(['status' => 'error', 'pesan' => 'Alamat tidak ditemukan'], 404);
    }
    [$data, $asal] = ambil_api_luar($url);
    if ($data === null) {
        kirim(['status' => 'error', 'pesan' => 'Layanan wilayah sedang tidak tersedia, isi kota secara manual'], 503);
    }
    // Hanya id dan nama yang diteruskan ke client
    $hasil = array_map(fn($w) => ['id' => $w['id'], 'nama' => ucwords(strtolower($w['name']))], $data);
    kirim(['status' => 'sukses', 'sumber' => 'API Wilayah Indonesia (emsifa.com)', 'asal' => $asal, 'data' => $hasil]);
}

// =====================================================================
// API pihak ketiga 2: Nominatim OpenStreetMap (nama kota -> koordinat)
// =====================================================================
function lokasi($pelanggan)
{
    $kota = trim($pelanggan['kota']);
    if ($kota === '' || $kota === '-') {
        kirim(['status' => 'error', 'pesan' => 'Kota pelanggan belum diisi'], 422);
    }
    $url = 'https://nominatim.openstreetmap.org/search?format=json&limit=1&countrycodes=id&q=' . urlencode($kota);
    [$data, $asal] = ambil_api_luar($url, 2592000);       // cache 30 hari
    if ($data === null) {
        kirim(['status' => 'error', 'pesan' => 'Layanan peta sedang tidak tersedia, coba lagi nanti'], 503);
    }
    if (empty($data[0])) {
        kirim(['status' => 'error', 'pesan' => 'Lokasi kota tidak ditemukan'], 404);
    }
    $lat = (float)$data[0]['lat'];
    $lon = (float)$data[0]['lon'];
    kirim(['status' => 'sukses', 'sumber' => 'Data © OpenStreetMap contributors (Nominatim)', 'asal' => $asal,
           'data' => ['nama' => $pelanggan['nama'], 'kota' => $kota, 'lat' => $lat, 'lon' => $lon,
                      'peta' => "https://www.openstreetmap.org/?mlat=$lat&mlon=$lon#map=12/$lat/$lon"]]);
}
