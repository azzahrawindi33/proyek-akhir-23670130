# CRM Pelanggan (REST API)

Az Zahra Windi Puspa Aji Pertiwi - 23670130 - Proyek Akhir Teknologi Web Service

## Menjalankan
Salin `.env.example` menjadi `.env`, lalu isi nilainya.

**Laragon**
1. Start All, lalu jalankan `database/pelanggan.sql` di HeidiSQL (database baru).
2. `php -S localhost:8080 -t server server/router.php`
3. Buka `client/index.html`.

**Docker** (port 8080 harus kosong)
1. `docker compose up -d --build`
2. Buka `client/index.html`. phpMyAdmin: http://localhost:8081

- Swagger UI: http://localhost:8080/docs
- Postman: impor `postman/crm-pelanggan.postman_collection.json`, lalu Run.

## Matriks akses
| Aksi | admin | sales | pelanggan |
|---|---|---|---|
| Lihat pelanggan | semua | semua | miliknya |
| Tambah/ubah pelanggan | ya | ya | tidak |
| Hapus pelanggan | ya | tidak | tidak |
| Lihat interaksi | semua | semua | miliknya |
| Tambah interaksi | ya | ya | keluhan sendiri |
| Ubah interaksi | semua | buatannya | buatannya |
| Hapus interaksi | semua | tidak | buatannya |
| Kelola akun/role, log | ya | tidak | tidak |

## Akun uji
| Role | Username | Password |
|---|---|---|
| admin | admin | Admin12345 |
| sales | sales | Sales12345 |
| pelanggan | budi | Budi12345 |

## API pihak ketiga
- API Wilayah Indonesia (emsifa.com): daftar provinsi dan kota.
- Nominatim OpenStreetMap: koordinat kota. Data © OpenStreetMap contributors.

Dipanggil dari server (cURL), timeout 5 detik, disimpan di cache, dan menjawab 503 jika gagal tanpa cache.

## Pernyataan penggunaan AI
AI (Claude) dipakai untuk menulis dan memperbaiki sebagian besar kode pada fitur tambahan (role, interaksi, log, API pihak ketiga, tampilan web, OpenAPI, Postman, Docker), menyusun dokumentasi, dan membantu mengatasi error.
Yang saya lakukan sendiri: memasang dan menjalankan proyek di Laragon,
menyiapkan database, menguji API lewat Swagger dan Postman, memeriksa
tampilan web, serta mempelajari alur login, role, dan log.
Kode dasar berasal dari proyek UTS saya.