CREATE DATABASE IF NOT EXISTS db_crm_pelanggan;
USE db_crm_pelanggan;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nama VARCHAR(100) NOT NULL,
    username VARCHAR(30) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('admin','sales','pelanggan') NOT NULL DEFAULT 'pelanggan',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE pelanggan (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL UNIQUE,
    kode_pelanggan VARCHAR(20) NOT NULL UNIQUE,
    nama VARCHAR(100) NOT NULL,
    no_hp VARCHAR(20) NOT NULL,
    kota VARCHAR(50) NOT NULL,
    email VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE interaksi (
    id INT AUTO_INCREMENT PRIMARY KEY,
    pelanggan_id INT NOT NULL,
    user_id INT NULL,
    jenis ENUM('telepon','email','kunjungan','keluhan') NOT NULL,
    catatan TEXT NOT NULL,
    tanggal DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (pelanggan_id) REFERENCES pelanggan(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE log_api (
    id INT AUTO_INCREMENT PRIMARY KEY,
    waktu TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    method VARCHAR(10) NOT NULL,
    path TEXT NOT NULL,
    status INT NOT NULL,
    ip VARCHAR(45) NOT NULL,
    username VARCHAR(50) DEFAULT 'guest',
    durasi_ms INT DEFAULT 0,
    pesan TEXT
);

INSERT INTO users (nama, username, email, password, role) VALUES
('Administrator', 'admin', 'admin@mail.com', '$2y$10$ovtBIitrb0gCFm3DajlSu.bWL/H4xDGKbIKILFLasDRDsfDoWh/oq', 'admin'),
('Sales Satu', 'sales', 'sales@mail.com', '$2y$10$M6wSqnmlMXDva0WVSSY8Tuj239KCp1pNqJ1vsnNyK7YVFX19YEvgW', 'sales'),
('Budi Santoso', 'budi', 'budi@mail.com', '$2y$10$OMmVmA90plz13VDIwhF4Dep2DoB6ree7Vziml5KUfftCWElioyQeu', 'pelanggan');

INSERT INTO pelanggan (kode_pelanggan, nama, no_hp, kota, email) VALUES 
('PLG001', 'Budi Santoso', '081234567890', 'Semarang', 'budi@mail.com'),
('PLG002', 'Siti Aminah', '085678901234', 'Demak', 'siti@mail.com'),
('PLG003', 'Ahmad Dani', '081987654321', 'Kudus', 'ahmad@mail.com'),
('PLG004', 'Dewi Lestari', '081223344556', 'Pekalongan', 'dewi@mail.com'),
('PLG005', 'Joko Susilo', '087788990011', 'Solo', 'joko@mail.com');

UPDATE pelanggan SET user_id = 3 WHERE kode_pelanggan = 'PLG001';

INSERT INTO interaksi (pelanggan_id, user_id, jenis, catatan) VALUES
(1, 2, 'telepon', 'Menawarkan paket langganan'),
(2, 2, 'kunjungan', 'Survei kebutuhan pelanggan');
