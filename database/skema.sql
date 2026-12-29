-- ============================================================
-- SKEMA DATABASE HSE HEALTH (SUNRISE STEEL) - TiDB Cloud MySQL
-- Jalankan script ini langsung di SQL Editor TiDB Cloud
-- ============================================================

CREATE DATABASE IF NOT EXISTS `hse-health`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `hse-health`;

-- 1. Tabel Pengguna (RBAC: user, operator, admin)
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nik VARCHAR(32) NOT NULL UNIQUE,
  nama_lengkap VARCHAR(120) NOT NULL,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('user', 'operator', 'admin') NOT NULL DEFAULT 'user',
  departemen VARCHAR(100) NOT NULL DEFAULT 'Umum',
  jenis_kelamin ENUM('Laki-laki', 'Perempuan') NOT NULL DEFAULT 'Laki-laki',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- 2. Tabel Hasil Pemeriksaan Kesehatan (HSE Health Checks)
CREATE TABLE IF NOT EXISTS health_checks (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  tanggal_periksa DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  bulan_pelaksanaan VARCHAR(32) NOT NULL,
  departemen VARCHAR(100) NOT NULL,
  jenis_kelamin ENUM('Laki-laki', 'Perempuan') NOT NULL DEFAULT 'Laki-laki',
  -- Parameter Lab & Fisik (Gambar 1)
  tinggi_badan DECIMAL(5,1) NULL COMMENT 'cm',
  berat_badan DECIMAL(5,1) NULL COMMENT 'kg',
  bmi DECIMAL(4,1) NULL,
  asam_urat DECIMAL(4,2) NULL COMMENT 'mg/dL',
  gula_darah DECIMAL(5,1) NULL COMMENT 'mg/dL',
  kolesterol DECIMAL(5,1) NULL COMMENT 'mg/dL',
  protein DECIMAL(4,1) NULL COMMENT '%',
  usia_tubuh DECIMAL(4,1) NULL COMMENT 'tahun',
  lemak_tubuh DECIMAL(4,1) NULL COMMENT '%',
  -- Parameter Tambahan Komposisi Tubuh (Gambar 2)
  air_tubuh DECIMAL(4,1) NULL COMMENT '%',
  otot DECIMAL(4,1) NULL COMMENT '%',
  skor_badan INT NULL COMMENT '0-100',
  keterangan_indikasi TEXT NULL,
  -- Referensi Lampiran Google Drive (Opsional)
  lampiran_file_id VARCHAR(128) NULL,
  lampiran_file_url VARCHAR(512) NULL,
  -- Audit
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_health_user_date (user_id, tanggal_periksa DESC),
  INDEX idx_health_bulan (bulan_pelaksanaan),
  INDEX idx_health_dept (departemen),
  CONSTRAINT fk_health_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 3. Akun Awal (Password di-hash SHA-256: "password123")
-- Admin    : username = admin    | password = password123
-- Operator : username = operator | password = password123
-- User     : username = budi     | password = password123
INSERT INTO users (nik, nama_lengkap, username, password_hash, role, departemen, jenis_kelamin)
VALUES
  ('SS-0001', 'Administrator HSE', 'admin', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'admin', 'HSE', 'Laki-laki'),
  ('SS-0002', 'Petugas Medis HSE', 'operator', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'operator', 'HSE', 'Perempuan'),
  ('SS-0101', 'Budi Santoso', 'budi', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'user', 'Production', 'Laki-laki')
ON DUPLICATE KEY UPDATE nama_lengkap = VALUES(nama_lengkap);