-- מסד הנתונים של Comunication_LTD
-- הרצה: mysql -u root -p < schema.sql
-- שימו לב: ההרצה מוחקת את הטבלאות ובונה אותן מחדש עם נתוני דוגמה.

CREATE DATABASE IF NOT EXISTS comunication_ltd
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE comunication_ltd;

DROP PROCEDURE IF EXISTS sp_add_customer;
DROP TABLE IF EXISTS reset_tokens;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS password_history;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS packages;
DROP TABLE IF EXISTS sectors;

CREATE TABLE users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(50)  NOT NULL,
    email           VARCHAR(255) NOT NULL,
    password_hash   CHAR(64)     NOT NULL,   -- HMAC-SHA256 בהקסה
    salt            CHAR(32)     NOT NULL,   -- 16 בתים בהקסה
    failed_attempts INT          NOT NULL DEFAULT 0,
    is_locked       TINYINT(1)   NOT NULL DEFAULT 0,
    locked_until    DATETIME     NULL,
    created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- UNIQUE במסד ולא רק בקוד: אם שניים נרשמים באותו שם באותה שנייה, המסד יעצור את השני
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB;

CREATE TABLE password_history (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    user_id       INT      NOT NULL,
    password_hash CHAR(64) NOT NULL,
    salt          CHAR(32) NOT NULL,
    created_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_history_user (user_id, created_at)
) ENGINE=InnoDB;

CREATE TABLE packages (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    name       VARCHAR(100) NOT NULL,
    speed_mbps INT          NOT NULL,
    price      DECIMAL(8,2) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE sectors (
    id   INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE customers (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    first_name VARCHAR(255) NOT NULL,
    last_name  VARCHAR(255) NOT NULL,
    email      VARCHAR(255) NOT NULL,
    phone      VARCHAR(20)  NOT NULL,
    package_id INT NOT NULL,
    sector_id  INT NOT NULL,
    created_by INT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (package_id) REFERENCES packages(id),
    FOREIGN KEY (sector_id)  REFERENCES sectors(id),
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE reset_tokens (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT      NOT NULL,
    token_hash CHAR(64) NOT NULL,     -- SHA-256 של הקוד שנשלח. הקוד עצמו לא נשמר
    expires_at DATETIME NOT NULL,
    used       TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token_hash (token_hash)
) ENGINE=InnoDB;

-- ---------- Stored Procedure להוספת לקוח (משמש בגרסה המאובטחת) ----------
DELIMITER //
CREATE PROCEDURE sp_add_customer(
    IN p_first_name VARCHAR(255),
    IN p_last_name  VARCHAR(255),
    IN p_email      VARCHAR(255),
    IN p_phone      VARCHAR(20),
    IN p_package_id INT,
    IN p_sector_id  INT,
    IN p_created_by INT
)
BEGIN
    -- הערכים מגיעים כפרמטרים ולא כטקסט של שאילתה, לכן אי אפשר להזריק בהם SQL
    INSERT INTO customers (first_name, last_name, email, phone, package_id, sector_id, created_by)
    VALUES (p_first_name, p_last_name, p_email, p_phone, p_package_id, p_sector_id, p_created_by);
    SELECT LAST_INSERT_ID() AS new_id;
END //
DELIMITER ;

-- ---------- נתוני דוגמה ----------
INSERT INTO packages (name, speed_mbps, price) VALUES
    ('בסיסית 100', 100, 79.90),
    ('משפחתית 500', 500, 109.90),
    ('סיבים 1000', 1000, 139.90),
    ('עסקית 2500', 2500, 249.90);

INSERT INTO sectors (name) VALUES
    ('פרטי'), ('עסקים קטנים'), ('ארגונים'), ('מוסדות חינוך'), ('מגזר ציבורי');

-- משתמשי דמו (הסיסמאות ב-README). נשמר רק HMAC + salt, לא הסיסמה עצמה.
INSERT INTO users (id, username, email, password_hash, salt) VALUES
    (1, 'admin', 'admin@comunication-ltd.test',
        '9de28badf159ca3233cb3cd965e2b53259b20e9d21d12b66fc5bffbf41f6e140',
        '5636a3053af14040a549b24511d134b5'),
    (2, 'demo', 'demo@comunication-ltd.test',
        '8f57025c379314c2cc4c9081ad126928804fab350fd6fbbad791623a0fb7a669',
        '6e6b5e0d00b9d0e41383641707862eee');

INSERT INTO password_history (user_id, password_hash, salt) VALUES
    (1, '9de28badf159ca3233cb3cd965e2b53259b20e9d21d12b66fc5bffbf41f6e140', '5636a3053af14040a549b24511d134b5'),
    (2, '8f57025c379314c2cc4c9081ad126928804fab350fd6fbbad791623a0fb7a669', '6e6b5e0d00b9d0e41383641707862eee');

INSERT INTO customers (first_name, last_name, email, phone, package_id, sector_id, created_by) VALUES
    ('נועה', 'כהן', 'noa.cohen@example.com', '0521234567', 2, 1, 1),
    ('יוסי', 'לוי', 'yossi@levi-tech.co.il', '0547654321', 4, 2, 1);
