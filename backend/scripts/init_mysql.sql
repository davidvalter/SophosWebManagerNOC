-- Sophos Web Manager — Bootstrap SQL for local MySQL / MariaDB (Task 1.1)
-- Execute manually only when initializing the local database service:
--   mariadb < backend/scripts/init_mysql.sql
-- IMPORTANT: Replace 'CHANGE_ME' before running in any environment.

CREATE DATABASE IF NOT EXISTS sophos_manager
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'sophos_app'@'127.0.0.1'
    IDENTIFIED BY 'CHANGE_ME';

CREATE USER IF NOT EXISTS 'sophos_app'@'localhost'
    IDENTIFIED BY 'CHANGE_ME';

GRANT ALL PRIVILEGES ON sophos_manager.* TO 'sophos_app'@'127.0.0.1';
GRANT ALL PRIVILEGES ON sophos_manager.* TO 'sophos_app'@'localhost';

FLUSH PRIVILEGES;
