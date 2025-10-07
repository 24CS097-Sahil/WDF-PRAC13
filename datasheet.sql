-- Create database
CREATE DATABASE IF NOT EXISTS auth_demo;

-- Use the database
USE auth_demo;

-- Create table for storing user details securely
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(150) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Optional: Insert one sample record (for testing login)
INSERT INTO users (name, email, password_hash)
VALUES ('Test User', 'test@example.com', 
        '$2y$10$X5nEk5gMoqm7mhwQni5FwOAWYyIzqNGrxV6TxQFzN6jmx3RacLUbO'); 
-- password for this user: test123
