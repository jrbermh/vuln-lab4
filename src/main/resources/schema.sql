CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    password VARCHAR(50),
    role VARCHAR(20)
);

INSERT INTO users (username, password, role) VALUES ('admin', 'SuperSecret123', 'ADMIN');
INSERT INTO users (username, password, role) VALUES ('juan', '123456', 'USER');
