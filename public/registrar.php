<?php
require_once __DIR__ . '/config.php';
header('Content-Type: application/json');

$data = json_decode(file_get_contents('php://input'), true);
if (!$data || !isset($data['nombre_de_usuario']) || !isset($data['password'])) {
    http_response_code(400);
    echo json_encode(['error' => 'Datos incompletos']);
    exit;
}

$username = trim($data['nombre_de_usuario']);
$pass = $data['password'];

if (strlen($username) < 3 || strlen($pass) < 6) {
    http_response_code(400);
    echo json_encode(['error' => 'Usuario o contraseña demasiado cortos']);
    exit;
}

$stmt = $pdo->prepare("SELECT id FROM usuarios WHERE nombre_de_usuario = ?");
$stmt->execute([$username]);
if ($stmt->fetch()) {
    http_response_code(409);
    echo json_encode(['error' => 'Usuario ya existe']);
    exit;
}

$hash = password_hash($pass, PASSWORD_DEFAULT);
$stmt = $pdo->prepare("INSERT INTO usuarios (nombre_de_usuario, password) VALUES (?, ?)");
$stmt->execute([$username, $hash]);

echo json_encode(['message' => 'Usuario registrado correctamente']);
