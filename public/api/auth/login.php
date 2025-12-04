<?php
require_once __DIR__ . '/../../config.php';
header('Content-Type: application/json');

$data = json_decode(file_get_contents('php://input'), true);
if (!$data || !isset($data['nombre_de_usuario']) || !isset($data['password'])) {
    http_response_code(400);
    echo json_encode(['error' => 'Credenciales faltantes']);
    exit;
}

$username = $data['nombre_de_usuario'];
$password = $data['password'];

$stmt = $pdo->prepare("SELECT id, password FROM usuarios WHERE nombre_de_usuario = ?");
$stmt->execute([$username]);
$user = $stmt->fetch();

if (!$user || !password_verify($password, $user['password'])) {
    http_response_code(401);
    echo json_encode(['error' => 'Usuario o contraseña incorrectos']);
    exit;
}

$expiry = time() + 3600; // 1 hora
$payload = ['uid' => (int)$user['id'], 'exp' => $expiry];
$token = create_jwt($payload);

$stmt = $pdo->prepare("UPDATE usuarios SET token = ? WHERE id = ?");
$stmt->execute([$token, $user['id']]);

echo json_encode(['token' => $token, 'exp' => $expiry]);
