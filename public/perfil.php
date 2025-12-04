<?php
require_once __DIR__ . '/config.php';
header('Content-Type: application/json');

$token = get_bearer_token();
if (!$token) {
    http_response_code(401);
    echo json_encode(['error' => 'No token enviado']);
    exit;
}
$payload = verify_jwt($token);
if (!$payload) {
    http_response_code(401);
    echo json_encode(['error' => 'Token inválido o expirado']);
    exit;
}

$uid = $payload['uid'];
$stmt = $pdo->prepare("SELECT id, nombre_de_usuario, fecha_registro FROM usuarios WHERE id = ?");
$stmt->execute([$uid]);
$user = $stmt->fetch();
if (!$user) {
    http_response_code(404);
    echo json_encode(['error' => 'Usuario no encontrado']);
    exit;
}
echo json_encode(['user' => $user]);
