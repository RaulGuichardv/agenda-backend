<?php
require_once __DIR__ . '/../../config.php';
header('Content-Type: application/json');

$token = get_bearer_token();
if (!$token) {
    http_response_code(401);
    echo json_encode(['error' => 'No token']);
    exit;
}
$payload = verify_jwt($token);
if (!$payload) {
    http_response_code(401);
    echo json_encode(['error' => 'Token inválido o expirado']);
    exit;
}

$data = json_decode(file_get_contents('php://input'), true);
if (!$data || empty($data['nombre']) || empty($data['telefono'])) {
    http_response_code(400);
    echo json_encode(['error' => 'Nombre y telefono son obligatorios']);
    exit;
}

$uid = $payload['uid'];
$stmt = $pdo->prepare("INSERT INTO contactos (usuario_id, nombre, apellido, telefono, email, direccion, notas) VALUES (?, ?, ?, ?, ?, ?, ?)");
$stmt->execute([
    $uid,
    $data['nombre'],
    $data['apellido'] ?? null,
    $data['telefono'],
    $data['email'] ?? null,
    $data['direccion'] ?? null,
    $data['notas'] ?? null
]);

$insertedId = $pdo->lastInsertId();
echo json_encode(['message' => 'Contacto creado', 'id' => $insertedId]);
