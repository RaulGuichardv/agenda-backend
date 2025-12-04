<?php
require_once __DIR__ . '/config.php';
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
    echo json_encode(['error' => 'Token inválido']);
    exit;
}

$uid = $payload['uid'];
$data = json_decode(file_get_contents('php://input'), true);
if (!$data) {
    http_response_code(400);
    echo json_encode(['error' => 'No data']);
    exit;
}

$fields = [];
$params = [];
if (isset($data['nombre_de_usuario'])) {
    $fields[] = 'nombre_de_usuario = ?';
    $params[] = $data['nombre_de_usuario'];
}
if (isset($data['password']) && strlen($data['password']) >= 6) {
    $fields[] = 'password = ?';
    $params[] = password_hash($data['password'], PASSWORD_DEFAULT);
}
if (empty($fields)) {
    http_response_code(400);
    echo json_encode(['error' => 'No hay campos a actualizar']);
    exit;
}
$params[] = $uid;
$sql = "UPDATE usuarios SET " . implode(', ', $fields) . " WHERE id = ?";
$stmt = $pdo->prepare($sql);
$stmt->execute($params);
echo json_encode(['message' => 'Perfil actualizado']);
