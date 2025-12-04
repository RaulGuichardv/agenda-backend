<?php
require_once __DIR__ . '/../../config.php';
header('Content-Type: application/json');

if (!isset($_GET['id'])) {
    http_response_code(400);
    echo json_encode(['error' => 'id faltante']);
    exit;
}
$id = (int)$_GET['id'];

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

$uid = $payload['uid'];
$stmt = $pdo->prepare("SELECT usuario_id FROM contactos WHERE id = ?");
$stmt->execute([$id]);
$c = $stmt->fetch();
if (!$c || $c['usuario_id'] != $uid) {
    http_response_code(403);
    echo json_encode(['error' => 'No autorizado']);
    exit;
}

$stmt = $pdo->prepare("DELETE FROM contactos WHERE id = ?");
$stmt->execute([$id]);
echo json_encode(['message' => 'Contacto eliminado']);
