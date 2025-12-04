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

$uid = $payload['uid'];
$q = isset($_GET['q']) ? "%{$_GET['q']}%" : null;

if ($q) {
    $stmt = $pdo->prepare("SELECT * FROM contactos WHERE usuario_id = ? AND (nombre LIKE ? OR apellido LIKE ?) ORDER BY fecha_creacion DESC");
    $stmt->execute([$uid, $q, $q]);
} else {
    $stmt = $pdo->prepare("SELECT * FROM contactos WHERE usuario_id = ? ORDER BY fecha_creacion DESC");
    $stmt->execute([$uid]);
}

$contacts = $stmt->fetchAll();
echo json_encode(['contacts' => $contacts]);
