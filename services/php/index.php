<?php
// PHP colour service: answers every request with {lang, color, host}.
// Run as the router script of PHP's built-in server: php -S 0.0.0.0:8080 index.php
header('Content-Type: application/json');
echo json_encode([
    'lang' => 'php',
    'color' => '#777BB4',
    'host' => gethostname(),
]);
