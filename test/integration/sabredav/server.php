<?php
// Minimal SabreDAV server for the integration tests.
//
//   /dav/       the tree, no authentication
//   /dav-auth/  the same tree behind HTTP Basic (user test, password test)

require __DIR__ . '/vendor/autoload.php';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (strpos($path, '/dav-auth/') === 0 || $path === '/dav-auth') {
    $base = '/dav-auth/';
    $auth = true;
} elseif (strpos($path, '/dav/') === 0 || $path === '/dav') {
    $base = '/dav/';
    $auth = false;
} else {
    http_response_code(404);
    return;
}

$server = new Sabre\DAV\Server(new Sabre\DAV\FS\Directory('/srv/tree'));
$server->setBaseUri($base);
if ($auth) {
    $backend = new Sabre\DAV\Auth\Backend\BasicCallBack(function ($user, $pass) {
        return $user === 'test' && $pass === 'test';
    });
    $server->addPlugin(new Sabre\DAV\Auth\Plugin($backend, 'sabre/dav'));
}
$server->exec();
