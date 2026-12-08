<?php
// CLI driver for AVideo's installer. install/install.php hardcodes databaseHost=localhost,
// which cannot reach the MariaDB container, so set $_POST here and include the same checker.
require_once '/var/www/html/objects/functions.php';
if (!isCommandLineInterface()) {
    fwrite(STDERR, "CLI only\n");
    exit(1);
}
if (file_exists('/var/www/html/videos/configuration.php')) {
    fwrite(STDERR, "configuration.php already exists\n");
    exit(2);
}
if ($argc < 8) {
    fwrite(STDERR, "usage: install_avideo.php <site-url> <db-host> <db-user> <db-pass> <db-name> <contact-email> <admin-pass>\n");
    exit(3);
}
$url = rtrim($argv[1], '/') . '/';
$_POST = [
    'systemRootPath' => '/var/www/html/',
    'databaseHost' => $argv[2],
    'databaseUser' => $argv[3],
    'databasePass' => $argv[4],
    'databasePort' => '3306',
    'databaseName' => $argv[5],
    'createTables' => '2',
    'contactEmail' => $argv[6],
    'systemAdminPass' => $argv[7],
    'mainLanguage' => 'en_US',
    'webSiteTitle' => 'AVideo Lab',
    'webSiteRootURL' => $url,
    'salt' => bin2hex(random_bytes(16)),
];
include '/var/www/html/install/checkConfiguration.php';
