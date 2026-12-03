<?php

declare(strict_types=1);

require dirname(__DIR__).'/vendor/autoload.php';

putenv('WP_PHPUNIT__TESTS_CONFIG='.__DIR__.'/wp-tests-config.php');
define('WP_TESTS_CONFIG_FILE_PATH', __DIR__.'/wp-tests-config.php');
define('RUVELO_SECURITY_ALERTS_TESTS', true);

$ruvelo_tests_dir = getenv('WP_PHPUNIT__DIR') ?: dirname(__DIR__).'/vendor/wp-phpunit/wp-phpunit';

require $ruvelo_tests_dir.'/includes/functions.php';

tests_add_filter('muplugins_loaded', static function (): void {
    require dirname(__DIR__).'/ruvelo-security-alerts.php';
});

require $ruvelo_tests_dir.'/includes/bootstrap.php';
