<?php
declare(strict_types=1);

/**
 * PHPUnit bootstrap — loads the application exactly the way the web entry
 * points do, so the tests exercise the real autoloader and configuration.
 *
 * Run the suite with:  vendor/bin/phpunit   (or: composer test)
 */

require dirname(__DIR__) . '/app/bootstrap.php';
