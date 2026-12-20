<?php

define('DB_DRIVER', 'sqlite');
define('DB_FILENAME', ':memory:');

// Both the isolated container and the native PHP jobs run from Kanboard's root.
$loader = require getcwd().'/vendor/autoload.php';
$loader->addPsr4('Kanboard\\Plugin\\Vault\\', dirname(__DIR__, 2).'/');
