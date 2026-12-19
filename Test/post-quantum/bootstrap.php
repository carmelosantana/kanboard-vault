<?php

define('DB_DRIVER', 'sqlite');
define('DB_FILENAME', ':memory:');

$loader = require '/kb/vendor/autoload.php';
$loader->addPsr4('Kanboard\\Plugin\\Vault\\', '/plugins/Vault/');
