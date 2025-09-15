# Установка зависимостей (включая dev-зависимости)
composer install

# Запуск всех тестов
composer test

# Альтернативные команды
phpunit tests/WhatsAppEncryptionTest.php
composer test-all
composer test-coverage  # С генерацией отчета о покрытии