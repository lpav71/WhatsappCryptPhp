# WhatsApp Stream Encryption

Пакет для шифрования и дешифрования PSR-7 потоков по алгоритмам WhatsApp.

## Установка

```bash
composer require lpav71/whatsapp-stream-encryption
````

## Тестирование

```bash
composer test
```

## Использование

### Шифрование

```php
use WhatsAppStreamEncryption\EncryptionStream;
use GuzzleHttp\Psr7\Utils;

$originalStream = Utils::streamFor(fopen('image.jpg', 'r'));
$mediaKey = random_bytes(32); // или существующий ключ

$encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'IMAGE');
$encryptedData = $encryptedStream->read($encryptedStream->getSize());

// Для стриминга видео/аудио
$sidecar = $encryptedStream->generateSidecar();
```

### Дешифрование

```php
use WhatsAppStreamEncryption\DecryptionStream;

$encryptedStream = new Stream(fopen('encrypted.bin', 'r'));
$decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, 'IMAGE');
$decryptedData = $decryptedStream->read($decryptedStream->getSize());
```
