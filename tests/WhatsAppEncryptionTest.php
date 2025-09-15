<?php

namespace WhatsAppStreamEncryption\Tests;

use GuzzleHttp\Psr7\Utils;
use PHPUnit\Framework\TestCase;
use WhatsAppStreamEncryption\DecryptionStream;
use WhatsAppStreamEncryption\EncryptionStream;

class WhatsAppEncryptionTest extends TestCase
{
    /**
     * Основной тест: шифрование и дешифрование должны работать корректно
     */
    public function testEncryptionDecryption(): void
    {
        // Подготавливаем тестовые данные
        $originalData = 'Hello, World! This is a test message for encryption.';
        $mediaKey     = random_bytes(32);

        // Создаем поток с исходными данными
        $originalStream = $this->createStreamFromString($originalData);

        // Шифруем поток
        $encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'DOCUMENT');
        $encryptedData   = $encryptedStream->read($encryptedStream->getSize());

        // Создаем поток с зашифрованными данными
        $encryptedStream = $this->createStreamFromString($encryptedData);

        // Дешифруем поток
        $decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, 'DOCUMENT');
        $decryptedData   = $decryptedStream->read($decryptedStream->getSize());

        // Проверяем что исходные и расшифрованные данные идентичны
        $this->assertEquals($originalData, $decryptedData);
    }

    /**
     * Создает поток из строки данных
     */
    private function createStreamFromString(string $data): \Psr\Http\Message\StreamInterface
    {
        return Utils::streamFor($data);
    }

    /**
     * Тестируем работу со всеми типами медиа
     */
    public function testDifferentMediaTypes(): void
    {
        $mediaTypes   = [
            'IMAGE',
            'VIDEO',
            'AUDIO',
            'DOCUMENT'
        ];
        $originalData = 'Test data for different media types';

        foreach ($mediaTypes as $mediaType) {
            $mediaKey = random_bytes(32);

            // Шифруем
            $originalStream  = $this->createStreamFromString($originalData);
            $encryptedStream = new EncryptionStream($originalStream, $mediaKey, $mediaType);
            $encryptedData   = $encryptedStream->read($encryptedStream->getSize());

            // Дешифруем
            $encryptedStream = $this->createStreamFromString($encryptedData);
            $decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, $mediaType);
            $decryptedData   = $decryptedStream->read($decryptedStream->getSize());

            $this->assertEquals($originalData, $decryptedData, "Failed for media type: $mediaType");
        }
    }

    /**
     * Тестируем обработку ошибок при неверном MAC
     */
    public function testMacValidationFailure(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('MAC validation failed');

        $originalData = 'Test data';
        $mediaKey     = random_bytes(32);

        // Шифруем
        $originalStream  = $this->createStreamFromString($originalData);
        $encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'IMAGE');
        $encryptedData   = $encryptedStream->read($encryptedStream->getSize());

        // Повреждаем данные
        $encryptedData[0] = chr(ord($encryptedData[0]) ^ 0xFF);

        // Пытаемся дешифровать поврежденные данные
        $encryptedStream = $this->createStreamFromString($encryptedData);
        $decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, 'IMAGE');
        $decryptedStream->read(1);
    }

    /**
     * Тестируем работу с большими данными
     */
    public function testLargeData(): void
    {
        // Генерируем 100KB тестовых данных
        $originalData = random_bytes(1024 * 100);
        $mediaKey     = random_bytes(32);

        // Шифруем
        $originalStream  = $this->createStreamFromString($originalData);
        $encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'VIDEO');
        $encryptedData   = $encryptedStream->read($encryptedStream->getSize());

        // Дешифруем
        $encryptedStream = $this->createStreamFromString($encryptedData);
        $decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, 'VIDEO');
        $decryptedData   = $decryptedStream->read($decryptedStream->getSize());

        $this->assertEquals($originalData, $decryptedData);
    }

    /**
     * Тестируем генерацию sidecar
     */
    public function testSidecarGeneration(): void
    {
        $originalData = str_repeat('A', 200000);
        $mediaKey     = random_bytes(32);

        $originalStream  = $this->createStreamFromString($originalData);
        $encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'VIDEO');

        // Генерируем sidecar
        $sidecar = $encryptedStream->generateSidecar(65536);

        // Sidecar должен содержать MAC для каждого чанка
        $expectedSize = ceil(200000 / 65536) * 10;
        $this->assertEquals($expectedSize, strlen($sidecar));
    }
}