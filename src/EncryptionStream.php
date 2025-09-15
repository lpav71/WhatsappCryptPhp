<?php

namespace WhatsAppStreamEncryption;

use GuzzleHttp\Psr7\StreamDecoratorTrait;
use Psr\Http\Message\StreamInterface;

/**
 * PSR-7 Stream декоратор для шифрования данных
 * Реализует StreamInterface для прозрачного шифрования
 */
class EncryptionStream implements StreamInterface
{
    use StreamDecoratorTrait;

    // Используем трейт для базовой реализации

    private $encrypter;       // Экземпляр шифровальщика
    private $encryptedData;   // Буфер зашифрованных данных
    private $position = 0;    // Текущая позиция в буфере

    /**
     * Конструктор
     */
    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        $this->stream    = $stream;
        $this->encrypter = new StreamEncrypter($stream, $mediaKey, $mediaType);
    }

    /**
     * Читает данные из зашифрованного потока
     */
    public function read($length): string
    {
        // Если данные еще не зашифрованы, шифруем их
        if ($this->encryptedData === null) {
            $this->encryptedData = $this->encrypter->encrypt();
        }

        // Читаем часть данных из буфера
        $data           = substr($this->encryptedData, $this->position, $length);
        $this->position += strlen($data);

        return $data;
    }

    /**
     * Возвращает текущую позицию в потоке
     */
    public function tell(): int
    {
        return $this->position;
    }

    /**
     * Проверяет достигнут ли конец потока
     */
    public function eof(): bool
    {
        return $this->position >= $this->getSize();
    }

    /**
     * Возвращает размер зашифрованных данных
     */
    public function getSize(): ?int
    {
        // Если данные еще не зашифрованы, шифруем для получения размера
        if ($this->encryptedData === null) {
            $this->encryptedData = $this->encrypter->encrypt();
        }

        return strlen($this->encryptedData);
    }

    /**
     * Перемещает указатель на начало потока
     */
    public function rewind(): void
    {
        $this->position = 0;
    }

    /**
     * Генерирует sidecar информацию для стриминга
     * (дополнительная функциональность)
     */
    public function generateSidecar(int $chunkSize = 65536): string
    {
        return $this->encrypter->generateSidecar($chunkSize);
    }

    /**
     * Другие методы StreamInterface наследуются из StreamDecoratorTrait
     */
}