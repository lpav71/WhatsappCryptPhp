<?php

namespace WhatsAppStreamEncryption;

use GuzzleHttp\Psr7\StreamDecoratorTrait;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

/**
 * PSR-7 Stream декоратор для дешифрования данных
 * Реализует StreamInterface для прозрачного дешифрования
 */
class DecryptionStream implements StreamInterface
{
    use StreamDecoratorTrait;

    // Используем трейт для базовой реализации

    private $decrypter;       // Экземпляр дешифровальщика
    private $decryptedData;   // Буфер расшифрованных данных
    private $position = 0;    // Текущая позиция в буфере

    /**
     * Конструктор
     */
    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        $this->stream    = $stream;
        $this->decrypter = new StreamDecrypter($stream, $mediaKey, $mediaType);
    }

    /**
     * Читает данные из дешифрованного потока
     */
    public function read($length): string
    {
        // Если данные еще не дешифрованы, дешифруем их
        if ($this->decryptedData === null) {
            // Сначала проверяем MAC для
            // Сначала проверяем MAC для обеспечения целостности данных
            if (!$this->decrypter->validateMac()) {
                throw new RuntimeException('MAC validation failed - data may be corrupted or tampered with');
            }
            $this->decryptedData = $this->decrypter->decrypt();
        }

        // Читаем часть данных из буфера
        $data           = substr($this->decryptedData, $this->position, $length);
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
     * Возвращает размер расшифрованных данных
     */
    public function getSize(): ?int
    {
        // Если данные еще не дешифрованы, дешифруем для получения размера
        if ($this->decryptedData === null) {
            if (!$this->decrypter->validateMac()) {
                throw new RuntimeException('MAC validation failed');
            }
            $this->decryptedData = $this->decrypter->decrypt();
        }

        return strlen($this->decryptedData);
    }

    /**
     * Перемещает указатель на начало потока
     */
    public function rewind(): void
    {
        $this->position = 0;
    }

    /**
     * Другие методы StreamInterface наследуются из StreamDecoratorTrait
     * seek(), isSeekable(), isWritable(), write(), etc.
     */
}