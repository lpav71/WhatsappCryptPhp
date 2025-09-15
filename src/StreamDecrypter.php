<?php

namespace WhatsAppStreamEncryption;

use Psr\Http\Message\StreamInterface;
use RuntimeException;

/**
 * Класс для дешифрования потоков данных по алгоритму WhatsApp
 * Реализует проверку MAC и расшифрование AES-CBC
 */
class StreamDecrypter
{
    private $mediaKey;        // Исходный медиа-ключ
    private $mediaType;       // Тип медиа
    private $cipherKey;       // Ключ для AES дешифрования
    private $macKey;          // Ключ для проверки MAC
    private $iv;              // Вектор инициализации
    private $stream;          // Зашифрованный поток
    private $encryptedData;   // Зашифрованные данные (без MAC)
    private $mac;             // MAC подпись (10 байт)

    /**
     * Конструктор
     */
    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        $this->stream    = $stream;
        $this->mediaKey  = $mediaKey;
        $this->mediaType = $mediaType;
        $this->initializeKeys();
        $this->readEncryptedData();
    }

    /**
     * Инициализирует производные ключи using HKDF
     */
    private function initializeKeys(): void
    {
        $info             = $this->getApplicationInfo();
        $mediaKeyExpanded = Hkdf::derive($this->mediaKey, 112, $info);

        $this->iv        = substr($mediaKeyExpanded, 0, 16);
        $this->cipherKey = substr($mediaKeyExpanded, 16, 32);
        $this->macKey    = substr($mediaKeyExpanded, 48, 32);
    }

    /**
     * Возвращает информационную строку для HKDF
     */
    private function getApplicationInfo(): string
    {
        $infoMap = [
            'IMAGE'    => 'WhatsApp Image Keys',
            'VIDEO'    => 'WhatsApp Video Keys',
            'AUDIO'    => 'WhatsApp Audio Keys',
            'DOCUMENT' => 'WhatsApp Document Keys',
        ];

        return $infoMap[strtoupper($this->mediaType)] ?? 'WhatsApp Document Keys';
    }

    /**
     * Читает и разделяет зашифрованные данные
     */
    private function readEncryptedData(): void
    {
        $this->stream->rewind();
        $encryptedData = '';

        // Читаем весь зашифрованный поток
        while (!$this->stream->eof()) {
            $data = $this->stream->read(8192);
            if ($data !== '') {
                $encryptedData .= $data;
            }
        }

        // Разделяем на зашифрованные данные и MAC
        // MAC занимает последние 10 байт
        $this->encryptedData = substr($encryptedData, 0, -10);
        $this->mac           = substr($encryptedData, -10);
    }

    /**
     * Дешифрует данные
     *
     * @return string Расшифрованные данные
     * @throws RuntimeException Если MAC невалиден
     */
    public function decrypt(): string
    {
        if (!$this->validateMac()) {
            throw new RuntimeException('MAC validation failed - data may be corrupted or tampered with');
        }

        // Дешифруем using AES-256-CBC
        $decrypted = openssl_decrypt(
            $this->encryptedData,
            'AES-256-CBC',
            $this->cipherKey,
            OPENSSL_RAW_DATA,
            $this->iv
        );

        // Удаляем padding PKCS#7
        $padding = ord($decrypted[strlen($decrypted) - 1]);
        // Проверяем что padding валиден
        if ($padding > 0 && $padding <= 16) {
            return substr($decrypted, 0, -$padding);
        }

        return $decrypted; // Если padding не обнаружен, возвращаем как есть
    }

    /**
     * Проверяет MAC для валидации целостности данных
     *
     * @return bool True если MAC верный, false если нет
     */
    public function validateMac(): bool
    {
        $dataToSign    = $this->iv . $this->encryptedData;
        $calculatedMac = hash_hmac('sha256', $dataToSign, $this->macKey, true);
        $truncatedMac  = substr($calculatedMac, 0, 10);

        // Используем hash_equals для защиты от timing attacks
        return hash_equals($truncatedMac, $this->mac);
    }
}