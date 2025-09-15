<?php

namespace WhatsAppStreamEncryption;

use Psr\Http\Message\StreamInterface;

/**
 * Класс для шифрования потоков данных по алгоритму WhatsApp
 * Реализует весь процесс шифрования: HKDF, AES-CBC, HMAC
 */
class StreamEncrypter
{
    private $mediaKey;    // Исходный медиа-ключ (32 байта)
    private $mediaType;   // Тип медиа: IMAGE, VIDEO, AUDIO, DOCUMENT
    private $cipherKey;   // Ключ для AES шифрования (32 байта)
    private $macKey;      // Ключ для HMAC (32 байта)
    private $iv;          // Вектор инициализации (16 байт)
    private $stream;      // Исходный поток для шифрования

    /**
     * Конструктор
     *
     * @param StreamInterface $stream Исходный поток данных
     * @param string $mediaKey Ключ шифрования (32 байта)
     * @param string $mediaType Тип медиа-контента
     */
    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        $this->stream    = $stream;
        $this->mediaKey  = $mediaKey;
        $this->mediaType = $mediaType;
        $this->initializeKeys();
    }

    /**
     * Инициализирует производные ключи using HKDF
     */
    private function initializeKeys(): void
    {
        // Получаем информационную строку для конкретного типа медиа
        $info = $this->getApplicationInfo();
        // Расширяем ключ до 112 байт using HKDF
        $mediaKeyExpanded = Hkdf::derive($this->mediaKey, 112, $info);

        // Разделяем расширенный ключ на компоненты:
        $this->iv        = substr($mediaKeyExpanded, 0, 16);         // Первые 16 байт - IV
        $this->cipherKey = substr($mediaKeyExpanded, 16, 32);        // Следующие 32 байта - ключ шифрования
        $this->macKey    = substr($mediaKeyExpanded, 48, 32);        // Следующие 32 байта - ключ MAC
        // Оставшиеся 32 байта (refKey) не используются
    }

    /**
     * Возвращает информационную строку для HKDF based on media type
     */
    private function getApplicationInfo(): string
    {
        $infoMap = [
            'IMAGE'    => 'WhatsApp Image Keys',
            'VIDEO'    => 'WhatsApp Video Keys',
            'AUDIO'    => 'WhatsApp Audio Keys',
            'DOCUMENT' => 'WhatsApp Document Keys',
        ];

        // Возвращаем соответствующую строку или default для документов
        return $infoMap[strtoupper($this->mediaType)] ?? 'WhatsApp Document Keys';
    }

    /**
     * Шифрует весь поток данных
     *
     * @return string Зашифрованные данные с добавленным MAC
     */
    public function encrypt(): string
    {
        $iv        = $this->iv;
        $encrypted = '';

        // Читаем и шифруем весь поток данных
        $this->stream->rewind();
        while (!$this->stream->eof()) {
            $data = $this->stream->read(8192); // Читаем блоками по 8KB
            if ($data !== '') {
                $encrypted .= $data;
            }
        }

        // Добавляем padding согласно PKCS#7
        $blockSize = 16;
        $padding   = $blockSize - (strlen($encrypted) % $blockSize);
        $encrypted .= str_repeat(chr($padding), $padding);

        // Шифруем using AES-256-CBC
        $encrypted = openssl_encrypt($encrypted, 'AES-256-CBC', $this->cipherKey, OPENSSL_RAW_DATA, $iv);

        // Вычисляем MAC для проверки целостности
        $dataToSign = $iv . $encrypted; // IV + зашифрованные данные
        $fullMac    = hash_hmac('sha256', $dataToSign, $this->macKey, true);
        $mac        = substr($fullMac, 0, 10); // Берем только первые 10 байт

        // Возвращаем зашифрованные данные + MAC
        return $encrypted . $mac;
    }

    /**
     * Генерирует sidecar информацию для стриминга
     * Подписывает каждые 64KB чанки данных
     *
     * @param int $chunkSize Размер чанка (по умолчанию 64KB)
     * @return string Sidecar данные
     */
    public function generateSidecar(int $chunkSize = 65536): string
    {
        $sidecar     = '';
        $offset      = 0;
        $totalLength = $this->stream->getSize();

        $this->stream->rewind();

        // Обрабатываем файл по чанкам
        while ($offset < $totalLength) {
            $chunk       = $this->stream->read($chunkSize);
            $chunkLength = strlen($chunk);

            if ($chunkLength > 0) {
                // Подписываем IV + чанк данных
                $dataToSign = $this->iv . $chunk;
                $fullMac    = hash_hmac('sha256', $dataToSign, $this->macKey, true);
                // Добавляем только первые 10 байт MAC
                $sidecar .= substr($fullMac, 0, 10);
            }

            $offset += $chunkLength;
        }

        return $sidecar;
    }
}