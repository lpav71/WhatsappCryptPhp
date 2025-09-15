<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, user-scalable=no, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="ie=edge">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js" integrity="sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz" crossorigin="anonymous"></script>
    <title>Image Encrypt/Decrypt</title>
</head>
<body>

<?php

require_once 'vendor/autoload.php';

use GuzzleHttp\Psr7\Utils;
use WhatsAppStreamEncryption\DecryptionStream;
use WhatsAppStreamEncryption\EncryptionStream;

// ================== ШИФРОВАНИЕ ==================
echo "🔐 ШИФРОВАНИЕ WhatsApp Media<br>";
echo str_repeat("=", 50) . "<br><br>";

$originalImage = 'image.jpg';
$mediaKey      = random_bytes(32); // Сохраняем этот ключ!

echo "📁 Исходный файл: $originalImage<br>";
echo "🔑 Сгенерирован ключ шифрования: " . strlen($mediaKey) . " байт<br><br>";

echo "🔄 Шифруем данные...<br>";

// Шифруем
$originalStream  = Utils::streamFor(fopen($originalImage, 'r'));
$encryptedStream = new EncryptionStream($originalStream, $mediaKey, 'IMAGE');
$encryptedData   = $encryptedStream->read($encryptedStream->getSize());

// Сохраняем зашифрованные данные
file_put_contents('encrypted.bin', $encryptedData);
$originalSize  = filesize($originalImage);
$encryptedSize = strlen($encryptedData);

echo "✅ Зашифрованные данные сохранены в: encrypted.bin<br>";
echo "   📊 Размер исходного файла: " . number_format($originalSize) . " байт<br>";
echo "   📊 Размер зашифрованного файла: " . number_format($encryptedSize) . " байт<br>";
echo "   📈 Разница: " . number_format($encryptedSize - $originalSize) . " байт (padding + MAC)<br><br>";

// ================== ДЕШИФРОВАНИЕ ==================
echo "🔓 ДЕШИФРОВАНИЕ WhatsApp Media<br>";
echo str_repeat("=", 50) . "<br><br>";

echo "🔄 Дешифруем данные...<br>";

// Дешифруем
$encryptedStream = Utils::streamFor(fopen('encrypted.bin', 'r'));
$decryptedStream = new DecryptionStream($encryptedStream, $mediaKey, 'IMAGE');
$decryptedData   = $decryptedStream->read($decryptedStream->getSize());

// Сохраняем расшифрованные данные
file_put_contents('decrypted_image.jpg', $decryptedData);
$decryptedSize = strlen($decryptedData);

echo "✅ Расшифрованные данные сохранены в: decrypted_image.jpg<br>";
echo "   📊 Размер расшифрованного файла: " . number_format($decryptedSize) . " байт<br><br>";

// ================== ПРОВЕРКА ==================
echo "✅ ПРОВЕРКА ЦЕЛОСТНОСТИ ДАННЫХ<br>";
echo str_repeat("=", 50) . "<br><br>";

// Сравниваем с оригиналом
$originalData = file_get_contents($originalImage);
if ($originalData === $decryptedData) {
    echo "🎉 УСПЕХ: Расшифрованный файл идентичен оригиналу!<br>";
} else {
    echo "❌ ОШИБКА: Файлы различаются!<br>";
    echo "   🔸 SHA256 оригинала: " . hash('sha256', $originalData) . "<br>";
    echo "   🔸 SHA256 расшифрованного: " . hash('sha256', $decryptedData) . "<br>";
}

// Проверяем что это валидный JPEG
echo "<br>🔍 ПРОВЕРКА ФОРМАТА JPEG:<br>";

$imageType = exif_imagetype('decrypted_image.jpg');
if ($imageType === IMAGETYPE_JPEG) {
    echo "   ✅ Файл является валидным JPEG изображением<br>";

    // Дополнительная информация о изображении
    $imageInfo = getimagesize('decrypted_image.jpg');
    echo "   📐 Размеры изображения: " . $imageInfo[0] . " × " . $imageInfo[1] . " px<br>";
    echo "   🏷️  MIME-тип: " . $imageInfo['mime'] . "<br>";
} else {
    echo "   ❌ Файл не является валидным JPEG изображением<br>";
    echo "   🔸 Определенный тип: ";

    switch ($imageType) {
        case IMAGETYPE_GIF:
            echo "GIF";
            break;
        case IMAGETYPE_PNG:
            echo "PNG";
            break;
        case IMAGETYPE_BMP:
            echo "BMP";
            break;
        case false:
            echo "Неизвестный/поврежденный";
            break;
        default:
            echo "Другой (" . $imageType . ")";
            break;
    }
    echo "<br>";
}

// ================== ИНФОРМАЦИЯ О КЛЮЧЕ ==================
echo "<br>🔑 ИНФОРМАЦИЯ О КЛЮЧЕ ШИФРОВАНИЯ<br>";
echo str_repeat("=", 50) . "<br><br>";

$keyHex = bin2hex($mediaKey);
echo "   Ключ в HEX-формате: $keyHex<br>";
echo "   Длина ключа: " . strlen($mediaKey) . " байт (" . (strlen($mediaKey) * 8) . " бит)<br><br>";

echo "💡 СОХРАНИТЕ ЭТОТ КЛЮЧ! Без него невозможно дешифрование.<br>";

// ================== СТАТИСТИКА ==================
echo "<br>📊 СТАТИСТИКА ОБРАБОТКИ<br>";
echo str_repeat("=", 50) . "<br><br>";

echo "   📁 Исходный файл: " . number_format($originalSize) . " байт<br>";
echo "   🔐 Зашифрованный файл: " . number_format($encryptedSize) . " байт<br>";
echo "   🔓 Расшифрованный файл: " . number_format($decryptedSize) . " байт<br>";
echo "   📈 Overhead (доп. данные): " . number_format($encryptedSize - $originalSize) . " байт<br>";

$overheadPercent = round(($encryptedSize - $originalSize) / $originalSize * 100, 2);
echo "   📈 Overhead: " . $overheadPercent . "%<br><br>";

echo "✅ ОБРАБОТКА ЗАВЕРШЕНА УСПЕШНО!<br>";
echo str_repeat("🎯", 25) . "<br>";
?>

</body>
</html>