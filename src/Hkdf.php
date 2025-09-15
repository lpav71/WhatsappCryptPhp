<?php

namespace WhatsAppStreamEncryption;

/**
 * Реализация HKDF (HMAC-based Key Derivation Function)
 * для расширения ключей согласно стандарту WhatsApp
 */
class Hkdf
{
    /**
     * Расширяет ключ using HKDF с SHA-256
     *
     * @param string $key Исходный ключ (32 байта)
     * @param int $length Желаемая длина расширенного ключа
     * @param string $info Контекстная информация для диверсификации
     * @return string Расширенный ключ
     */
    public static function derive(string $key, int $length, string $info = ''): string
    {
        // Длина хэша SHA-256
        $hashLength = 32;
        // Вычисляем количество необходимых блоков
        $blocks = ceil($length / $hashLength);

        // Extract phase: получаем псевдо-случайный ключ (PRK)
        // Используем salt из нулей как указано в спецификации WhatsApp
        $prk = hash_hmac('sha256', $key, "\0" . str_repeat("\0", 32), true);

        $t      = '';       // Текущий блок T(i)
        $result = '';       // Итоговый результат

        // Expand phase: генерируем необходимое количество блоков
        for ($i = 1; $i <= $blocks; $i++) {
            // T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
            $t      = hash_hmac('sha256', $t . $info . chr($i), $prk, true);
            $result .= $t;
        }

        // Возвращаем только необходимое количество байт
        return substr($result, 0, $length);
    }
}