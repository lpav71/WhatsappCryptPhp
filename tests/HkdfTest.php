<?php

namespace WhatsAppStreamEncryption\Tests;

use PHPUnit\Framework\TestCase;
use WhatsAppStreamEncryption\Hkdf;

class HkdfTest extends TestCase
{
    public function testHkdfDerivation(): void
    {
        $key    = random_bytes(32);
        $length = 112;
        $info   = 'WhatsApp Image Keys';

        $result = Hkdf::derive($key, $length, $info);

        $this->assertEquals($length, strlen($result));
        $this->assertNotEquals($key, $result);
    }

    public function testDifferentInfoProducesDifferentResults(): void
    {
        $key    = random_bytes(32);
        $length = 112;

        $result1 = Hkdf::derive($key, $length, 'WhatsApp Image Keys');
        $result2 = Hkdf::derive($key, $length, 'WhatsApp Video Keys');

        $this->assertNotEquals($result1, $result2);
    }
}