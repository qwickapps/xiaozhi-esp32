"""Static contract tests for the Momo-enabled AiPi-Lite firmware variant."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class MomoAiPiLiteTest(unittest.TestCase):
    def test_aipi_uses_momo_public_and_correct_lan_enrollment_urls(self):
        kconfig = (ROOT / "main" / "Kconfig.projbuild").read_text()
        self.assertIn('default "https://momo-voice.qwickapps.com/xiaozhi/ota/" if MOMO_DEVICE_AUTH', kconfig)
        self.assertIn('default "http://192.168.86.56:8003/xiaozhi/ota/"', kconfig)

    def test_ota_enrollment_is_private_and_signed_requests_use_device_key(self):
        source = (ROOT / "main" / "ota.cc").read_text()
        self.assertIn('http->SetHeader("X-Momo-Enroll", "1")', source)
        self.assertIn('AddMomoSignature(*http, SystemInfo::GetMacAddress(), board.GetUuid())', source)
        self.assertIn('UpdateMomoClockFromResponse(denial)', source)
        self.assertIn('momo_key_store_hex(secret->valuestring', source)

    def test_aipi_hello_declares_the_explicit_speaker_profile(self):
        source = (ROOT / "main" / "protocols" / "websocket_protocol.cc").read_text()
        for value in ('"speaker"', '"AiPi Life"', '"buttons"', '"screen"', '"cards"'):
            self.assertIn(value, source)


if __name__ == "__main__":
    unittest.main()