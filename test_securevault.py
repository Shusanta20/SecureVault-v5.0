"""Automated regression tests of the production cryptographic functions."""
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import securevault as sv

PASSWORD = "correct horse battery staple! 2026"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.src = self.root / "input.bin"
        self.src.write_bytes(os.urandom(sv.CHUNK_SIZE + 37))
        self.enc = self.root / "input.bin.svault"
        self.out = self.root / "restored.bin"

    def encrypt(self):
        return sv.encrypt_file(self.src, self.enc, PASSWORD)

    def no_staging(self):
        self.assertEqual(list(self.root.glob(".securevault-*.part")), [])

    def test_multichunk_roundtrip_and_fingerprint(self):
        result = self.encrypt()
        restored = sv.decrypt_file(self.enc, self.out, PASSWORD)
        verified = sv.verify_file(self.enc, PASSWORD)
        self.assertEqual(self.src.read_bytes(), self.out.read_bytes())
        self.assertEqual(result.sha256, hashlib.sha256(self.enc.read_bytes()).hexdigest())
        self.assertEqual(restored.sha256, result.sha256)
        self.assertEqual(verified.sha256, result.sha256)
        self.assertIsNone(verified.output)
        self.no_staging()

    def test_empty_file(self):
        self.src.write_bytes(b"")
        self.encrypt()
        sv.decrypt_file(self.enc, self.out, PASSWORD)
        self.assertEqual(self.out.read_bytes(), b"")
        self.no_staging()

    def test_wrong_password_no_plaintext_output(self):
        self.encrypt()
        with self.assertRaises(sv.VaultError):
            sv.decrypt_file(self.enc, self.out, "incorrect password")
        self.assertFalse(self.out.exists())
        self.no_staging()

    def test_ciphertext_header_tag_tampering(self):
        self.encrypt()
        valid = self.enc.read_bytes()
        for pos in (0, len(sv.MAGIC), sv.HEADER_SIZE - 1, sv.HEADER_SIZE + 2, len(valid)-1):
            with self.subTest(position=pos):
                damaged = bytearray(valid)
                damaged[pos] ^= 1
                self.enc.write_bytes(damaged)
                with self.assertRaises(sv.VaultError):
                    sv.decrypt_file(self.enc, self.out, PASSWORD)
                self.assertFalse(self.out.exists())
                self.no_staging()

    def test_truncation_and_append(self):
        self.encrypt()
        valid = self.enc.read_bytes()
        for bad in (valid[:7], valid[:-1], valid + b"x"):
            self.enc.write_bytes(bad)
            with self.assertRaises(sv.VaultError):
                sv.verify_file(self.enc, PASSWORD)
        self.no_staging()

    def test_random_salt_nonce_and_independent_aesgcm(self):
        a = self.encrypt()
        b = sv.encrypt_file(self.src, self.enc, PASSWORD)
        self.assertNotEqual(a.output, b.output)
        content = a.output.read_bytes()
        other = b.output.read_bytes()
        self.assertNotEqual(content[:sv.HEADER_SIZE], other[:sv.HEADER_SIZE])
        header = content[:sv.HEADER_SIZE]
        salt = header[len(sv.MAGIC):len(sv.MAGIC) + sv.SALT_SIZE]
        nonce = header[-sv.NONCE_SIZE:]
        self.assertEqual(AESGCM(sv.derive_key(PASSWORD, salt)).decrypt(nonce, content[sv.HEADER_SIZE:], header), self.src.read_bytes())

    def test_legacy_compatibility(self):
        key, nonce = os.urandom(32), os.urandom(12)
        self.enc.write_bytes(nonce + AESGCM(key).encrypt(nonce, self.src.read_bytes(), None))
        key_file = self.root / "master.key"
        key_file.write_bytes(key)
        legacy = sv.read_legacy_key(key_file)
        sv.decrypt_file(self.enc, self.out, legacy_key=legacy)
        self.assertEqual(self.out.read_bytes(), self.src.read_bytes())
        self.assertEqual(sv.verify_file(self.enc, legacy_key=legacy).sha256, sv.sha256_file(self.enc))
        with self.assertRaises(sv.VaultError):
            sv.verify_file(self.enc, legacy_key=os.urandom(32))
        with self.assertRaises(sv.VaultError):
            sv.verify_file(self.enc, PASSWORD)
        self.assertEqual(key_file.read_bytes(), key)

    def test_invalid_legacy_key_is_not_replaced(self):
        key = self.root / "master.key"
        key.write_bytes(b"bad")
        with self.assertRaises(sv.VaultError):
            sv.read_legacy_key(key)
        self.assertEqual(key.read_bytes(), b"bad")

    def test_no_overwrite_success_or_failure(self):
        self.enc.write_bytes(b"existing ciphertext")
        new = self.encrypt().output
        self.assertEqual(self.enc.read_bytes(), b"existing ciphertext")
        self.out.write_bytes(b"existing plaintext")
        with self.assertRaises(sv.VaultError):
            sv.decrypt_file(new, self.out, "incorrect password")
        restored = sv.decrypt_file(new, self.out, PASSWORD)
        self.assertNotEqual(restored.output, self.out)
        self.assertEqual(self.out.read_bytes(), b"existing plaintext")
        self.assertEqual(restored.output.read_bytes(), self.src.read_bytes())
        self.no_staging()

    def test_cancel_encrypt_and_decrypt(self):
        cancel = threading.Event()
        def stop(done, total):
            if done:
                cancel.set()
        with self.assertRaises(sv.Cancelled):
            sv.encrypt_file(self.src, self.enc, PASSWORD, stop, cancel)
        self.assertFalse(self.enc.exists())
        self.no_staging()
        cancel.clear()
        self.encrypt()
        with self.assertRaises(sv.Cancelled):
            sv.decrypt_file(self.enc, self.out, PASSWORD, progress=stop, cancel=cancel)
        self.assertFalse(self.out.exists())
        self.no_staging()

    def test_folder_filters_and_audit(self):
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "document.txt").write_bytes(b"data")
        (nested / "old.enc").write_bytes(b"legacy")
        (nested / ".securevault-abandoned.part").write_bytes(b"part")
        self.assertIn(nested / "document.txt", sv.collect_files(self.root, "Encrypt"))
        self.assertEqual(sv.collect_files(self.root, "Legacy decrypt"), [nested / "old.enc"])
        audit = sv.AuditLog(self.root / "log.db")
        r = sv.Result(None, "a" * 64, 12)
        audit.add("Verify", "=1+1", "SUCCESS", r)
        self.assertEqual(len(audit.rows("verify")), 1)
        self.assertFalse(audit.rows("unmatched"))
        csv_path = sv.export_csv(self.root / "audit.csv", audit.rows())
        self.assertIn("'=1+1", csv_path.read_text(encoding="utf-8-sig"))
        self.no_staging()

    def test_weak_password_rejected(self):
        with self.assertRaises(sv.VaultError):
            sv.encrypt_file(self.src, self.enc, "short")
        self.assertFalse(self.enc.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
