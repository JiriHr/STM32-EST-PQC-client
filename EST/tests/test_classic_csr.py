"""Independent PKCS#10 encoder check; requires a host C compiler and cryptography."""
from ctypes import CDLL, POINTER, byref, c_char_p, c_size_t, c_void_p, create_string_buffer
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


class ClassicCSR(unittest.TestCase):
    def test_independent_signature_and_integer_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp) / "csr.so"
            src = Path(__file__).resolve().parents[1] / "Core/EST/csr_gen.c"
            subprocess.run(["cc", "-fPIC", "-shared", "-DEST_TARGET_PROFILE=EST_TARGET_LAMASSU_ECDSA",
                            str(src), "-o", str(lib)], check=True)
            csr = CDLL(str(lib))
            csr.csr_build_certification_request_info.argtypes = [
                c_char_p, c_void_p, c_size_t, c_void_p, c_size_t, POINTER(c_size_t)]
            csr.csr_assemble.argtypes = [c_void_p, c_size_t, c_void_p, c_size_t,
                                         c_void_p, c_size_t, POINTER(c_size_t)]
            key = ec.generate_private_key(ec.SECP256R1())
            pub = key.public_key().public_bytes(serialization.Encoding.X962,
                                                 serialization.PublicFormat.UncompressedPoint)
            out = create_string_buffer(512)
            length = c_size_t()
            self.assertEqual(csr.csr_build_certification_request_info(
                b"device-02", pub, len(pub), out, len(out), byref(length)), 0)
            cri = out.raw[:length.value]
            sig = key.sign(cri, ec.ECDSA(hashes.SHA256()))
            for r, s in (utils.decode_dss_signature(sig), (1, 128), (1 << 255, (1 << 256) - 1)):
                raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
                self.assertEqual(csr.csr_assemble(cri, len(cri), raw, len(raw), out, len(out), byref(length)), 0)
                parsed = x509.load_der_x509_csr(out.raw[:length.value])
                self.assertEqual(parsed.tbs_certrequest_bytes, cri)
                self.assertEqual(parsed.signature, utils.encode_dss_signature(r, s))
                self.assertEqual(parsed.public_key().public_numbers(), key.public_key().public_numbers())
                self.assertEqual(parsed.signature_hash_algorithm.name, "sha256")
                self.assertEqual(parsed.is_signature_valid, parsed.signature == sig)


if __name__ == "__main__":
    unittest.main()
