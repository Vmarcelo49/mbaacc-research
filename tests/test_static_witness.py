import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from tools.static_witness import PinnedPE, witness


def fixture():
    data = bytearray(0x300)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HH', data, 0x84, 0x14c, 2)
    struct.pack_into('<H', data, 0x94, 0x60)
    struct.pack_into('<H', data, 0x98, 0x10b)
    struct.pack_into('<I', data, 0xa8, 0x1000)
    struct.pack_into('<I', data, 0xb4, 0x400000)
    for position, name, rva, offset, flags in ((0xf8, b'.text', 0x1000, 0x200, 0x20000000),
                                                 (0x120, b'.data', 0x2000, 0x220, 0)):
        data[position:position+len(name)] = name
        struct.pack_into('<IIII', data, position+8, 0x30, rva, 0x20, offset)
        struct.pack_into('<I', data, position+36, flags)
    data[0x200:0x204] = b'\x31\xc0\xc3\xcc'
    pin = {'executable': {'sha256': hashlib.sha256(data).hexdigest(), 'size_bytes': len(data),
                          'image_base': '0x400000', 'entry_va': '0x401000'}}
    return bytes(data), pin


class WitnessTest(unittest.TestCase):
    def test_pinned_read_and_byte_hash(self):
        data, target = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'synthetic.exe'
            file.write_bytes(data)
            image = PinnedPE.from_path(file, target)
        self.assertEqual(data[0x200:0x203], image.read_va(0x401000, 0x401003))
        inventory = {'executable_sha256': image.sha256, 'image_base': image.image_base,
                     'functions': [{'entry_va': 0x401000, 'body_ranges': [[0x401000, 0x401003],
                                                                        [0x401004, 0x401007]]}]}
        actual = witness(image, inventory, 0x401000, 0x401000, 0x401003)
        self.assertEqual(hashlib.sha256(data[0x200:0x203]).hexdigest(), actual['range_sha256'])
        with self.assertRaisesRegex(ValueError, 'contiguous'):
            witness(image, inventory, 0x401000, 0x401002, 0x401005)
        with self.assertRaisesRegex(ValueError, 'function entry'):
            witness(image, inventory, 0x401002, 0x401002, 0x401003)

    def test_reject_wrong_pin_noncode_and_zero_fill(self):
        data, target = fixture()
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            PinnedPE(data[::-1], target)
        image = PinnedPE(data, target)
        for first, last in ((0x402000, 0x402002), (0x40101f, 0x401021),
                            (0x401000, 0x401000), (0x401000, 0x411000)):
            with self.subTest(first=first, last=last), self.assertRaises(ValueError):
                image.read_va(first, last)


if __name__ == '__main__':
    unittest.main()
