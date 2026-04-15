import base64
import hashlib


class BloomFilter:
    def __init__(self, size_bits=800000, num_hashes=3):
        if size_bits % 8 != 0:
            raise ValueError("size bits must be divisible by 8")
        self.size_bits = size_bits
        self.num_hashes = num_hashes
        self.byte_len = size_bits // 8
        self.bits = bytearray(self.byte_len)

    def _get_positions(self, item):
        positions = []
        for i in range(self.num_hashes):
            data = (str(i) + item).encode()
            h = hashlib.sha256(data).hexdigest()
            pos = int(h, 16) % self.size_bits
            positions.append(pos)
        return positions

    def _set_bit(self, pos):
        byte_index = pos // 8
        bit_index = pos % 8
        self.bits[byte_index] |= (1 << bit_index)

    def _get_bit(self, pos):
        byte_index = pos // 8
        bit_index = pos % 8
        return (self.bits[byte_index] >> bit_index) & 1

    def add(self, item):
        positions = self._get_positions(item)
        for pos in positions:
            self._set_bit(pos)
        return positions

    def contains(self, item):
        positions = self._get_positions(item)
        for pos in positions:
            if self._get_bit(pos) == 0:
                return False
        return True

    def merge_from(self, other):
        if self.size_bits != other.size_bits or self.num_hashes != other.num_hashes:
            raise ValueError("incompatible BloomFilter parameters")
        for i in range(self.byte_len):
            self.bits[i] |= other.bits[i]

    def clone(self):
        copied = BloomFilter(self.size_bits, self.num_hashes)
        copied.bits = bytearray(self.bits)
        return copied

    def to_base64(self):
        return base64.b64encode(bytes(self.bits)).decode()

    @classmethod
    def from_base64(cls, data_b64, size_bits=800000, num_hashes=3):
        obj = cls(size_bits=size_bits, num_hashes=num_hashes)
        decoded = base64.b64decode(data_b64.encode())
        if len(decoded) != obj.byte_len:
            raise ValueError("invalid encoded bloom filter length")
        obj.bits = bytearray(decoded)
        return obj

    def count_set_bits(self):
        return sum(bin(b).count("1") for b in self.bits)

    def get_first_set_bits(self, limit=20):
        result = []
        for pos in range(self.size_bits):
            if self._get_bit(pos) == 1:
                result.append(pos)
            if len(result) >= limit:
                break
        return result
