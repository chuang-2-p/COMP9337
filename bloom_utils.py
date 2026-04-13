import hashlib


class BloomFilter:
    def __init__(self, size_bits=800000, num_hashes=3):
        self.size_bits = size_bits
        self.num_hashes = num_hashes
        self.bits = [0] * size_bits

    def _get_positions(self, item):
        positions = []

        for i in range(self.num_hashes):
            data = (str(i) + item).encode()
            h = hashlib.sha256(data).hexdigest()
            pos = int(h, 16) % self.size_bits
            positions.append(pos)

        return positions

    def add(self, item):
        positions = self._get_positions(item)

        for pos in positions:
            self.bits[pos] = 1

        return positions

    def contains(self, item):
        positions = self._get_positions(item)

        for pos in positions:
            if self.bits[pos] == 0:
                return False

        return True

    def count_set_bits(self):
        return sum(self.bits)

    def get_first_set_bits(self, limit=20):
        result = []

        for i, bit in enumerate(self.bits):
            if bit == 1:
                result.append(i)

            if len(result) >= limit:
                break

        return result