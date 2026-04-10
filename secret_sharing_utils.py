import secrets

PRIME = 257


def eval_polynomial(coeffs, x):
    result = 0
    power = 1

    for c in coeffs:
        result = (result + c * power) % PRIME
        power = (power * x) % PRIME

    return result


def split_secret(secret_bytes, k, n):
    shares = []

    for x in range(1, n + 1):
        shares.append((x, []))

    for b in secret_bytes:
        coeffs = [b]

        # random coefficients
        for _ in range(k - 1):
            coeffs.append(secrets.randbelow(PRIME))

        for i in range(n):
            x = shares[i][0]
            y = eval_polynomial(coeffs, x)
            shares[i][1].append(y)

    return shares


def mod_inverse(a, p):
    return pow(a, -1, p)


def lagrange_interpolate_zero(points):
    result = 0

    for i in range(len(points)):
        xi, yi = points[i]
        num = 1
        den = 1

        for j in range(len(points)):
            if i == j:
                continue

            xj, _ = points[j]
            num = (num * (-xj)) % PRIME
            den = (den * (xi - xj)) % PRIME

        li = num * mod_inverse(den % PRIME, PRIME)
        result = (result + yi * li) % PRIME

    return result


def reconstruct_secret(share_dict, k):
    share_items = list(share_dict.items())[:k]

    x_values = []
    y_lists = []

    for x, y_list in share_items:
        x_values.append(x)
        y_lists.append(y_list)

    secret_bytes = []

    for byte_index in range(len(y_lists[0])):
        points = []

        for i in range(k):
            x = x_values[i]
            y = y_lists[i][byte_index]
            points.append((x, y))

        secret_byte = lagrange_interpolate_zero(points)
        secret_bytes.append(secret_byte)

    return bytes(secret_bytes)