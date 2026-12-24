#!/usr/bin/env python3
"""Décodeur de secours : reconstitue un secret sans navigateur ni page web.

    python3 decodeur.py part-12.txt part-34.txt part-56.txt
    python3 decodeur.py < parts.txt

Il lit les parts « shamir1.… » d'un seul tenant et celles au format « À recopier ». Il ne dépend que de
Python (3.8 ou plus). Il est plus strict que la page : une seule part abîmée ou étrangère l'arrête.
"""
import base64
import hashlib
import hmac
import re
import sys

ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'  # base32 de Crockford


def fail(message):
    sys.exit(f'Erreur : {message}')


# --- Corps GF(2^8), modulo x^8 + x^4 + x^3 + x + 1 : sert à Shamir et à AES ---

def multiply(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = a << 1 ^ (0x11b if a & 0x80 else 0)
        b >>= 1
    return result


INVERSE = [0] + [next(b for b in range(1, 256) if multiply(a, b) == 1) for a in range(1, 256)]


def interpolate(points):
    """Valeur en 0 des polynômes passant par ces points : {numéro de la part: octets}."""
    key = bytearray(32)
    for x, values in points.items():
        weight = 1
        for other in points:
            if other != x:
                weight = multiply(weight, multiply(other, INVERSE[other ^ x]))
        for i, value in enumerate(values):
            key[i] ^= multiply(value, weight)
    return bytes(key)


# --- AES-256-GCM (FIPS 197 et NIST SP 800-38D) ---

def rotate(byte, count):
    return (byte << count | byte >> 8 - count) & 0xff


SBOX = [b ^ rotate(b, 1) ^ rotate(b, 2) ^ rotate(b, 3) ^ rotate(b, 4) ^ 0x63 for b in INVERSE]


def expand_key(key):
    words = [key[i:i + 4] for i in range(0, 32, 4)]
    constant = 1
    for i in range(8, 60):
        word = words[-1]
        if i % 8 == 0:
            word = bytes(SBOX[b] for b in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant = multiply(constant, 2)
        elif i % 8 == 4:
            word = bytes(SBOX[b] for b in word)
        words.append(bytes(a ^ b for a, b in zip(words[-8], word)))
    return [b''.join(words[i:i + 4]) for i in range(0, 60, 4)]


def encrypt_block(round_keys, block):
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for number, round_key in enumerate(round_keys[1:], 1):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]  # SubBytes et ShiftRows
        if number < 14:  # MixColumns
            state = [multiply(state[i], 2) ^ multiply(state[i // 4 * 4 + (i + 1) % 4], 3)
                     ^ state[i // 4 * 4 + (i + 2) % 4] ^ state[i // 4 * 4 + (i + 3) % 4] for i in range(16)]
        state = [a ^ b for a, b in zip(state, round_key)]
    return bytes(state)


def ghash(subkey, data):
    result = 0
    for i in range(0, len(data), 16):
        factor = result ^ int.from_bytes(data[i:i + 16], 'big')
        result, power = 0, subkey
        for bit in range(127, -1, -1):
            if factor >> bit & 1:
                result ^= power
            power = power >> 1 ^ (0xe1 << 120 if power & 1 else 0)
    return result.to_bytes(16, 'big')


def open_gcm(key, sealed):
    """Déchiffre avec un IV nul de 12 octets, ou renvoie None si le tag est faux."""
    text, tag = sealed[:-16], sealed[-16:]
    round_keys = expand_key(key)

    def keystream(counter):
        return encrypt_block(round_keys, bytes(12) + counter.to_bytes(4, 'big'))

    # La longueur du texte est un multiple de 64 octets : pas de bourrage à ajouter
    subkey = int.from_bytes(encrypt_block(round_keys, bytes(16)), 'big')
    digest = ghash(subkey, text + (len(text) * 8).to_bytes(16, 'big'))
    if not hmac.compare_digest(bytes(a ^ b for a, b in zip(digest, keystream(1))), tag):
        return None
    return b''.join(bytes(a ^ b for a, b in zip(text[i:i + 16], keystream(i // 16 + 2)))
                    for i in range(0, len(text), 16))


# --- Lecture des parts ---

def base32_decode(digits):
    bits = ''.join(format(ALPHABET.index(c), '05b') for c in digits)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) // 8 * 8, 8))


def line_check(k, x, total, line, digits):
    digest = hashlib.sha256(f'shamir1.{k}.{x}.{total}.{line}.{digits}'.encode()).digest()
    bits = int.from_bytes(digest[:2], 'big') >> 6
    return ALPHABET[bits >> 5] + ALPHABET[bits & 31]


def read_compact(text):
    for k, x, encoded, check in re.findall(r'shamir1\.(\d+)\.(\d+)\.([\w-]+)(?:\.([\w-]+))?', text, re.ASCII):
        part = f'shamir1.{int(k)}.{int(x)}.{encoded}'
        digest = base64.urlsafe_b64encode(hashlib.sha256(part.encode()).digest()).decode()
        if check and check != digest[:6]:  # les premières parts créées n'ont pas de contrôle
            fail(f'la part n° {x} est abîmée ou coupée en plusieurs lignes.')
        try:
            yield int(k), int(x), base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4))
        except ValueError:
            fail(f'la part n° {x} est abîmée ou incomplète.')


def read_manual(text):
    for block in re.split(r'(?im)^(?=\W*part\s+\d)', text):
        title = re.match(r'(?i)\W*part\s+(\d+)[^\d\n]+(\d+)[^\d\n]+(\d+)', block)
        if not title:
            continue
        x, total, k = map(int, title.groups())
        rows = {}
        for number, content in re.findall(r'(?im)^\W*(\d+)[ \t.:)-]+([a-z\d \t.-]+)$', block[title.end():], re.ASCII):
            chars = re.sub(r'[^A-Z\d]', '', content.upper()).translate(str.maketrans('OUIL', '0V11'))
            if chars[-2:] == line_check(k, x, total, int(number), chars[:-2]):
                rows[int(number)] = chars[:-2]
        wrong = [str(line) for line in range(1, total + 1) if line not in rows]
        if wrong:
            fail(f'part n° {x}, vérifiez le titre et la ou les lignes {", ".join(wrong)}.')
        yield k, x, base32_decode(''.join(rows[line] for line in range(1, total + 1)))


def recover(text):
    text = text.replace('\r', '')
    parts = {*read_compact(text), *read_manual(text)}  # une part fournie deux fois ne compte qu'une fois
    if not parts:
        fail('aucune part reconnue.')
    for k, x, body in parts:
        if not (2 <= k <= 255 and 1 <= x <= 255 and len(body) > 48 and (len(body) - 48) % 64 == 0):
            fail(f'la part n° {x} est abîmée ou incomplète.')
    points = {x: body[:32] for _, x, body in parts}
    if len({(k, body[32:]) for k, _, body in parts}) > 1 or len(points) < len(parts):
        fail('ces parts ne viennent pas toutes du même partage, ou l’une est abîmée. '
             'Vérifiez auprès de chaque personne avant de continuer.')
    k, _, body = next(iter(parts))
    if len(points) < k:
        fail(f'il manque {k - len(points)} part(s) : {len(points)} fournie(s), {k} nécessaires.')
    padded = open_gcm(interpolate(points), body[32:])
    if padded is None:
        fail('déchiffrement impossible, au moins une part est fausse ou abîmée.')
    return padded[:padded.rindex(0x80)].decode()


if __name__ == '__main__':
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        stream.reconfigure(encoding='utf-8')
    texts = []
    for name in sys.argv[1:]:
        with open(name, encoding='utf-8-sig') as file:
            texts.append(file.read())
    print(recover('\n\n'.join(texts) if texts else sys.stdin.read()))
