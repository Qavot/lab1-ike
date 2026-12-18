import sys
import hmac
import itertools
import string
import time


def create_alphabets(mask):
    all_chars = string.ascii_lowercase + string.ascii_uppercase + string.digits
    alphabet = {"a": all_chars, "d": string.digits, "l": string.ascii_lowercase, "u": string.ascii_uppercase}
    return [alphabet[ch] for ch in mask]


def parse_task(path):
    with open(path) as f:
        parts = f.readline().strip().split("*")
    keys = ["Ni", "Nr", "g_x", "g_y", "Ci", "Cr", "SAi", "IDi", "HASH"]
    return dict(zip(keys, parts))


def detect_algo(hash_hex):
    if len(hash_hex) == 32:
        return "md5"
    if len(hash_hex) == 40:
        return "sha1"
    if len(hash_hex) == 64:
        return "sha256"
    return "unknown"


def make_hash(algo, password, ninr, msg):
    skeyid = hmac.new(password.encode(), ninr, algo).digest()
    return hmac.new(skeyid, msg, algo).hexdigest()


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "-m":
        print("Использование: python3 crack.py -m <маска> <файл>")
        sys.exit(1)

    mask = sys.argv[2]
    file_path = sys.argv[3]

    alphabets = create_alphabets(mask)
    task = parse_task(file_path)
    algo = detect_algo(task["HASH"])
    if algo == "unknown":
        print("Неизвестный тип хэша")
        sys.exit(1)
    total = 1
    for i in alphabets:
        total *= len(i)

    ninr = bytes.fromhex(task["Ni"]) + bytes.fromhex(task["Nr"])
    msg = b""
    for key in ("g_y", "g_x", "Cr", "Ci", "SAi", "IDi"):
        msg += bytes.fromhex(task[key])

    print("Алгоритм:", algo)
    print("Маска:", mask)
    print("Всего вариантов:", total)

    start = time.time()
    checked = 0
    last_update = 0.0
    found = None

    for t in itertools.product(*alphabets):
        password = "".join(t)
        checked += 1
        if make_hash(algo, password, ninr, msg) == task["HASH"]:
            found = password
            break
        now = time.time()
        if now - last_update >= 1:
            last_update = now
            percent = 100.0 * checked / total
            print("\rПроверено: %d/%d (%.2f%%), текущий: %s" % (checked, total, percent,  password), end="", flush=True)

    print()
    if found:
        print("Пароль:", found)
    else:
        print("Пароль не найден")
    print("время: %.2f" % (time.time() - start))


if __name__ == "__main__":
    main()