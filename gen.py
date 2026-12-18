import sys
import hmac

NI = "55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba"
NR = "98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168"
GX = "de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23f68c43631e9d77f255ce90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175cf9a8d176ef4351645e1f615b204c29c34d3a813fc4fa94498f33f664027ac1e7d96cadca141ad6e8968d83b86918ddbe66ec9329480e476c751e974e8f36f"
GY = "0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4afe98293a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0da2ee75634541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1f78884f88564202159c521a59042a8272d63823d2f323a18e8f625a857ec"
CI = "e7efb785d6d70a87aed6d592f3441a55"
CR = "86f68e149cd35091f1dc098d3ad9abfe"
SAI = "940f147229b7c3c7e21ae7ed9501d64f"
IDI = "2693642aaa74e173d46de3f3965ee1d3"



def make_hash(method, password):
    skeyid = hmac.new(password.encode(), bytes.fromhex(NI) + bytes.fromhex(NR), method).digest()
    msg = b""
    for field in (GY, GX, CR, CI, SAI, IDI):
        msg += bytes.fromhex(field)
    return hmac.new(skeyid, msg, method).hexdigest()



def main():
    if len(sys.argv) != 5 or sys.argv[1] != "-m" or sys.argv[3] != "-p":
        print("Использование: python3 gen.py -m <md5|sha1|sha256> -p <пароль>")
        sys.exit(1)

    method = sys.argv[2]
    password = sys.argv[4]

    if method not in ("md5", "sha1", "sha256"):
        print("Неизвестный алгоритм:", method)
        sys.exit(1)

    fields = [NI, NR, GX, GY, CI, CR, SAI, IDI, make_hash(method, password)]
    print("*".join(fields))


if __name__ == "__main__":
    main()