from schemes import bfv, bgv, ckks

SCHEMES = {
    "bfv": bfv,
    "bgv": bgv,
    "ckks": ckks
}

def keygen(scheme):
    SCHEMES[scheme].keygen()

def encrypt(values, filename, scheme):
    SCHEMES[scheme].encrypt(values, filename)

def decrypt(filename, scheme):
    results = SCHEMES[scheme].decrypt(filename)
    print(results)
    return results
