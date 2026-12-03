import passlib.hash

def lmhash(s):
    return passlib.hash.lmhash.hash(s).upper()

def nthash(s):
    return passlib.hash.nthash.hash(s).upper()
