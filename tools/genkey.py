import os

secret=os.environ.get('FROST_DRIVER_KEY','').strip()
try:
    valid=len(secret)==64 and all(c in '0123456789abcdefABCDEF' for c in secret)
except Exception:
    valid=False
if valid:
    open('frost.key','w').write(secret.lower())
    print('server')
else:
    K=os.urandom(32)
    M=os.urandom(32)
    Ko=bytes(a^b for a,b in zip(K,M))
    open('frost.key','w').write(K.hex())
    open('frost_key.h','w').write('#define FROST_KB '+','.join('0x%02x'%b for b in Ko)+'\n#define FROST_MB '+','.join('0x%02x'%b for b in M)+'\n')
    print('baked')
