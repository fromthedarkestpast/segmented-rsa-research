#!/usr/bin/env python3
"""Research-only unrestricted segmented two-prime RSA key-generation experiment."""
from __future__ import annotations
import argparse, csv, hashlib, hmac, json, math, secrets, statistics, time
from pathlib import Path
from sympy import isprime

E = 65537
SALT = b"segmented-rsa-unrestricted-v1"
MAX_SEED_REGENERATIONS = 20

def hkdf(ikm: bytes, info: bytes, length: int) -> bytes:
    if not 0 <= length <= 255 * 32:
        raise ValueError("invalid HKDF length")
    prk = hmac.new(SALT, ikm, hashlib.sha256).digest()
    out, prev, counter = bytearray(), b"", 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev); counter += 1
    return bytes(out[:length])

def balanced_widths(bits: int, y: int) -> list[int]:
    if not 5 <= y <= 10 or y > bits: raise ValueError("invalid segment count")
    q, r = divmod(bits, y)
    return [q + 1] * r + [q] * (y-r)

def encode_seeds(seeds: list[int], bits: int) -> bytes:
    size = (bits + 7)//8
    return b"".join(bits.to_bytes(2,"big") + x.to_bytes(size,"big") for x in seeds)

def random_candidate(bits: int) -> int:
    return secrets.randbits(bits) | (3 << (bits-2)) | 1

def search_prime(bits: int, limit: int):
    start=time.perf_counter()
    for i in range(1,limit+1):
        n=random_candidate(bits)
        if n % E != 1 and isprime(n): return n,i,time.perf_counter()-start
    raise RuntimeError("prime search attempt limit exceeded")

def layout(master: bytes, bits: int):
    v=hkdf(master,b"layout/Y-C",32); y=5+v[0]%6; c=1+v[1]%2
    return y,c,balanced_widths(bits,y)

def positions(master: bytes, factor: int, y: int, c: int):
    scores=hkdf(master,f"positions/{factor}".encode(),32*y)
    return sorted(sorted(range(y),key=lambda j:scores[32*j:32*(j+1)])[:c])

def candidate(seed,bits,widths,chosen,master,factor,attempt):
    stream=int.from_bytes(hkdf(master,f"replace/{factor}/{attempt}".encode(),(bits+7)//8),"big") & ((1<<bits)-1)
    value=seed; offset=0
    for j,w in enumerate(widths):
        shift=bits-offset-w; mask=((1<<w)-1)<<shift
        if j in chosen: value=(value & ~mask)|(stream & mask)
        offset+=w
    return value | (3<<(bits-2)) | 1

def segmented_prime(seed,bits,widths,chosen,master,factor,limit):
    start=time.perf_counter()
    for i in range(limit):
        n=candidate(seed,bits,widths,chosen,master,factor,i)
        if n != seed and n % E != 1 and isprime(n): return n,i+1,time.perf_counter()-start
    raise RuntimeError("segmented prime search attempt limit exceeded")

def roundtrip(n,d):
    return all(pow(pow(m,E,n),d,n)==m for m in (0,1,2,42,n-1))

def make_key(bits, segmented, limit):
    t=time.perf_counter()
    if not segmented:
        p,ap,tp=search_prime(bits,limit); q,aq,tq=search_prime(bits,limit)
        while p==q: q,more,dt=search_prime(bits,limit); aq+=more; tq+=dt
        y=c=None; pos=None; replay=None
    else:
        regenerations=0
        while True:
            sp,asp,tsp=search_prime(bits,limit); sq,asq,tsq=search_prime(bits,limit)
            while sp==sq: sq,more,dt=search_prime(bits,limit); asq+=more; tsq+=dt
            master=encode_seeds([sp,sq],bits); y,c,widths=layout(master,bits)
            pos=[positions(master,k,y,c) for k in range(2)]
            try:
                p,ap,tp=segmented_prime(sp,bits,widths,pos[0],master,0,limit)
                q,aq,tq=segmented_prime(sq,bits,widths,pos[1],master,1,limit)
                break
            except RuntimeError:
                # At small factor sizes with large Y and C=1 the replacement window
                # can hold no acceptable prime (about 1% of keys at 64-bit factors).
                # Draw fresh seeds instead of aborting the whole run.
                regenerations+=1
                if regenerations>MAX_SEED_REGENERATIONS: raise
        replay=(candidate(sp,bits,widths,pos[0],master,0,ap-1)==p and
                candidate(sq,bits,widths,pos[1],master,1,aq-1)==q)
        if p==q: raise RuntimeError("output factors collided")
    n=p*q; lam=math.lcm(p-1,q-1); d=pow(E,-1,lam)
    if n.bit_length()!=2*bits or not roundtrip(n,d): raise AssertionError("RSA check failed")
    row={"method":"segmented_unrestricted" if segmented else "conventional",
         "elapsed_seconds":time.perf_counter()-t,"factor_bits":[p.bit_length(),q.bit_length()],
         "modulus_bits":n.bit_length(),"attempts":[ap,aq],"rsa_roundtrip":True,
         "Y":y,"C":c,"positions":pos,"deterministic_replay":replay}
    if segmented: row["seed_attempts"]=[asp,asq]; row["seed_regenerations"]=regenerations
    return row

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--samples",type=int,default=100); a.add_argument("--factor-bits",type=int,default=128)
    a.add_argument("--max-attempts",type=int,default=100000)
    a.add_argument("--json",type=Path,default=Path("results.json")); a.add_argument("--csv",type=Path,default=Path("results.csv"))
    x=a.parse_args()
    if not 1<=x.samples<=10000 or x.factor_bits<64 or x.max_attempts<1: a.error("invalid limits")
    rows=[]
    for seg in (False,True):
        for i in range(x.samples):
            r=make_key(x.factor_bits,seg,x.max_attempts); r["sample"]=i+1; rows.append(r)
    summary={}
    for method in ("conventional","segmented_unrestricted"):
        group=[r for r in rows if r["method"]==method]; ts=[r["elapsed_seconds"] for r in group]
        summary[method]={"keys":len(group),"median_seconds":statistics.median(ts),
                         "mean_seconds":statistics.mean(ts),"all_roundtrips_passed":all(r["rsa_roundtrip"] for r in group)}
    report={"warning":"Research only; not a security proof or production cryptography.",
            "configuration":{"samples_per_method":x.samples,"factor_bits":x.factor_bits,
             "modulus_bits":2*x.factor_bits,"Y_range":[5,10],"C_range":[1,2],
             "all_segment_positions_eligible":True,"public_exponent":E},
            "summary":summary,"samples":rows}
    x.json.write_text(json.dumps(report,indent=2))
    with x.csv.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=sorted({k for r in rows for k in r})); w.writeheader(); w.writerows(rows)
    print(json.dumps(summary,indent=2))

if __name__=="__main__": main()
