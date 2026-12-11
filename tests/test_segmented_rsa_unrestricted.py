from segmented_rsa_unrestricted import (balanced_widths, hkdf, encode_seeds, layout,
    positions, candidate, make_key)

def test_balanced_segments_cover_all_bits():
    for bits in (128,256,1024):
        for y in range(5,11):
            w=balanced_widths(bits,y)
            assert sum(w)==bits and max(w)-min(w)<=1

def test_hkdf_deterministic_and_domain_separated():
    assert hkdf(b"seed",b"a",64)==hkdf(b"seed",b"a",64)
    assert hkdf(b"seed",b"a",64)!=hkdf(b"seed",b"b",64)

def test_segment_selection_allows_boundaries():
    master=encode_seeds([(1<<127)+99,(1<<127)+101],128)
    y,c,_=layout(master,128)
    for k in range(2):
        p=positions(master,k,y,c)
        assert len(p)==c and all(0<=j<y for j in p)

def test_candidate_constraints_and_replay():
    bits=128; seed=(3<<(bits-2))|(1<<64)|1
    master=encode_seeds([seed,seed+2],bits); y,c,w=layout(master,bits)
    p=positions(master,0,y,c)
    n=candidate(seed,bits,w,p,master,0,7)
    assert n.bit_length()==bits and n&1 and (n>>(bits-2))&3==3
    assert n==candidate(seed,bits,w,p,master,0,7)

def test_conventional_and_segmented_rsa_roundtrips():
    for segmented in (False,True):
        result=make_key(256,segmented,20000)
        assert result["modulus_bits"]==512 and result["rsa_roundtrip"]
        if segmented: assert result["deterministic_replay"] and 5<=result["Y"]<=10 and result["C"] in (1,2)
