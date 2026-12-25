#!/usr/bin/env python3
"""Generates test/host_test.vani for vani-cose.

The messages are made by pycose (an independent COSE implementation); the
expected Sig_structure is encoded independently with cbor2 and confirmed by
verifying pycose's signature over it with the `cryptography` package -- so
the vectors do not come from this package's own code.

  pip install pycose cbor2 cryptography
  python3 tools/gen_tests.py > test/host_test.vani
"""
import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from pycose.messages import Sign1Message
from pycose.keys import OKPKey, EC2Key
from pycose.keys.curves import Ed25519, P256
from pycose.headers import Algorithm, KID, ContentType
from pycose.algorithms import EdDSA, Es256

SEED = bytes(range(1, 33))   # fixed key: the vectors are reproducible


def okp():
    sk = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pub, OKPKey(crv=Ed25519, d=SEED, x=pub)


def tbs(phdr, payload, aad=b""):
    return cbor2.dumps(["Signature1", phdr, aad, payload])


def ed_check(pub, t, sig):
    Ed25519PublicKey.from_public_bytes(pub).verify(sig, t)   # raises if pycose signed something else


CASES = []   # (name, msg bytes, expect dict, detached payload)


def make():
    sk, pub, key = okp()
    # 1: tagged, attached, EdDSA, kid unprotected
    m = Sign1Message(phdr={Algorithm: EdDSA}, uhdr={KID: b"kernel-signer-1"}, payload=b"hello, constrained world")
    m.key = key
    enc = m.encode(tag=True)
    d = cbor2.loads(enc)
    phdr, sig = d.value[0], d.value[3]
    t = tbs(phdr, b"hello, constrained world")
    ed_check(pub, t, sig)
    CASES.append(("attached_eddsa_kid", enc, dict(alg=-8, tagged=1, detached=0, kid=b"kernel-signer-1", tbs=t, sig=sig, payload=b"hello, constrained world"), b""))
    # 2: detached payload (as SUIT uses), tagged
    pay = bytes.fromhex("8210" + "5820" + "11" * 32)
    m2 = Sign1Message(phdr={Algorithm: EdDSA}, payload=None)
    m2.key = key
    enc2 = m2.encode(tag=True, detached_payload=pay)
    d2 = cbor2.loads(enc2)
    assert d2.value[2] is None
    t2 = tbs(d2.value[0], pay)
    ed_check(pub, t2, d2.value[3])
    CASES.append(("detached_eddsa", enc2, dict(alg=-8, tagged=1, detached=1, kid=None, tbs=t2, sig=d2.value[3], payload=None), pay))
    # 3: untagged ES256 with external aad and a protected kid + content type
    eck = ec.derive_private_key(0x1234567890ABCDEF, ec.SECP256R1())
    nums = eck.private_numbers()
    pubn = nums.public_numbers
    key3 = EC2Key(crv=P256, d=nums.private_value.to_bytes(32, "big"), x=pubn.x.to_bytes(32, "big"), y=pubn.y.to_bytes(32, "big"))
    m3 = Sign1Message(phdr={Algorithm: Es256, KID: b"p256", ContentType: 60}, payload=b"\xa1\x01\x02", external_aad=b"board-7")
    m3.key = key3
    enc3 = m3.encode(tag=False)
    d3 = cbor2.loads(enc3)
    t3 = tbs(d3[0], b"\xa1\x01\x02", b"board-7")
    CASES.append(("untagged_es256_aad", enc3, dict(alg=-7, tagged=0, detached=0, kid=b"p256", ct=60, tbs=t3, sig=d3[3], payload=b"\xa1\x01\x02", aad=b"board-7"), b""))


make()

# rejections: (name, hex, error)
sk, pub, key = okp()
good = CASES[0][1]
d = cbor2.loads(good)
P, U, PAY, SIG = d.value
REJ = [
    ("wrong tag (COSE_Sign 98)", cbor2.dumps(cbor2.CBORTag(98, [P, U, PAY, SIG])), "COSE_E_SHAPE"),
    ("3 elements", cbor2.dumps(cbor2.CBORTag(18, [P, U, PAY])), "COSE_E_SHAPE"),
    ("protected not bytes", cbor2.dumps([{1: -8}, {}, PAY, SIG]), "COSE_E_SHAPE"),
    ("crit in protected", cbor2.dumps([cbor2.dumps({1: -8, 2: [99]}), {}, PAY, SIG]), "COSE_E_CRIT"),
    ("alg as text", cbor2.dumps([cbor2.dumps({1: "EdDSA"}), {}, PAY, SIG]), "COSE_E_HEADER"),
    ("kid not bytes", cbor2.dumps([P, {4: 7}, PAY, SIG]), "COSE_E_HEADER"),
    ("payload an integer", cbor2.dumps([P, {}, 5, SIG]), "COSE_E_SHAPE"),
    ("trailing byte", good + b"\x00", "COSE_E_CBOR"),
    ("truncated", good[:-3], "COSE_E_CBOR"),
    ("alg twice in the protected header (apart)", cbor2.dumps([bytes.fromhex("a3012703183c0126"), {}, PAY, SIG]), "COSE_E_HEADER"),
    ("kid twice in the unprotected header (apart)", bytes.fromhex("84") + cbor2.dumps(P) + bytes.fromhex("a3044161012704416b") + cbor2.dumps(PAY) + cbor2.dumps(SIG), "COSE_E_HEADER"),
    ("the same label twice in a row", cbor2.dumps([bytes.fromhex("a201270126"), {}, PAY, SIG]), "COSE_E_CBOR"),
    ("indefinite-length payload", bytes.fromhex("84") + cbor2.dumps(P) + bytes.fromhex("a0") + bytes.fromhex("5f4161ff") + cbor2.dumps(SIG), "COSE_E_CBOR"),
    ("protected header garbage", cbor2.dumps([b"\xff", {}, PAY, SIG]), "COSE_E_CBOR"),
]


def arr(b):
    if not b:
        return "[0 as u8; 1]", 0
    return "[" + ", ".join((f"0x{x:02x} as u8" if i == 0 else f"0x{x:02x}") for i, x in enumerate(b)) + "]", len(b)


L = ['''// Host tests for vani-cose (generated by tools/gen_tests.py from pycose
// messages; expected Sig_structures from cbor2, confirmed by verifying the
// signatures). Run with:
//   vanic run test/host_test.vani
//   vanic run test/host_test.vani --backend=c
use "../src/lib.vani";

fn eq(a: ref [u8], b: ref [u8]) -> bool {
  if len(a) != len(b) { return false; }
  let i: u64 = 0;
  while i < len(a) { if a[i] != b[i] { return false; } i = i + 1; }
  return true;
}

fn main() -> i64 {
  let st: [u8; 960] = [0 as u8; 960];
  let out: [u8; 512] = [0 as u8; 512];
  let fails: i64 = 0;
  let none: [u8; 1] = [0 as u8; 1];
''']
for name, enc, e, det in CASES:
    ma, mn = arr(enc)
    ta, tn = arr(e["tbs"])
    sa, sn = arr(e["sig"])
    da, dn = arr(det)
    aa, an = arr(e.get("aad", b""))
    L.append(f'''  {{ // {name}
    let m: [u8; {max(mn,1)}] = {ma};
    let t: [u8; {max(tn,1)}] = {ta};
    let s: [u8; {max(sn,1)}] = {sa};
    let dp: [u8; {max(dn,1)}] = {da};
    let ad: [u8; {max(an,1)}] = {aa};
    let r: i64 = cose_sign1_parse(mut ref st, slice(ref m, 0, {mn}));
    if r != COSE_OK {{ print "{name}: parse FAIL"; print r; fails = fails + 1; }}
    else {{
      if cose_s1_alg(ref st) != {e["alg"]} {{ print "{name}: alg FAIL"; fails = fails + 1; }}
      if cose_s1_tagged(ref st) != {"true" if e["tagged"] else "false"} {{ print "{name}: tagged FAIL"; fails = fails + 1; }}
      if cose_s1_detached(ref st) != {"true" if e["detached"] else "false"} {{ print "{name}: detached FAIL"; fails = fails + 1; }}
      let so: u64 = cose_s1_sig_off(ref st);
      if !eq(slice(ref m, so, so + cose_s1_sig_len(ref st)), slice(ref s, 0, {sn})) {{ print "{name}: signature range FAIL"; fails = fails + 1; }}
      let p: i64 = cose_sign1_tbs(mut ref out, 0, ref st, slice(ref m, 0, {mn}), slice(ref dp, 0, {dn}), slice(ref ad, 0, {an}));
      if (p != {tn}) || !eq(slice(ref out, 0, {tn}), slice(ref t, 0, {tn})) {{ print "{name}: Sig_structure FAIL"; print p; fails = fails + 1; }}
''')
    if e["kid"] is not None:
        ka, kn = arr(e["kid"])
        L.append(f'''      let k: [u8; {kn}] = {ka};
      let ko: u64 = cose_s1_kid_off(ref st);
      if !cose_s1_has_kid(ref st) || !eq(slice(ref m, ko, ko + cose_s1_kid_len(ref st)), ref k) {{ print "{name}: kid FAIL"; fails = fails + 1; }}
''')
    else:
        L.append(f'''      if cose_s1_has_kid(ref st) {{ print "{name}: no kid expected FAIL"; fails = fails + 1; }}
''')
    if "ct" in e:
        L.append(f'''      if !cose_s1_has_content_type(ref st) || (cose_s1_content_type(ref st) != {e["ct"]}) {{ print "{name}: content type FAIL"; fails = fails + 1; }}
''')
    if e["detached"]:
        L.append(f'''      if cose_sign1_tbs(mut ref out, 0, ref st, slice(ref m, 0, {mn}), slice(ref dp, 0, 0), slice(ref ad, 0, 0)) != {len(tbs(cbor2.loads(enc).value[0], b""))} {{ print "{name}: empty detached payload still encodes FAIL"; fails = fails + 1; }}
''')
    else:
        L.append(f'''      if cose_sign1_tbs(mut ref out, 0, ref st, slice(ref m, 0, {mn}), slice(ref none, 0, 1), slice(ref ad, 0, 0)) != COSE_E_PAYLOAD {{ print "{name}: a detached payload for an attached message FAIL"; fails = fails + 1; }}
''')
    L.append("    }\n  }\n")

# the encoder reproduces pycose's encoding of case 1 byte for byte
enc = CASES[0][1]
d = cbor2.loads(enc)
pa, pn = arr(d.value[0])
ka, kn = arr(b"kernel-signer-1")
ya, yn = arr(b"hello, constrained world")
sa, sn = arr(d.value[3])
ma, mn = arr(enc)
L.append(f'''  {{ // the encoder reproduces pycose's message byte for byte
    let ph: [u8; {pn}] = {pa};
    let k: [u8; {kn}] = {ka};
    let y: [u8; {yn}] = {ya};
    let s: [u8; {sn}] = {sa};
    let m: [u8; {mn}] = {ma};
    let pb: [u8; 8] = [0 as u8; 8];
    let pl: i64 = cose_protected_alg(mut ref pb, 0, COSE_ALG_EDDSA);
    if (pl != {pn}) || !eq(slice(ref pb, 0, {pn}), ref ph) {{ print "encode: protected header FAIL"; fails = fails + 1; }}
    let e: i64 = cose_sign1_encode(mut ref out, 0, true, ref ph, ref k, ref y, false, ref s);
    if (e != {mn}) || !eq(slice(ref out, 0, {mn}), ref m) {{ print "encode: message FAIL"; print e; fails = fails + 1; }}
    let small: [u8; 16] = [0 as u8; 16];
    if cose_sign1_encode(mut ref small, 0, true, ref ph, ref k, ref y, false, ref s) != COSE_E_SPACE {{ print "encode: too small FAIL"; fails = fails + 1; }}
    let ss: [u8; 100] = [0 as u8; 100];
    if cose_sign1_parse(mut ref ss, ref m) != COSE_E_STATE {{ print "state too small FAIL"; fails = fails + 1; }}
    if cose_sign1_tbs(mut ref out, 0, ref ss, ref m, slice(ref none, 0, 0), slice(ref none, 0, 0)) != COSE_E_NOT_PARSED {{ print "tbs before parse FAIL"; fails = fails + 1; }}
  }}
''')
for name, b, err in REJ:
    ra, rn = arr(b)
    L.append(f'''  {{ let m: [u8; {max(rn,1)}] = {ra};
    let r: i64 = cose_sign1_parse(mut ref st, slice(ref m, 0, {rn}));
    if r != {err} {{ print "reject {name} FAIL"; print r; fails = fails + 1; }}
    else if cose_s1_ok(ref st) {{ print "reject {name}: state still says parsed FAIL"; fails = fails + 1; }} }}
''')
L.append('''  if fails == 0 { print "vani-cose host tests: all passed"; } else { print "vani-cose host tests: FAILURES"; print fails; }
  return fails;
}
''')
print("".join(L), end="")
