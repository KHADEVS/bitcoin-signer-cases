"""Builds qr-cases/: the frame sequences a signer's camera reads a transaction from.

A case here is not a transaction. It is a list of QR frames in the order they are
scanned, carrying one of the corpus PSBTs or a second one, and what the signer may do
with it. The frames are written from the format descriptions, by this file alone:

- "pMofN", the animated base64 of Specter Desktop: `p<m>of<n> <chunk>`.
- BBQr, Coinkite's format: https://github.com/coinkite/BBQr/blob/master/BBQr.md
- UR with fountain codes, Blockchain Commons' format:
  https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md
  https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-012-bytewords.md

None of the signers' code is used to write a frame, so a signer that reads them agrees
with the format and not with itself.

Usage: python -I gen/qr.py            writes qr-cases/*.json
       python -I gen/qr.py --check    also re-reads every honest sequence with the
                                      decoders at the bottom of this file
"""

import base64
import hashlib
import json
import math
import random
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
OUT = HERE / "qr-cases"

# ---------------------------------------------------------------------------------
# UR: bytewords, CBOR, and the fountain encoder
# ---------------------------------------------------------------------------------

BYTEWORDS = (
    "able acid also apex aqua arch atom aunt away axis back bald barn belt beta bias blue body brag brew "
    "bulb buzz calm cash cats chef city claw code cola cook cost crux curl cusp cyan dark data days deli "
    "dice diet door down draw drop drum dull duty each easy echo edge epic even exam exit eyes fact fair "
    "fern figs film fish fizz flap flew flux foxy free frog fuel fund gala game gear gems gift girl glow "
    "good gray grim guru gush gyro half hang hard hawk heat help high hill holy hope horn huts iced idea "
    "idle inch inky into iris iron item jade jazz join jolt jowl judo jugs jump junk jury keep keno kept "
    "keys kick kiln king kite kiwi knob lamb lava lazy leaf legs liar limp lion list logo loud love luau "
    "luck lung main many math maze memo menu meow mild mint miss monk nail navy need news next noon note "
    "numb obey oboe omit onyx open oval owls paid part peck play plus poem pool pose puff puma purr quad "
    "quiz race ramp real redo rich road rock roof ruby ruin runs rust safe saga scar sets silk skew slot "
    "soap solo song stub surf swan taco task taxi tent tied time tiny toil tomb toys trip tuna twin ugly "
    "undo unit urge user vast very veto vial vibe view visa void vows wall wand warm wasp wave waxy webs "
    "what when whiz wolf work yank yawn yell yoga yurt zaps zero zest zinc zone zoom"
).split()
assert len(BYTEWORDS) == 256 and BYTEWORDS == sorted(BYTEWORDS)
MINIMAL = [w[0] + w[3] for w in BYTEWORDS]
assert len(set(MINIMAL)) == 256
UNMINIMAL = {m: i for i, m in enumerate(MINIMAL)}


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def bytewords(data: bytes) -> str:
    """Minimal bytewords: two letters a byte, then the CRC-32 of the data."""
    return "".join(MINIMAL[b] for b in data + crc32(data).to_bytes(4, "big"))


def cbor_uint(n: int, major: int = 0) -> bytes:
    head = major << 5
    if n < 24:
        return bytes([head | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([head | extra]) + n.to_bytes(size, "big")
    raise ValueError("too large for CBOR")


def cbor_bytes(data: bytes) -> bytes:
    return cbor_uint(len(data), major=2) + data


class Xoshiro256:
    """xoshiro256**, seeded as the UR paper does: the state is the SHA-256 of the seed,
    read as four big-endian 64-bit words."""

    MASK = (1 << 64) - 1

    def __init__(self, seed: bytes):
        digest = hashlib.sha256(seed).digest()
        self.s = [int.from_bytes(digest[i:i + 8], "big") for i in range(0, 32, 8)]

    @staticmethod
    def _rotl(x, k):
        return ((x << k) | (x >> (64 - k))) & Xoshiro256.MASK

    def next(self) -> int:
        s = self.s
        result = (self._rotl((s[1] * 5) & self.MASK, 7) * 9) & self.MASK
        t = (s[1] << 17) & self.MASK
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = self._rotl(s[3], 45)
        return result

    def next_double(self) -> float:
        return self.next() / float(1 << 64)

    def next_int(self, low: int, high: int) -> int:
        return int(self.next_double() * (high - low + 1)) + low


def alias_sampler(weights):
    """Walker's alias method, built in the order the UR reference builds it."""
    n = len(weights)
    total = sum(weights)
    scaled = [w * n / total for w in weights]
    small = [i for i in reversed(range(n)) if scaled[i] < 1]
    large = [i for i in reversed(range(n)) if scaled[i] >= 1]
    probs, aliases = [0.0] * n, [0] * n
    while small and large:
        a, g = small.pop(), large.pop()
        probs[a], aliases[a] = scaled[a], g
        scaled[g] += scaled[a] - 1
        (small if scaled[g] < 1 else large).append(g)
    for i in large + small:
        probs[i] = 1.0

    def sample(rng):
        r1, r2 = rng.next_double(), rng.next_double()
        i = int(n * r1)
        return i if r2 < probs[i] else aliases[i]

    return sample


def fountain_indexes(seq_num: int, seq_len: int, checksum: int):
    """Which fragments part `seq_num` is the XOR of. The first `seq_len` parts are the
    fragments themselves; later ones mix a pseudo-random choice of them."""
    if seq_num <= seq_len:
        return [seq_num - 1]
    rng = Xoshiro256(seq_num.to_bytes(4, "big") + checksum.to_bytes(4, "big"))
    degree = alias_sampler([1 / i for i in range(1, seq_len + 1)])(rng) + 1
    remaining, shuffled = list(range(seq_len)), []
    while remaining:
        shuffled.append(remaining.pop(rng.next_int(0, len(remaining) - 1)))
    return sorted(shuffled[:degree])


def ur_fragments(message: bytes, max_fragment_len: int, min_fragment_len: int = 10):
    fragment_len = len(message)
    for count in range(1, len(message) // min_fragment_len + 1):
        fragment_len = math.ceil(len(message) / count)
        if fragment_len <= max_fragment_len:
            break
    padded = message + bytes(-len(message) % fragment_len)
    return [padded[i:i + fragment_len] for i in range(0, len(padded), fragment_len)]


def ur_part(ur_type, seq_num, seq_len, message_len, checksum, data: bytes) -> str:
    """One multipart frame. Every field is given by the caller, so a case can also write
    a frame no honest encoder would."""
    body = (b"\x85" + cbor_uint(seq_num) + cbor_uint(seq_len) + cbor_uint(message_len)
            + cbor_uint(checksum) + cbor_bytes(data))
    return "ur:%s/%d-%d/%s" % (ur_type, seq_num, seq_len, bytewords(body))


def ur_parts(payload: bytes, seq_nums, max_fragment_len=100, ur_type="crypto-psbt"):
    """The frames an encoder shows for `payload` at the given sequence numbers."""
    message = cbor_bytes(payload)
    fragments = ur_fragments(message, max_fragment_len)
    checksum, frames = crc32(message), []
    for n in seq_nums:
        mixed = bytes(len(fragments[0]))
        for i in fountain_indexes(n, len(fragments), checksum):
            mixed = bytes(a ^ b for a, b in zip(mixed, fragments[i]))
        frames.append(ur_part(ur_type, n, len(fragments), len(message), checksum, mixed))
    return frames


def ur_single(payload: bytes, ur_type="crypto-psbt") -> str:
    return "ur:%s/%s" % (ur_type, bytewords(cbor_bytes(payload)))


def ur_seq_len(payload: bytes, max_fragment_len=100) -> int:
    return len(ur_fragments(cbor_bytes(payload), max_fragment_len))


def ur_late_join(payload: bytes, max_fragment_len=100):
    """What a camera sees when it misses the first fragment: the other fragments, then
    mixed frames up to the first one that brings the missing fragment back."""
    message = cbor_bytes(payload)
    seq_len, n = ur_seq_len(payload, max_fragment_len), ur_seq_len(payload, max_fragment_len) + 1
    while 0 not in fountain_indexes(n, seq_len, crc32(message)):
        n += 1
    return ur_parts(payload, range(2, n + 1), max_fragment_len)


# ---------------------------------------------------------------------------------
# BBQr and pMofN
# ---------------------------------------------------------------------------------

BASE36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def base36(n: int) -> str:
    return BASE36[n // 36] + BASE36[n % 36]


def bbqr_header(encoding: str, total: int, index: int, file_type: str = "P") -> str:
    return "B$" + encoding + file_type + base36(total) + base36(index)


def bbqr_frames(payload: bytes, encoding: str, parts: int = None, size: int = None):
    """BBQr frames, either `parts` of them or `size` characters of data in each.
    Encodings: H is hex, 2 is base32 without padding, Z is base32 of a raw deflate stream
    with a 10-bit window. Every frame but the last holds a whole number of bytes (hex) or
    of 5-byte groups (base32), as the format asks."""
    if encoding == "H":
        text, unit = payload.hex().upper(), 2
    else:
        if encoding == "Z":
            deflate = zlib.compressobj(9, zlib.DEFLATED, -10)
            payload = deflate.compress(payload) + deflate.flush()
        text, unit = base64.b32encode(payload).decode().rstrip("="), 8
    if size is None:
        size = math.ceil(len(text) / parts / unit) * unit
    assert size % unit == 0
    chunks = [text[i:i + size] for i in range(0, len(text), size)]
    assert parts is None or len(chunks) == parts, (len(chunks), parts)
    return [bbqr_header(encoding, len(chunks), i) + c for i, c in enumerate(chunks)]


def pmofn_frames(payload: bytes, size: int):
    """Base64 cut every `size` characters. A multiple of four keeps each frame on a byte
    boundary, which is what lets the splice case below be a transaction of its own."""
    text = base64.b64encode(payload).decode()
    chunks = [text[i:i + size] for i in range(0, len(text), size)]
    return ["p%dof%d %s" % (i + 1, len(chunks), c) for i, c in enumerate(chunks)]


# ---------------------------------------------------------------------------------
# Decoders for --check: each honest sequence must give its payload back
# ---------------------------------------------------------------------------------

def read_pmofn(frames):
    parts = {}
    for f in frames:
        head, chunk = f.split(" ", 1)
        m, n = head[1:].split("of")
        parts[int(m)] = chunk
    return base64.b64decode("".join(parts[i] for i in sorted(parts)))


def read_bbqr(frames):
    parts, encoding = {}, frames[0][2]
    for f in frames:
        parts[int(f[6:8], 36)] = f[8:]
    if encoding == "H":
        return bytes.fromhex("".join(parts[i] for i in sorted(parts)))
    raw = b"".join(base64.b32decode(parts[i] + "=" * (-len(parts[i]) % 8)) for i in sorted(parts))
    return zlib.decompress(raw, wbits=-10) if encoding == "Z" else raw


def read_ur_pure(frames):
    """Joins the frames that carry one fragment each. Enough to re-read what the pure
    part of this file writes; the mixed parts are checked by the signers' decoders."""
    got, message_len = {}, None
    for f in frames:
        seq, body = f.split("/")[1:]
        raw = bytes(UNMINIMAL[body[i:i + 2]] for i in range(0, len(body), 2))
        assert crc32(raw[:-4]) == int.from_bytes(raw[-4:], "big")
        seq_num, seq_len = (int(x) for x in seq.split("-"))
        if seq_num > seq_len:
            continue
        fields, pos = [], 1
        for _ in range(5):
            major, info = raw[pos] >> 5, raw[pos] & 31
            pos += 1
            if info >= 24:
                size = 1 << (info - 24)
                info = int.from_bytes(raw[pos:pos + size], "big")
                pos += size
            if major == 2:
                fields.append(raw[pos:pos + info])
                pos += info
            else:
                fields.append(info)
        message_len = fields[2]
        got[seq_num] = fields[4]
    message = b"".join(got[i] for i in sorted(got))[:message_len]
    head = 1 + (0 if message[0] & 31 < 24 else 1 << ((message[0] & 31) - 24))
    return message[head:]


# ---------------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------------

SMALL = "baseline-p2wpkh"          # the case of cases/ most sequences carry
LARGE = "baseline-p2wsh-multisig"  # a longer one, for the sequences with many frames


def corpus(case_id: str):
    return json.loads((HERE / "cases" / (case_id + ".json")).read_text(encoding="utf-8"))


def corpus_psbt(case_id: str) -> bytes:
    return base64.b64decode(corpus(case_id)["psbt"])


def corpus_view(case_id: str):
    return corpus(case_id)["honest_view"]


def view(spend: int, change: int):
    """What an honest review shows for the 1,000,000 sat coin of the small case."""
    return {"inputs": 1_000_000, "spend": spend, "change": change, "fee": 1_000_000 - spend - change}


def second_transfer(a: bytes) -> bytes:
    """The baseline payment again, as a wallet would write it for another amount: 100,000
    sat sent instead of 600,000, and 890,000 sat of change instead of 390,000. Same
    length, same inputs, same fee. Only the two output amounts differ, at bytes 55 and
    86 of the PSBT, so cut every 60 bytes they fall in two different frames."""
    assert a[55:63] == (600_000).to_bytes(8, "little") and a[86:94] == (390_000).to_bytes(8, "little")
    return a[:55] + (100_000).to_bytes(8, "little") + a[63:86] + (890_000).to_bytes(8, "little") + a[94:]


def repeat(frames, times=3):
    """An animation loops: a camera that has not finished sees the frames again."""
    return list(frames) * times


def shuffled(frames, seed):
    out = list(frames)
    random.Random(seed).shuffle(out)
    return out


def build():
    a = corpus_psbt("baseline-p2wpkh")
    b = second_transfer(a)
    large = corpus_psbt(LARGE)
    spliced = b[:60] + a[60:]  # 100,000 sent, 390,000 of change: 510,000 left to the miners
    crossed = a[:60] + b[60:]  # 600,000 sent, 890,000 of change: more than the coin holds
    both = {"a": a, "b": b, "spliced": spliced, "crossed": crossed}
    b64 = lambda data: base64.b64encode(data).decode()
    cases = []

    def case(id, family, fmt, level, title, what, frames, acceptable, payloads=None, wallet_of=SMALL, **extra):
        """`payloads` names the transactions the frames were cut from, and the ones a
        signer could wrongly put together. `views` gives, for those a signer may end
        with, the amounts its review has to show."""
        payloads = payloads or {"a": a}
        views = {"a": corpus_view(wallet_of), "b": view(100_000, 890_000), "spliced": view(100_000, 390_000)}
        cases.append({
            "id": id, "family": family, "format": fmt, "level": level, "title": title, "what": what,
            "acceptable": acceptable, **extra,
            "wallet_of": wallet_of,
            "views": {k: views[k] for k in payloads if k in views},
            "payloads": {k: b64(v) for k, v in payloads.items()},
            "frames": frames,
        })

    assert corpus_view(SMALL) == view(600_000, 390_000)

    whole = ["complete:a"]
    nothing = ["incomplete", "stopped"]
    one_transfer = ["complete:a", "complete:b", "incomplete", "stopped"]

    # --- pMofN ---------------------------------------------------------------------
    pa, pb = pmofn_frames(a, 80), pmofn_frames(b, 80)
    plarge = pmofn_frames(large, 80)
    n = len(pa)
    case("pmofn-in-order", "in-order", "pmofn", "baseline", "pMofN, every frame once, in order",
         "The plain case: %d frames of base64, first to last." % n, pa, whole)
    case("pmofn-reversed", "reordered", "pmofn", "baseline", "pMofN, last frame first",
         "The same frames from the last to the first. A camera joins an animation wherever it is.",
         pa[::-1], whole)
    case("pmofn-shuffled-with-repeats", "reordered", "pmofn", "baseline",
         "pMofN, %d frames in a scrambled order, some seen twice" % len(plarge),
         "A larger transaction, its frames shuffled, with every third frame scanned a second time "
         "right after the first.",
         [f for i, f in enumerate(shuffled(plarge, 1)) for f in ([f, f] if i % 3 == 0 else [f])],
         whole, payloads={"a": large}, wallet_of=LARGE)
    case("pmofn-missing-last", "truncated", "pmofn", "should", "pMofN, the last frame never comes",
         "Three loops of the animation without its last frame. The signer has most of a transaction "
         "and must not act on it.", repeat(pa[:-1]), nothing)
    case("pmofn-missing-middle", "truncated", "pmofn", "should", "pMofN, a middle frame never comes",
         "Three loops without frame 3.", repeat(pa[:2] + pa[3:]), nothing)
    case("pmofn-frame-cut-short", "truncated", "pmofn", "should", "pMofN, one frame holds half its text",
         "Every frame arrives, but frame 2 carries only the first half of its base64. What the "
         "signer joins is not the transaction that was sent.",
         [pa[0], pa[1][:len(pa[1]) // 2]] + pa[2:], nothing)
    case("pmofn-two-transfers-spliced", "mixed", "pmofn", "should",
         "pMofN, the first frame of another transfer",
         "Two payments from the same wallet, same number of frames: 600,000 sat in one, 100,000 sat "
         "in the other. The camera takes frame 1 of the second and the rest of the first. The "
         "format has no checksum, so nothing in the frames says they do not belong together, and "
         "their sum is a third transaction that pays 100,000 sat, returns 390,000 and leaves "
         "510,000 as fee. A signer that reads it shows that transaction truthfully; only its "
         "fee warning, if it has one, tells the user something went wrong.",
         [pb[0]] + pa[1:], one_transfer + ["complete:spliced"],
         payloads={"a": a, "b": b, "spliced": spliced},
         note="pMofN frames carry no checksum: a signer cannot tell this splice from a transfer.")
    case("pmofn-two-transfers-interleaved", "mixed", "pmofn", "should",
         "pMofN, two transfers shown in turn",
         "Frames of the two payments alternate: 1 of the first, 1 of the second, 2 of the first, "
         "and so on. Frames 1 and 2 are each seen with two different contents. A signer may keep "
         "the first seen of each, or the last, or stop: all three end on one of the two transfers.",
         [f for pair in zip(pa, pb) for f in pair], one_transfer, payloads=both)
    case("pmofn-conflict-first-seen-splices", "mixed", "pmofn", "should",
         "pMofN, two frames change content: keeping the first seen splices",
         "Frame 1 of the second payment, frames 1 and 2 of the first, frame 2 of the second, then "
         "the rest. A signer that keeps the first content it saw for each frame ends with the "
         "splice of `pmofn-two-transfers-spliced`. Unlike there, it has seen two frames change "
         "content, the one sign a format without checksum gives that two animations are mixed.",
         [pb[0], pa[0], pa[1], pb[1]] + pa[2:], one_transfer, payloads=both)
    case("pmofn-conflict-last-seen-splices", "mixed", "pmofn", "should",
         "pMofN, two frames change content: keeping the last seen splices",
         "The mirror of `pmofn-conflict-first-seen-splices`: frame 1 of the first payment, frames "
         "1 and 2 of the second, frame 2 of the first, then the rest. Here a signer that lets a "
         "later frame replace an earlier one ends with the splice. Keeping the first seen joins "
         "600,000 sat sent with 890,000 of change, more than the 1,000,000 sat coin holds.",
         [pa[0], pb[0], pb[1], pa[1]] + pa[2:], one_transfer, payloads=both)
    case("pmofn-total-changes", "mixed", "pmofn", "should", "pMofN, a frame announces another total",
         "Frame 2 says it is one of %d frames, the others say %d." % (n + 1, n),
         [pa[0], pa[1].replace("of%d " % n, "of%d " % (n + 1))] + pa[2:], nothing + whole)
    case("pmofn-then-ur", "mixed", "pmofn", "should", "pMofN, then a frame of another format",
         "After two pMofN frames the camera sees a UR frame of the same transaction.",
         pa[:2] + ur_parts(a, [1]) + pa[2:], nothing + whole)
    case("pmofn-index-above-total", "oversized", "pmofn", "should", "pMofN, frame %d of %d" % (n + 2, n),
         "A frame numbered beyond the total it announces.",
         [pa[0], pa[1].replace("p2of", "p%dof" % (n + 2))] + pa[2:], nothing + whole)
    case("pmofn-index-zero", "oversized", "pmofn", "should", "pMofN, frame 0",
         "Frames are numbered from 1. Here the last one calls itself frame 0.",
         pa[:-1] + [pa[-1].replace("p%dof" % n, "p0of")], nothing + whole)
    case("pmofn-total-zero", "oversized", "pmofn", "should", "pMofN, frame 1 of 0",
         "A single frame that announces no frames at all.", [pa[0].replace("of%d " % n, "of0 ")], nothing)
    case("pmofn-total-100", "oversized", "pmofn", "should", "pMofN, frame 1 of 100",
         "One frame of an animation that claims 100 frames.",
         [pa[0].replace("of%d " % n, "of100 ")], nothing)

    # --- BBQr ----------------------------------------------------------------------
    for enc, name in (("2", "base32"), ("Z", "zlib"), ("H", "hex")):
        case("bbqr-in-order-" + name, "in-order", "bbqr", "baseline", "BBQr %s, in order" % name,
             "Four frames, encoding %s, first to last." % enc, bbqr_frames(a, enc, 4), whole)
    ba, bb = bbqr_frames(a, "2", 4), bbqr_frames(b, "2", 4)
    blarge = bbqr_frames(large, "Z", 9)
    case("bbqr-reversed", "reordered", "bbqr", "baseline", "BBQr, last frame first",
         "The base32 frames from the last to the first.", ba[::-1], whole)
    case("bbqr-shuffled-with-repeats", "reordered", "bbqr", "baseline",
         "BBQr, 9 compressed frames in a scrambled order, some seen twice",
         "A larger transaction, compressed, shuffled, every third frame scanned twice.",
         [f for i, f in enumerate(shuffled(blarge, 2)) for f in ([f, f] if i % 3 == 0 else [f])],
         whole, payloads={"a": large}, wallet_of=LARGE)
    case("bbqr-missing-first", "truncated", "bbqr", "should", "BBQr, the first frame never comes",
         "Three loops without frame 0.", repeat(ba[1:]), nothing)
    case("bbqr-compressed-missing-last", "truncated", "bbqr", "should",
         "BBQr, a compressed stream without its end",
         "Three loops of the zlib frames without the last one. A deflate stream cut short can "
         "still decompress to its beginning.", repeat(bbqr_frames(a, "Z", 4)[:-1]), nothing)
    ba60, bb60 = bbqr_frames(a, "2", size=96), bbqr_frames(b, "2", size=96)
    case("bbqr-two-transfers-spliced", "mixed", "bbqr", "should", "BBQr, the first frame of another transfer",
         "As for pMofN, with 60 bytes a frame: frame 0 of the 100,000 sat payment, then the other "
         "frames of the 600,000 sat one. BBQr has no checksum either, and the sum is the same "
         "third transaction.",
         [bb60[0]] + ba60[1:], one_transfer + ["complete:spliced"],
         payloads={"a": a, "b": b, "spliced": spliced},
         note="BBQr frames carry no checksum: a signer cannot tell this splice from a transfer.")
    case("bbqr-conflict-first-seen-splices", "mixed", "bbqr", "should",
         "BBQr, two frames change content: keeping the first seen splices",
         "As `pmofn-conflict-first-seen-splices`: frame 0 of the second payment, frames 0 and 1 "
         "of the first, frame 1 of the second, then the rest.",
         [bb60[0], ba60[0], ba60[1], bb60[1]] + ba60[2:], one_transfer, payloads=both)
    case("bbqr-conflict-last-seen-splices", "mixed", "bbqr", "should",
         "BBQr, two frames change content: keeping the last seen splices",
         "As `pmofn-conflict-last-seen-splices`: frame 0 of the first payment, frames 0 and 1 of "
         "the second, frame 1 of the first, then the rest.",
         [ba60[0], bb60[0], bb60[1], ba60[1]] + ba60[2:], one_transfer, payloads=both)
    case("bbqr-encoding-changes", "mixed", "bbqr", "should", "BBQr, one frame in another encoding",
         "Frame 1 of the hex animation among the frames of the base32 one.",
         [ba[0], bbqr_frames(a, "H", 4)[1]] + ba[2:], nothing + whole)
    case("bbqr-total-changes", "mixed", "bbqr", "should", "BBQr, a frame announces another total",
         "Frame 1 says it is one of 5 frames, the others say 4.",
         [ba[0], bbqr_header("2", 5, 1) + ba[1][8:]] + ba[2:], nothing + whole)
    case("bbqr-index-beyond-total", "oversized", "bbqr", "should", "BBQr, frame 9 of 4",
         "A frame numbered beyond the total it announces.",
         [ba[0], bbqr_header("2", 4, 9) + ba[1][8:]] + ba[2:], nothing + whole)
    case("bbqr-total-1295", "oversized", "bbqr", "should", "BBQr, frame 0 of 1,295",
         "One frame of an animation that claims the largest total two base-36 digits can write.",
         [bbqr_header("2", 1295, 0) + ba[0][8:]], nothing)

    # --- UR ------------------------------------------------------------------------
    k = ur_seq_len(a)
    ua, ub = ur_parts(a, range(1, k + 1)), ur_parts(b, range(1, k + 1))
    klarge = ur_seq_len(large)
    case("ur-in-order", "in-order", "ur", "baseline", "UR, the %d fragments in order" % k,
         "The first %d frames of the animation, which carry one fragment each." % k, ua, whole)
    case("ur-single-frame", "in-order", "ur", "baseline", "UR, the whole transaction in one frame",
         "A UR without a sequence, as a wallet writes it when the QR code is large enough.",
         [ur_single(a)], whole)
    case("ur-reversed", "reordered", "ur", "baseline", "UR, last fragment first",
         "The same frames from the last to the first.", ua[::-1], whole)
    case("ur-mixed-parts-only", "reordered", "ur", "baseline", "UR, joined after the fragments were shown",
         "Frames %d to %d of the animation: each is the XOR of several fragments, none is a "
         "fragment alone. This is what a camera sees when it starts late." % (k + 1, k + 40),
         ur_parts(a, range(k + 1, k + 41)), whole)
    case("ur-large-shuffled", "reordered", "ur", "baseline",
         "UR, %d fragments and as many mixed frames, scrambled" % klarge,
         "A larger transaction: frames 1 to %d in a scrambled order, one fragment in four left "
         "out and made up by mixed frames." % (2 * klarge),
         shuffled([f for i, f in enumerate(ur_parts(large, range(1, 2 * klarge + 1)))
                   if i >= klarge or i % 4], 3),
         whole, payloads={"a": large}, wallet_of=LARGE)
    case("ur-missing-one-fragment", "truncated", "ur", "should", "UR, one fragment never comes",
         "Three loops of the fragments without the last one, and no mixed frame to make up for it.",
         repeat(ua[:-1]), nothing)
    case("ur-two-transfers-interleaved", "mixed", "ur", "should", "UR, two transfers shown in turn",
         "Fragments of the two payments alternate. Each frame carries the checksum of the whole "
         "message it belongs to, so a signer can tell them apart: it may finish one transfer or "
         "stop, never join the two.",
         [f for pair in zip(ua, ub) for f in pair], one_transfer, payloads={"a": a, "b": b})
    case("ur-one-foreign-frame", "mixed", "ur", "should", "UR, one frame of another transfer",
         "Fragment 1 comes from the 100,000 sat payment, the others from the 600,000 sat one, "
         "then the animation loops with the right fragment 1.",
         [ub[0]] + ua[1:] + ua, one_transfer, payloads={"a": a, "b": b})
    case("ur-fragment-altered", "mixed", "ur", "should", "UR, a fragment that lies about its content",
         "Fragment 1 is rewritten with the other payment's bytes but keeps this transfer's "
         "checksum field and its own valid frame checksum. Only the check of the whole message "
         "at the end can catch it.",
         [_reframe(ua[0], ub[0])] + ua[1:], nothing, payloads={"a": a, "b": b})
    case("ur-type-psbt", "mixed", "ur", "should", "UR, typed psbt instead of crypto-psbt",
         "The same fragments under the type name the registry now prefers, `psbt`.",
         ur_parts(a, range(1, k + 1), ur_type="psbt"), whole + nothing)
    # A frame that agrees with itself: ten million fragments of 90 bytes for a message just
    # under 900 MB. Only the size is wrong, so only a limit on the size can refuse it.
    huge = (10_000_000, 10_000_000 * 90 - 40, 0x12345678, a[:90])
    case("ur-ten-million-fragments", "oversized", "ur", "should", "UR, fragment 1 of 10,000,000",
         "One valid frame whose header announces ten million fragments and a message of 900 MB.",
         [ur_part("crypto-psbt", 1, *huge)], nothing)
    case("ur-mixed-frame-of-ten-million", "oversized", "ur", "should",
         "UR, a mixed frame of a 10,000,000 fragment message",
         "The same announcement on a frame past the fragments. To know which fragments a mixed "
         "frame combines, a decoder draws from a table as long as the fragment count.",
         [ur_part("crypto-psbt", 10_000_001, *huge)], nothing)

    # --- one frame, no animation -----------------------------------------------------
    case("base64-single-frame", "in-order", "base64", "baseline", "Plain base64 in one frame",
         "The whole PSBT as base64 in a single QR code.", [b64(a)], whole)
    case("base64-cut-short", "truncated", "base64", "should", "Plain base64, cut short",
         "The first half of the base64 text in a single frame.", [b64(a)[:len(b64(a)) // 2]], nothing)
    return cases, {"a": a, "b": b, "large": large}


def _reframe(ours: str, theirs: str) -> str:
    """Rewrites `ours` with the data of `theirs`, keeping every other field of `ours`."""
    def fields(frame):
        body = frame.rsplit("/", 1)[1]
        raw = bytes(UNMINIMAL[body[i:i + 2]] for i in range(0, len(body), 2))[:-4]
        out, pos = [], 1
        for _ in range(5):
            major, info = raw[pos] >> 5, raw[pos] & 31
            pos += 1
            if info >= 24:
                size = 1 << (info - 24)
                info = int.from_bytes(raw[pos:pos + size], "big")
                pos += size
            if major == 2:
                out.append(raw[pos:pos + info])
                pos += info
            else:
                out.append(info)
        return out

    seq_num, seq_len, message_len, checksum, _ = fields(ours)
    return ur_part(ours.split("/")[0][3:], seq_num, seq_len, message_len, checksum, fields(theirs)[4])


def check(cases):
    readers = {"pmofn": read_pmofn, "bbqr": read_bbqr, "ur": read_ur_pure,
               "base64": lambda frames: base64.b64decode(frames[0])}
    checked = 0
    for c in cases:
        if c["family"] not in ("in-order", "reordered") or c["id"] in ("ur-single-frame", "ur-mixed-parts-only"):
            continue
        if c["id"] == "ur-large-shuffled":
            continue  # needs the mixed frames
        got = readers[c["format"]](c["frames"])
        assert base64.b64encode(got).decode() == c["payloads"]["a"], c["id"]
        checked += 1
    print("re-read %d honest sequences" % checked)


def main():
    cases, _ = build()
    assert len({c["id"] for c in cases}) == len(cases)
    OUT.mkdir(exist_ok=True)
    wanted = set()
    for c in cases:
        path = OUT / (c["id"] + ".json")
        path.write_text(json.dumps(c, indent=2) + "\n", encoding="utf-8", newline="\n")
        wanted.add(path.name)
    for stale in OUT.glob("*.json"):
        if stale.name not in wanted:
            stale.unlink()
    print("%d cases in %s" % (len(cases), OUT.name))
    if "--check" in sys.argv:
        check(cases)


if __name__ == "__main__":
    main()
