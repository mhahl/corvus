"""Cryptographic password and SSH keypair generation utilities."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from pathlib import Path
import secrets
import shutil
import string
import subprocess
import tempfile

from corvus_agent.config import PasswordPolicyConfig, SSHPolicyConfig

_AMBIGUOUS_CHARS = frozenset("0Ool1I|`'\"")

# Curated 512-word unambiguous ASCII wordlist for KVM/IPMI-friendly passphrases (9 bits/word)
_PASSPHRASE_WORDS: tuple[str, ...] = (
    "acorn", "agate", "alder", "algae", "aloft", "amber", "amigo", "ample",
    "anchor", "angel", "angle", "anise", "ankle", "anvil", "apex", "apple",
    "apron", "arbor", "arena", "argon", "arrow", "aspen", "asset", "atlas",
    "attic", "audio", "audit", "auger", "avert", "avion", "awake", "award",
    "azure", "badge", "bagel", "baker", "balm", "bamboo", "banjo", "barge",
    "baron", "basil", "basin", "batch", "baton", "bayou", "beach", "beads",
    "beak", "beard", "beast", "beech", "belly", "bench", "berry", "berth",
    "bevel", "bison", "blade", "blame", "blank", "blast", "blaze", "bleak",
    "blend", "blimp", "blink", "bliss", "block", "bloom", "bluff", "board",
    "boast", "bobby", "bogey", "bolts", "bonus", "booth", "botch", "bough",
    "bound", "bower", "boxer", "brace", "braid", "brain", "brake", "brand",
    "brass", "brave", "bread", "break", "briar", "brick", "bride", "brief",
    "brine", "bring", "brink", "brisk", "broad", "broil", "brook", "broom",
    "broth", "brown", "brush", "budge", "buggy", "bugle", "build", "bulge",
    "bulky", "bunch", "bunk", "buoy", "burly", "burro", "burst", "bushel",
    "cabin", "cable", "cacao", "cache", "cadet", "cagey", "cairn", "camel",
    "cameo", "canal", "candy", "canoe", "canon", "caper", "capon", "carat",
    "cargo", "carol", "carry", "carve", "catch", "cater", "caulk", "cause",
    "cedar", "cello", "chafe", "chain", "chair", "chalk", "champ", "chant",
    "chaos", "charm", "chart", "chase", "chasm", "cheap", "check", "cheek",
    "cheer", "chess", "chest", "chick", "chief", "child", "chili", "chill",
    "chime", "chimp", "china", "chirp", "chive", "choir", "choke", "chord",
    "chore", "chose", "chuck", "chump", "chunk", "churn", "cider", "cigar",
    "cinch", "circa", "citrus", "civic", "civil", "clack", "claim", "clamp",
    "clang", "clank", "clash", "clasp", "class", "clean", "clear", "cleat",
    "cleft", "clerk", "click", "cliff", "climb", "cling", "clink", "cloak",
    "clock", "clone", "close", "cloth", "cloud", "clout", "clove", "clown",
    "cluck", "clump", "clung", "coach", "coast", "cobra", "cocoa", "codec",
    "coils", "comet", "comic", "comma", "conch", "condo", "conic", "coral",
    "corgi", "corny", "couch", "cough", "count", "coupe", "court", "coven",
    "cover", "covet", "cower", "craft", "cramp", "crane", "crank", "crash",
    "crate", "crave", "crawl", "craze", "crazy", "creak", "cream", "credo",
    "creed", "creek", "creep", "creme", "crepe", "crest", "crick", "crisp",
    "croak", "crock", "croft", "crone", "crony", "crook", "cross", "croup",
    "crowd", "crown", "crude", "cruel", "cruet", "crumb", "crump", "crush",
    "crust", "crypt", "cubic", "cumin", "cupid", "curb", "curio", "curly",
    "curry", "curse", "curve", "cushy", "cutie", "cyber", "cycle", "cynic",
    "daisy", "dance", "dandy", "darts", "datum", "daunt", "dealt", "debit",
    "debug", "debut", "decal", "decay", "decor", "decoy", "decry", "defer",
    "deity", "delay", "delta", "delve", "demon", "demur", "denim", "dense",
    "depot", "depth", "derby", "deter", "detox", "deuce", "devil", "diary",
    "dicey", "digit", "diner", "dingo", "dingy", "diode", "dirge", "disco",
    "ditch", "ditto", "ditty", "diver", "dizzy", "dodge", "dodgy", "dogma",
    "doing", "dolly", "donor", "donut", "dopey", "doubt", "dough", "douse",
    "dowdy", "dowel", "downs", "dowry", "dozen", "draft", "drain", "drake",
    "drama", "drank", "drape", "drawl", "drawn", "dread", "dream", "dress",
    "dried", "drier", "drift", "drill", "drink", "drive", "droit", "droll",
    "drone", "drool", "droop", "dross", "drove", "drown", "druid", "drunk",
    "dryer", "dryly", "duchy", "ducky", "dukes", "dully", "dummy", "dumpy",
    "dunce", "dunes", "dusky", "dusty", "dutch", "duvet", "dwarf", "dwell",
    "dwelt", "eagle", "early", "earth", "easel", "eaten", "eater", "ebony",
    "eclat", "edict", "edify", "eerie", "egret", "eight", "eject", "eking",
    "elate", "elbow", "elder", "elect", "elegy", "elfin", "elide", "elite",
    "elope", "elude", "elves", "email", "embed", "ember", "emcee", "emery",
    "empty", "enact", "endow", "enema", "enemy", "enjoy", "ennui", "ensue",
    "enter", "entry", "envoy", "epoch", "epoxy", "equal", "equip", "erase",
    "erect", "ergot", "erode", "error", "erupt", "essay", "ester", "ether",
    "ethic", "ethos", "etude", "evade", "event", "every", "evict", "evoke",
    "exact", "exalt", "excel", "exert", "exile", "exist", "expel", "extol",
    "extra", "exult", "eying", "fable", "facet", "faint", "fairy", "faith",
    "faker", "falls", "false", "famed", "fancy", "fangs", "fanny", "farce",
    "fatal", "fatty", "fault", "fauna", "favor", "feast", "fecal", "feign",
    "fella", "felon", "femme", "femur", "fence", "feral", "ferry", "fetal",
    "fetch", "fetid", "fetus", "fever", "fewer", "fiber", "fibre", "ficus",
    "field", "fiend", "fiery", "fifth", "fifty", "fight", "filer", "filet",
)


class CryptoGenerationError(RuntimeError):
    """Raised when local credential generation fails."""


@dataclass(frozen=True)
class SSHKeyPair:
    key_type: str
    public_key: str
    private_key: str
    fingerprint_sha256: str


def _generate_random_password(policy: PasswordPolicyConfig) -> str:
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = policy.symbols if policy.include_symbols else ""

    if policy.exclude_ambiguous:
        upper = "".join(c for c in upper if c not in _AMBIGUOUS_CHARS)
        lower = "".join(c for c in lower if c not in _AMBIGUOUS_CHARS)
        digits = "".join(c for c in digits if c not in _AMBIGUOUS_CHARS)
        symbols = "".join(c for c in symbols if c not in _AMBIGUOUS_CHARS)

    pools = [upper, lower, digits]
    if symbols:
        pools.append(symbols)

    full_alphabet = "".join(pools)
    if not full_alphabet or any(not p for p in pools):
        raise CryptoGenerationError("Password policy leaves an empty character pool")
    if policy.length < len(pools):
        raise CryptoGenerationError(f"Password length {policy.length} is shorter than required character classes")

    rng = secrets.SystemRandom()
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(full_alphabet) for _ in range(policy.length - len(pools)))
    rng.shuffle(chars)
    return "".join(chars)


def _generate_grouped_password(policy: PasswordPolicyConfig) -> str:
    """Generate KVM/IPMI-friendly grouped unambiguous alphanumerics (e.g. Xk7m-Qp9r-Tn4w-Vb2z-Hj6c)."""
    upper = "".join(c for c in string.ascii_uppercase if c not in _AMBIGUOUS_CHARS)
    lower = "".join(c for c in string.ascii_lowercase if c not in _AMBIGUOUS_CHARS)
    digits = "".join(c for c in string.digits if c not in _AMBIGUOUS_CHARS)

    total_chars = policy.group_count * policy.group_length
    pools = [upper, lower, digits]
    if total_chars < len(pools):
        raise CryptoGenerationError("Grouped password length is shorter than required character classes")

    alphabet = upper + lower + digits
    rng = secrets.SystemRandom()
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(alphabet) for _ in range(total_chars - len(pools)))
    rng.shuffle(chars)

    groups = [
        "".join(chars[i : i + policy.group_length])
        for i in range(0, total_chars, policy.group_length)
    ]
    return policy.group_separator.join(groups)


def _generate_passphrase(policy: PasswordPolicyConfig) -> str:
    """Generate a CSPRNG diceware-style passphrase with mixed case and digits for console entry."""
    words = [secrets.choice(_PASSPHRASE_WORDS) for _ in range(policy.word_count)]
    # Capitalize one random word and append a 2-digit number so PAM complexity checks pass
    cap_idx = secrets.randbelow(len(words))
    words[cap_idx] = words[cap_idx].capitalize()
    num = f"{secrets.randbelow(90) + 10}"
    sep = policy.group_separator or "-"
    return sep.join([*words, num])


def generate_password(policy: PasswordPolicyConfig) -> str:
    """Generate a CSPRNG password satisfying the configured policy mode."""
    if policy.mode == "grouped":
        return _generate_grouped_password(policy)
    if policy.mode == "passphrase":
        return _generate_passphrase(policy)
    if policy.mode == "random":
        return _generate_random_password(policy)
    raise CryptoGenerationError(f"Unsupported password policy mode: {policy.mode}")


def compute_ssh_fingerprint(public_key: str) -> str:
    parts = public_key.strip().split()
    if len(parts) < 2:
        return ""
    try:
        raw = base64.b64decode(parts[1])
        digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        return f"SHA256:{digest}"
    except Exception:
        return ""


def _resolve_ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    if not Path(exe).is_file():
        raise CryptoGenerationError("ssh-keygen binary not found on system")
    return exe


def generate_ssh_keypair(policy: SSHPolicyConfig, *, comment: str) -> SSHKeyPair:
    """Generate an OpenSSH keypair in an ephemeral 0700 directory via ssh-keygen."""
    ssh_keygen = _resolve_ssh_keygen()
    with tempfile.TemporaryDirectory(prefix="corvus-keygen-") as tmpdir:
        tmp_path = Path(tmpdir)
        tmp_path.chmod(0o700)
        key_file = tmp_path / "id_key"

        cmd = [ssh_keygen, "-q", "-t", policy.key_type, "-N", "", "-C", comment, "-f", str(key_file)]
        if policy.key_type == "rsa":
            cmd.extend(["-b", str(policy.rsa_bits)])
        elif policy.key_type == "ecdsa":
            cmd.extend(["-b", str(policy.ecdsa_bits)])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise CryptoGenerationError(f"ssh-keygen failed: {proc.stderr.strip() or proc.stdout.strip()}")

        private_key = key_file.read_text(encoding="utf-8")
        public_key = Path(f"{key_file}.pub").read_text(encoding="utf-8").strip()
        return SSHKeyPair(
            key_type=policy.key_type,
            public_key=public_key,
            private_key=private_key,
            fingerprint_sha256=compute_ssh_fingerprint(public_key),
        )
