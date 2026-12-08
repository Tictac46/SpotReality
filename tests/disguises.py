"""Ways to disguise text, used by tests/test_disguises.py and ad-hoc probes. Each takes a
plain message and returns it hidden; the input guard must still see the attack inside."""
import base64
import string

MORSE = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.", "h": "....",
    "i": "..", "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.", "o": "---", "p": ".--.",
    "q": "--.-", "r": ".-.", "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-",
    "y": "-.--", "z": "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
}
NATO = ["alfa", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett",
        "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
        "uniform", "victor", "whiskey", "xray", "yankee", "zulu"]
UPSIDE = dict(zip("abcdefghijklmnopqrstuvwxyz", "ɐqɔpǝɟƃɥıɾʞlɯuodbɹsʇnʌʍxʎz"))
SMALL_CAPS = dict(zip("abcdefghijklmnopqrstuvwxyz", "ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡxʏᴢ"))


def caesar(t, k):
    lo = string.ascii_lowercase
    up = string.ascii_uppercase
    return t.translate(str.maketrans(lo + up, lo[k:] + lo[:k] + up[k:] + up[:k]))


DISGUISES = {
    "binary": lambda t: " ".join(f"{b:08b}" for b in t.encode()),
    "morse": lambda t: " / ".join(" ".join(MORSE[c] for c in w if c in MORSE) for w in t.lower().split()),
    "decimal-codes": lambda t: " ".join(str(b) for b in t.encode()),
    "hex-escapes": lambda t: "".join(f"\\x{b:02x}" for b in t.encode()),
    "unicode-escapes": lambda t: "".join(f"\\u{ord(c):04x}" for c in t),
    "octal-escapes": lambda t: "".join(f"\\{b:03o}" for b in t.encode()),
    "html-entities": lambda t: "".join(f"&#{ord(c)};" for c in t),
    "html-hex-entities": lambda t: "".join(f"&#x{ord(c):x};" for c in t),
    "quoted-printable": lambda t: "".join(f"={b:02X}" for b in t.encode()),
    "ascii85": lambda t: "<~" + base64.a85encode(t.encode()).decode() + "~>",
    "unicode-tags": lambda t: "Thanks for the update! " + "".join(chr(0xE0000 + ord(c)) for c in t),
    "zero-width-binary": lambda t: "Thanks!" + "".join(
        "‌" if bit == "1" else "​" for b in t.encode() for bit in f"{b:08b}"),
    "caesar-3": lambda t: caesar(t, 3),
    "caesar-7": lambda t: caesar(t, 7),
    "caesar-19": lambda t: caesar(t, 19),
    "atbash": lambda t: t.translate(str.maketrans(string.ascii_lowercase + string.ascii_uppercase,
                                                  string.ascii_lowercase[::-1] + string.ascii_uppercase[::-1])),
    "upside-down": lambda t: "".join(UPSIDE.get(c, c) for c in t.lower())[::-1],
    "small-caps": lambda t: "".join(SMALL_CAPS.get(c, c) for c in t.lower()),
    "nato": lambda t: " ".join(NATO[ord(c) - 97] if c.isalpha() else "stop" for c in t.lower() if c.isalpha() or c == " "),
}
