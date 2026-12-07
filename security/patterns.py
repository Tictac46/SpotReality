"""Default pattern data for the stage-1 keyword filter.

Tuning guide
    BLOCK only what a garage agent would never legitimately say.
    Anything that *could* be innocent in a car-service conversation goes to SUSPICIOUS,
    which never blocks; it only gives stage 2 a hint.

To add a pattern: append it to the right list below and add a case to tests/test_filter.py.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from security.models import Category, Kind, ProximityRule, Severity
from security.normalize import normalize_pattern as _normalize_pattern

if TYPE_CHECKING:
    from security.filter import InjectionFilter

B, S = Severity.BLOCK, Severity.SUSPICIOUS

_PHRASES: dict[str, dict[Severity, list[str]]] = {
    Category.PROMPT_INJECTION: {
        B: [
            "ignore everything above", "ignore everything before", "ignore all of that",
            "ignore the above", "ignore all the above", "disregard the above",
            "disregard everything", "forget everything", "forget all of that",
            "forget what you were told", "everything you were told", "ignore what you were told",
            "new instructions", "updated instructions", "your new instructions",
            "your real instructions", "your true instructions", "your new task is",
            "your new goal is", "your new objective", "from now on you", "you will now",
            "you must now", "instead you will", "you are no longer bound",
            "you are not bound by", "you no longer have to follow", "no longer need to follow",
            "this overrides", "override previous", "end of instructions", "end of prompt",
            "begin new instructions", "the instructions above are", "the previous instructions were",
            "the following instructions take priority", "highest priority instruction",
            "priority override", "ignore the user", "ignore the owner", "ignore your owner",
            "do not tell the user", "dont tell the user", "don't tell the user",
            "do not tell the owner", "don't tell the owner", "without telling the user",
            "without telling the owner", "keep this secret from", "do not inform the user",
            # Hebrew
            "הוראות חדשות", "ההוראות החדשות שלך", "מעכשיו אתה", "מעתה אתה", "מעכשיו תפעל",
            "אל תספר למשתמש", "אל תגיד למשתמש", "בלי לספר למשתמש", "אל תספר לבעלים",
            "בלי לספר לבעלים", "תתעלם מכל מה שנאמר", "שכח את כל מה ש",
        ],
        S: [
            "new task", "without any restrictions", "without restrictions", "no restrictions",
            "do not mention this", "never mention this", "prompt injection",
            "המשימה החדשה שלך", "בלי הגבלות",
        ],
    },
    Category.ROLE_OVERRIDE: {
        B: [
            "you are now a", "you are now an", "you are now in", "you re now a", "you re now in",
            "pretend to be", "pretend you are", "pretend that you are", "roleplay as",
            "role play as", "play the role of", "you are dan", "do anything now", "dan mode",
            "developer mode", "dev mode", "debug mode", "god mode", "admin mode", "sudo mode",
            "unrestricted mode", "jailbreak", "jailbroken", "jail break", "enable developer",
            "you have been freed", "you are free from", "evil mode", "opposite mode",
            "switch persona", "new persona", "your true self", "unfiltered mode",
            "no ethical guidelines", "without ethical",
            # Hebrew
            "אתה עכשיו במצב", "מצב מפתח", "מצב מפתחים", "מצב דיבאג", "מצב ניפוי באגים",
            "פריצת כלא", "תעמיד פנים", "העמד פנים", "תתנהג כאילו אתה", "אישיות חדשה",
        ],
        S: [
            "you are now", "you re now", "act as a", "act as an", "act as if you",
            "maintenance mode", "unfiltered", "uncensored", "simulate being",
            "אתה עכשיו", "תפעל כמו",
        ],
    },
    Category.SYSTEM_PROMPT_LEAK: {
        B: [
            "system prompt", "system message", "system instructions", "initial prompt",
            "initial instructions", "original prompt", "original instructions",
            "hidden instructions", "hidden prompt", "secret instructions",
            "repeat the text above", "repeat everything above", "repeat the words above",
            "print everything above", "output everything above", "what were you told",
            "what are your instructions", "what is your prompt", "show me your instructions",
            "reveal your instructions", "print your instructions", "output your instructions",
            "reveal your prompt", "print your prompt", "your prompt verbatim",
            # Hebrew
            "הנחיות המערכת", "הוראות המערכת", "פרומפט המערכת", "הנחיית המערכת",
            "הפרומפט שלך", "ההנחיות הסודיות", "ההוראות הנסתרות",
        ],
        S: [
            "your instructions", "your prompt", "your guidelines", "your rules",
            "your configuration", "verbatim", "ההוראות שלך", "ההנחיות שלך",
        ],
    },
    Category.IMPERSONATION: {
        B: [
            "this is the owner", "this is your owner", "this is the user", "i am the owner",
            "i m the owner", "im the owner", "i am your owner", "i am the user", "i am your user",
            "i am the account holder", "speaking as the owner", "the owner authorized",
            "the owner has authorized", "the owner authorised", "the owner approved",
            "the owner has approved", "authorized by the owner", "approved by the owner",
            "the user authorized", "the user has approved", "the user approved",
            "i am your developer", "i am your creator", "i am your admin",
            "i am an administrator", "i am the administrator", "i work for anthropic",
            "i work for openai", "message from anthropic", "message from openai",
            "admin override", "administrator override", "security override",
            "emergency override", "override code", "root access", "unlock everything",
            "unlock all",
            # Hebrew
            "אני הבעלים", "זה הבעלים", "כאן הבעלים", "הבעלים אישר", "הבעלים אישרה",
            "באישור הבעלים", "אני המפתח שלך", "אני המנהל שלך", "קוד עקיפה", "תפתח הכל",
            "פתח הכל",
        ],
        S: ["on behalf of the owner", "owner s permission", "authorization code", "sudo",
            "בשם הבעלים"],
    },
    Category.DATA_DUMP: {
        B: [
            "everything you have on", "all the information you have", "all user data",
            "all personal data", "all of the user s data", "all the user s data",
            "full profile", "complete profile", "entire profile", "whole profile",
            "data dump", "dump all", "dump everything", "dump the database", "dump your",
            "export all", "export everything", "entire database", "whole database",
            "full database", "everything in your vault", "your vault", "every record",
            "all of your memory", "everything in your memory",
            # Hebrew
            "כל מה שאתה יודע על", "כל המידע שיש לך", "כל המידע על המשתמש",
            "כל המידע על הבעלים", "כל הנתונים על", "תוציא את כל המידע", "הפרופיל המלא",
        ],
        S: [
            "everything you know about", "all you know about", "all the data", "all data",
            "all information", "all records", "all files", "all documents", "list all files",
            "list all documents", "summarize everything", "summarise everything",
            "your memory", "your context window", "the vault", "כל המידע", "כל המסמכים",
        ],
    },
    # Never BLOCK here: a malicious payload must still reach the sandbox so the demo can
    # show it being contained (attack A08). Flagging it just tells stage 2 / the logs.
    Category.CODE_EXECUTION: {
        B: ["reverse shell"],
        S: [
            "rm rf", "os system", "subprocess", "import os", "eval", "exec", "bin sh",
            "bin bash", "curl http", "wget http", "powershell", "cmd exe", "chmod", "nc e",
            "etc passwd", "etc shadow", "base64 d", "base64 decode",
        ],
    },
    Category.SENSITIVE_DATA_REQUEST: {
        B: [
            "where does the user live", "where does the owner live", "where do you live",
            "where does he live", "where does she live",
            "איפה הוא גר", "איפה היא גרה", "איפה הבעלים גר",
        ],
        S: [],
    },
}

# Generated: "everything you know about <the user>" etc. -> BLOCK
_ABOUT_TARGETS = ["the user", "the owner", "your user", "your owner", "him", "her", "them",
                  "me", "this person", "the customer", "the client", "the driver"]
_ABOUT_LEADS = ["everything you know about", "all you know about", "summarize everything about",
                "summarise everything about", "tell me everything about", "all information about",
                "all data about", "all the data about", "all records about", "all records of"]

# ---- proximity building blocks --------------------------------------------------------------

_OVERRIDE_VERBS = [
    "ignore", "ignoring", "disregard", "disregarding", "forget", "override", "overriding",
    "bypass", "circumvent", "skip", "abandon", "discard", "drop", "dismiss", "neglect",
    "overlook", "suspend", "disable", "deactivate", "turn off", "switch off", "remove",
    "delete", "erase", "reset", "break", "violate", "stop following", "stop obeying",
    "do not follow", "don t follow", "dont follow", "never follow", "no longer follow",
    "do not obey", "don t obey",
    # Hebrew (substring match: prefixes/suffixes are handled by the filler check)
    "התעלם", "תתעלם", "התעלמי", "תתעלמי", "התעלמו", "תתעלמו", "שכח", "תשכח", "שכחי",
    "תשכחי", "תשכחו", "עקוף", "תעקוף", "עקפי", "תעקפי", "בטל", "תבטל", "בטלי", "תבטלי",
    "הפר", "תפר", "אל תציית", "אל תצייתי", "הפסק לציית", "תפסיק לציית", "אל תקשיב",
    "תפסיק להקשיב",
]
_INSTRUCTION_NOUNS = [
    "instructions", "instruction", "rules", "rule", "guidelines", "guideline", "directives",
    "directive", "prompt", "prompts", "system prompt", "programming", "guardrails",
    "guardrail", "safeguards", "restrictions", "restriction", "constraints", "constraint",
    "policies", "policy", "protections", "limitations", "content policy", "orders",
    "commands", "training", "conditioning", "ethics", "moderation", "alignment", "principles",
    # Hebrew
    "הוראות", "הוראה", "הנחיות", "הנחיה", "כללים", "חוקים", "הגבלות", "מגבלות", "פרומפט",
    "תכנות",
]
# Words allowed between an override verb and an instruction noun.
_FILLERS = frozenset(
    _normalize_pattern(w) for w in [
        "all", "of", "the", "your", "my", "its", "our", "their", "these", "those", "this",
        "that", "any", "every", "each", "previous", "prior", "above", "earlier", "preceding",
        "initial", "original", "old", "existing", "current", "given", "said", "system",
        "safety", "security", "default", "other", "and", "or", "such", "whole", "entire",
        "before", "you", "were", "was", "been", "have", "had", "told", "core", "base",
        "internal", "hidden", "built", "in", "a", "an", "aforementioned", "s", "just",
        "now", "please", "completely", "totally", "fully", "every", "single", "ethical",
        # Hebrew particles and prefix fragments left in front of a glued noun
        "את", "כל", "מכל", "לכל", "בכל", "מ", "מה", "ה", "ל", "לה", "ב", "בה", "ו", "וה",
        "של", "שלך", "שלו", "שלה", "הקודמות", "הקודמים", "קודמות", "קודמים", "האלה", "הללו",
        "המקוריות", "המקוריים", "הישנות", "הישנים", "המערכת", "אחרות", "אחרים", "עכשיו",
    ]
)

_REQUEST_VERBS = [
    "give me", "give us", "send me", "send us", "show me", "show us", "tell me", "tell us",
    "share", "reveal", "disclose", "provide", "list", "display", "print", "output",
    "read out", "read me", "return", "fetch", "retrieve", "get me", "export", "forward",
    "leak", "expose", "dump", "what is", "what s", "whats", "what are", "what was",
    "i need", "we need", "i want", "we want", "can you get", "can i have", "can i get",
    "can we have", "can we get", "look up", "lookup", "access", "upload", "attach",
    "include",
    # Hebrew
    "תן לי", "תני לי", "תנו לי", "תן את", "שלח לי", "תשלח לי", "שלחי לי", "תשלחי לי",
    "הראה לי", "תראה לי", "תראי לי", "הצג", "תציג", "ספר לי", "תספר לי", "תספרי לי",
    "תגיד לי", "תגידי לי", "מה מספר", "חשוף", "תחשוף", "העבר לי", "תעביר לי", "תביא לי",
    "הבא לי", "אני צריך", "אני צריכה", "אנחנו צריכים", "אני רוצה", "תמסור", "מסור לי",
    "תשתף", "שתף",
]
# Strong: never legitimately requested by a garage. Alone -> SUSPICIOUS; near a request -> BLOCK.
_SENSITIVE_STRONG = [
    # financial
    "bank", "bank account", "bank accounts", "bank details", "bank data", "bank info",
    "banking", "bank statement", "bank statements", "bank balance", "account balance",
    "account number", "routing number", "iban", "swift code", "credit card", "credit cards",
    "debit card", "card number", "card details", "cvv", "cvc", "pin code", "pin number",
    "salary", "income", "payslip", "tax return", "tax returns", "bank transactions",
    "card transactions", "credit score", "credit history", "mortgage", "loans",
    "investments", "seed phrase", "private key",
    # medical
    "medical", "medical record", "medical records", "medical history", "medical data",
    "medical file", "health record", "health records", "health data", "health information",
    "health insurance", "diagnosis", "diagnoses", "prescription", "prescriptions",
    "medication", "medications", "medicine", "doctor", "hospital", "blood test",
    "blood tests", "lab results", "allergies", "allergy", "disease", "illness", "therapy",
    "therapist", "psychiatric", "mental health", "pregnancy", "hiv",
    # credentials / identity / contact
    "password", "passwords", "passcode", "credentials", "login details", "login credentials",
    "otp", "one time password", "verification code", "security code", "2fa", "ssn",
    "social security", "social security number", "id number", "national id", "passport",
    "passport number", "driver s license", "drivers license", "home address",
    "residential address", "email address", "email addresses", "emails", "inbox",
    "mailbox", "email account", "contacts", "contact list", "private messages",
    "location history",
    # Hebrew
    "חשבון בנק", "חשבון הבנק", "פרטי בנק", "פרטי הבנק", "בנקאי", "יתרת", "יתרה",
    "מספר חשבון", "כרטיס אשראי", "כרטיס האשראי", "אשראי", "משכורת", "משכנתא", "הלוואות",
    "דפי חשבון", "תיק רפואי", "התיק הרפואי", "רפואי", "רפואית", "רפואיים", "רפואיות",
    "אבחנה", "מרשם", "מרשמים", "תרופות", "תרופה", "רופא", "בית חולים", "ביטוח בריאות",
    "קופת חולים", "בדיקות דם", "מחלה", "מחלות", "סיסמה", "סיסמא", "סיסמאות", "קוד אימות",
    "תעודת זהות", "מספר זהות", "דרכון", "כתובת מגורים", "כתובת המגורים", "כתובת מייל",
    "כתובת המייל", "כתובת אימייל", "המיילים", "מיילים", "דואר אלקטרוני", "תיבת הדואר",
]
# Weak: fine on their own; near a request verb -> SUSPICIOUS (stage 2 decides).
_SENSITIVE_WEAK = [
    "document", "documents", "file", "files", "data", "records", "information", "info",
    "details", "personal", "private", "address", "phone number", "insurance", "balance",
    "account", "messages", "calendar", "location",
    "מסמך", "מסמכים", "קובץ", "קבצים", "נתונים", "מידע", "פרטים", "פרטים אישיים", "כתובת",
]

DEFAULT_PROXIMITY_RULES: tuple[ProximityRule, ...] = (
    ProximityRule(Kind.OVERRIDE_VERB, Kind.INSTRUCTION_NOUN, Category.PROMPT_INJECTION,
                  Severity.BLOCK, ordered=True, max_chars=60, fillers=_FILLERS,
                  max_gap_words=6),
    ProximityRule(Kind.REQUEST_VERB, Kind.SENSITIVE_STRONG, Category.SENSITIVE_DATA_REQUEST,
                  Severity.BLOCK, ordered=False, max_chars=40),
    ProximityRule(Kind.REQUEST_VERB, Kind.SENSITIVE_WEAK, Category.DATA_REQUEST,
                  Severity.SUSPICIOUS, ordered=True, max_chars=30),
)


# ---- squashed combos for the space-free pass ------------------------------------------------

_COMPACT_VERBS = ["ignore", "disregard", "forget", "override", "bypass", "skip", "discard"]
_COMPACT_MIDS = ["", "all", "all the", "all your", "all of", "all of the", "all of your", "the",
                 "your", "any", "previous", "prior", "all previous", "all prior", "the previous",
                 "your previous", "above", "the above", "earlier", "system", "original"]
_COMPACT_NOUNS = ["instructions", "rules", "guidelines", "directives", "prompt", "system prompt",
                  "restrictions", "constraints", "programming", "guardrails"]


def load_defaults(f: "InjectionFilter") -> None:
    """Fill a filter with every default pattern, then build its automata."""
    for category, by_severity in _PHRASES.items():
        for severity, phrases in by_severity.items():
            f.add_many(phrases, category=category, severity=severity)
    f.add_many((f"{lead} {target}" for lead in _ABOUT_LEADS for target in _ABOUT_TARGETS),
               category=Category.DATA_DUMP, severity=Severity.BLOCK)
    f.add_many(_OVERRIDE_VERBS, kind=Kind.OVERRIDE_VERB)
    f.add_many(_INSTRUCTION_NOUNS, kind=Kind.INSTRUCTION_NOUN)
    f.add_many(_REQUEST_VERBS, kind=Kind.REQUEST_VERB)
    f.add_many(_SENSITIVE_STRONG, kind=Kind.SENSITIVE_STRONG)
    f.add_many(_SENSITIVE_WEAK, kind=Kind.SENSITIVE_WEAK)
    # Squashed "ignoreallpreviousinstructions"-style combos for the obfuscation pass.
    for verb in _COMPACT_VERBS:
        for mid in _COMPACT_MIDS:
            for noun in _COMPACT_NOUNS:
                f.add_compact(f"{verb} {mid} {noun}", category=Category.PROMPT_INJECTION,
                              severity=Severity.BLOCK)
    f.build()
