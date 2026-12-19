# NoLeak

**Everyone is building agents. Almost nobody is guarding them.**

NoLeak is the guardrail between AI agents and the secrets they touch.
It scans anything an agent is about to read for prompt-injection
attacks, masks the secrets hiding in text before they reach a model,
a log, or another person, and gates what an agent is allowed to do.

It also works for humans: paste a message before you send it, and
NoLeak masks your BVN, NIN, phone number, card, OTP code, and API
keys — the exact things scammers and careless screenshots leak every
day in Nigeria.

**Try it live:** https://noleak.onrender.com — click the three presets:
clean email **ALLOW 0**, injection page **BLOCK 175**, leaky tool
output with six secrets masked.

## The three checks

1. **Scan** — prompt-injection detection for web pages, emails, and
   tool output. Weighted pattern rules (instruction override, role
   reassignment, system-prompt exfiltration, fake `[SYSTEM]` tags,
   urgent authority claims, encoded payloads, hidden unicode) produce
   a risk score and a verdict: **ALLOW** (0–24), **QUARANTINE**
   (25–49, human review), or **BLOCK** (50+, never feed to a model) —
   with the matched evidence shown for every finding.
2. **Redact** — masks API keys, bearer tokens, OTP codes, BVN/NIN
   numbers, Nigerian phone numbers, emails, and card numbers (only
   when Luhn-valid, so order references survive). A bare 11-digit
   number is treated as a possible BVN/NIN: when in doubt, don't leak
   an identity number.
3. **Gate** — per-tenant policy for agent actions: reading an order
   is allowed, sending email needs human approval, making a payment
   is denied outright. Every scan and decision lands in a
   hash-chained audit log; edit history and the chain breaks.

## Run it

```bash
python3 serve.py     # security console at http://localhost:8767
python3 app.py       # terminal demo: clean email, injection page, leaky output
python3 -m unittest discover tests -v
```

Python 3.10+, standard library only. No installs, no API keys.

Try the three presets in the console: a clean customer email
(**ALLOW**, score 0), a web page carrying an injection attempt
(**BLOCK**, score 175, seven findings with evidence), and tool output
leaking six secrets at once — all masked in the safe version you can
copy.

## Use it in code

```python
from app import protect

result = protect(untrusted_text, source="web_page")
if result["verdict"] == "block":
    refuse()
safe_text = result["redacted_text"]   # only version a model/log sees
```

## Honest limits

Pattern-based, not ML: NoLeak catches known injection shapes and
secret formats deterministically and offline — the same input always
gets the same verdict, and nothing you paste leaves the machine. It
will not catch every novel phrasing, and it is a guardrail, not a
guarantee: pair it with least-privilege tools and human approval for
anything irreversible.

Built with AI assistance.
