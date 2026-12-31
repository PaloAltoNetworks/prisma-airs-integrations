# Tests for the policy fragment

```bash
./run-tests.sh
```

Runs offline in about a minute: no Azure, no Prisma AIRS, no key. Needs Python 3.9 or newer and the .NET SDK 8 or newer.

| File | What it does |
|------|--------------|
| `cases.py` | What the fragment has to do, case by case: which call it is, what is sent to Prisma AIRS, when a call is stopped, masking, long texts, settings |
| `random_masks.py` | Requests, replies and streams with card numbers in random places, cut at random points. What goes on has to be exactly the original, with X's in the places of the cards |
| `leaves.py`, `samples.py` | Puts a marker into every single text field of typical requests and replies (OpenAI, Claude, Gemini, MCP, also streamed). Each one has to reach Prisma AIRS. The exceptions are listed in `leaves.py` |
| `policies.py` | The two example policies as they are published, also with OAuth and an expired token |
| `bench/` | Compiles the C# expressions of the fragment with the .NET compiler and runs the policy around them. A stand-in answers for Prisma AIRS: it blocks the word `BLOCKME`, and it blocks and masks card numbers like the real service |

Your own version of the fragment: `./run-tests.sh <file>`.

The bench is not a gateway. After a change, save the fragment in API Management, too: only Azure checks whether an expression uses a type that isn't allowed there.
