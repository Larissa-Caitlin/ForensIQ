import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys, json, gzip, re
sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import build_classification_prompt

PHASE1_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs-final")
PHASE2_DIR = str(FORENSIQ_ROOT / "phase2/normalized")

target = None
with open(PHASE2_DIR + r"\nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["event_name"] == "GetCommandInvocation":
            target = r
            break

m = re.match(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$", target["raw_event_ref"])
with gzip.open(PHASE1_DIR + "\\" + m.group("file"), "rt", encoding="utf-8") as f:
    records = json.load(f)["Records"]
event = records[int(m.group("idx"))]

sys_p, user_p = build_classification_prompt(event)
print("SYSTEM_PROMPT chars:", len(sys_p))
print("USER_PROMPT chars:", len(user_p))
total_chars = len(sys_p) + len(user_p)
print("TOTAL chars:", total_chars)
print("Estimated tokens (chars/3.5):", round(total_chars / 3.5))
print("Estimated tokens (chars/4.0):", round(total_chars / 4.0))

# also measure just the technique_block + no_match portion (the part that's
# IDENTICAL across all 1,857 calls, i.e. what should cache after call 1)
# vs the event-specific portion (what's genuinely new per call).
from rag_fallback import TECHNIQUE_CORPUS, NO_MATCH_OPTION_WORDING
shared_chars = sum(len(info["description"]) + len(info["name"]) for info in TECHNIQUE_CORPUS.values())
shared_chars += len(NO_MATCH_OPTION_WORDING)
print("\nShared (cacheable across all calls) description text chars (rough):", shared_chars)

event_block_start = user_p.find("Here is the event to classify")
event_specific = user_p[event_block_start:]
print("Event-specific tail chars (varies per call):", len(event_specific))
print("Event-specific tail estimated tokens (chars/3.5):", round(len(event_specific) / 3.5))
