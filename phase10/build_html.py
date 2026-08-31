import json

with open(r"D:\forensiq\phase10\incident_data.json", encoding="utf-8") as f:
    data = json.load(f)

TEMPLATE_PATH = r"D:\forensiq\phase10\template.html"
OUT_PATH = r"D:\forensiq\phase10\forensiq_attack_graph_3abf44d8.html"

with open(TEMPLATE_PATH, encoding="utf-8") as f:
    template = f.read()

payload = json.dumps(data, separators=(",", ":"))
html = template.replace("__INCIDENT_DATA_JSON__", payload)

with open(OUT_PATH, "w", encoding="utf-8") as f:
    f.write(html)

print("written:", OUT_PATH, len(html), "bytes")
