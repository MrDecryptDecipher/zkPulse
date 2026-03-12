import json
with open("shield_err.json", "r", encoding="utf-8") as fin:
    with open("shield_extracted.txt", "w", encoding="utf-8") as fout:
        for line in fin:
            try:
                data = json.loads(line)
                if "message" in data and data["message"]["level"] == "error":
                    fout.write(data["message"]["rendered"] + "\n")
            except: pass
