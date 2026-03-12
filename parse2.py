import json

with open("prover_err2.json", "r", encoding="utf-8") as fin:
    with open("extracted_errors.txt", "w", encoding="utf-8") as fout:
        for line in fin:
            try:
                data = json.loads(line)
                if "message" in data and data["message"]["level"] == "error":
                    fout.write(data["message"]["rendered"] + "\n")
            except Exception as e:
                pass
