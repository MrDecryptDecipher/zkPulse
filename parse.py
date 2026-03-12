import json

with open("prover_err.json", "r") as f:
    for line in f:
        try:
            data = json.loads(line)
            if "message" in data and data["message"]["level"] == "error":
                print("====== ERROR ======")
                print(data["message"]["rendered"])
        except:
            pass
