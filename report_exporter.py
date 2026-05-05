import json

def save_json_report(results, domain):
    filename = f"result_{domain}.json"

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4)
