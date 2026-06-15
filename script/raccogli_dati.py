import os
import json
import csv
from glob import glob

def raccogli():
    cartella_metrics = "artifacts/trust/D_LARGE/SCENARIO_COMBO_NO_MITIGATION/LARGE_COMBO_NM_ratio_0.7/metrics_*.json"
    files = glob(cartella_metrics)

    if not files:
        print("Nessun file metrics trovato.")
        return

    dati = []
    for f in files:
        try:
            with open(f, 'r') as file_json:
                m = json.load(file_json)

                # Estraiamo i dati che ci interessano
                riga = {
                    "File": os.path.basename(f),
                    "Accuracy": m.get("accuracy", ""),
                    "TP": m.get("TP", ""),
                    "TN": m.get("TN", ""),
                    "FP": m.get("FP", ""),
                    "FN": m.get("FN", ""),
                    "CPU_Media": m.get("cpu_overhead", {}).get("avg", ""),
                    "CPU_Max": m.get("cpu_overhead", {}).get("max", "")
                }
                dati.append(riga)
        except Exception as e:
            print(f"Errore leggendo {f}: {e}")

    # Salva tutto in un CSV
    with open("riassunto_test.csv", "w", newline="") as out:
        campi = ["File", "Accuracy", "TP", "TN", "FP", "FN", "CPU_Media", "CPU_Max"]
        writer = csv.DictWriter(out, fieldnames=campi)
        writer.writeheader()
        writer.writerows(dati)

    print(f"Fatto! Analizzati {len(dati)} file. Risultati salvati in riassunto_test.csv")

if __name__ == "__main__":
    raccogli()
